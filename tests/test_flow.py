"""End-to-end: OAuth discovery + DCR + pairing with a fake phone + MCP tools + phone sync."""

import base64
import hashlib
import json
import re
import secrets
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import fake_phone  # noqa: E402

from cardpass_relay.app import create_app  # noqa: E402
from cardpass_relay.store import b64e  # noqa: E402

BASE = "http://localhost"
MCP = f"{BASE}/mcp"
CALLBACK = "https://claude.ai/api/mcp/auth_callback"


@pytest.fixture
def env(tmp_path):
    db = tmp_path / "relay.db"
    app = create_app(BASE, str(db))
    with TestClient(app, base_url=BASE) as http:
        yield http, app, db


def register(http, redirect=CALLBACK, name="Claude"):
    r = http.post(
        "/register",
        json={
            "redirect_uris": [redirect],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": name,
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["client_id"]


def connect(http, state=None, redirect=CALLBACK, client_id=None):
    """Full sign-in as claude.ai would do it, approved by the fake phone. Returns (tokens, phone state)."""
    client_id = client_id or register(http, redirect)
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    r = http.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "st4te",
            "resource": MCP,
        },
        follow_redirects=False,
    )
    assert r.status_code == 302, r.text
    page_url = r.headers["location"]
    assert page_url.startswith(f"{BASE}/pair/")
    page = http.get(page_url)
    assert page.status_code == 200 and "<svg" in page.text
    link = re.search(r'href="(cardpass://pair#[^"]+)"', page.text).group(1)
    pid, secret = fake_phone.parse_link(link)
    assert fake_phone.info(http, BASE, pid, secret)["redirect_host"] == urlparse(redirect).hostname
    assert http.post(f"/pair/{pid}/info", json={"secret": "wrong"}).status_code == 400
    assert http.get(f"{page_url}/status").json() == {"status": "pending"}

    state = fake_phone.approve(http, BASE, pid, secret, state)

    status = http.get(f"{page_url}/status").json()
    assert status["status"] == "approved"
    q = parse_qs(urlparse(status["redirect"]).query)
    assert q["state"] == ["st4te"]
    r = http.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": q["code"][0],
            "redirect_uri": redirect,
            "client_id": client_id,
            "code_verifier": verifier,
            "resource": MCP,
        },
    )
    assert r.status_code == 200, r.text
    return {**r.json(), "client_id": client_id}, state


def call(http, token, tool, **args):
    r = http.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        },
    )
    if r.status_code != 200:
        return r
    result = r.json()["result"]
    assert not result.get("isError"), result
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


def test_discovery_matches_claude_requirements(env):
    http, _, _ = env
    r = http.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"Accept": "application/json, text/event-stream"},
    )
    assert r.status_code == 401
    assert (
        'resource_metadata="http://localhost/.well-known/oauth-protected-resource/mcp"'
        in r.headers["www-authenticate"]
    )
    prm = http.get("/.well-known/oauth-protected-resource/mcp").json()
    assert (
        prm["resource"] == MCP and prm["authorization_servers"][0].rstrip("/") == BASE
    )
    asm = http.get("/.well-known/oauth-authorization-server").json()
    assert (
        asm["registration_endpoint"]
        and "S256" in asm["code_challenge_methods_supported"]
    )


def test_add_search_update_and_phone_sync(env):
    http, _, db = env
    tokens, phone = connect(http)
    access = tokens["access_token"]

    added = call(
        http,
        access,
        "add_card",
        front="Qu'est-ce que FSRS ?",
        back="Un planificateur secret-xyz",
        deck="Algo",
    )
    card_id = added["id"]

    # At rest the relay holds no card text and no key.
    raw = db.read_bytes()
    assert b"secret-xyz" not in raw and b"FSRS" not in raw
    assert phone["k"].encode() not in raw and access.split(".")[1].encode() not in raw

    # Pending (not yet synced) cards are already searchable.
    found = call(http, access, "search_cards", query="fsrs")
    assert found["total_matches"] == 1 and found["cards"][0]["id"] == card_id

    ops = fake_phone.pull(http, phone)
    assert ops == [
        {
            "op": "add",
            "id": card_id,
            "front": "Qu'est-ce que FSRS ?",
            "back": "Un planificateur secret-xyz",
            "deck": "Algo",
            "image_url": None,
            "ts": ops[0]["ts"],
        }
    ]
    assert fake_phone.pull(http, phone) == []  # acked

    fake_phone.upload_mirror(
        http,
        phone,
        [
            {
                "id": card_id,
                "deck": "Algo",
                "front": "Qu'est-ce que FSRS ?",
                "back": "Un planificateur secret-xyz",
            },
            {
                "id": "old1",
                "deck": "Mes cartes",
                "front": "Capitale du Japon",
                "back": "Tokyo",
            },
        ],
    )
    assert call(http, access, "search_cards", query="japon")["cards"][0]["id"] == "old1"
    assert call(http, access, "search_cards", query="QU'EST-CE")["total_matches"] == 1
    fake_phone.upload_mirror(http, phone, [{"id": "e1", "deck": "x", "front": "L'Été", "back": "summer"},
                                           {"id": "old1", "deck": "Mes cartes", "front": "Capitale du Japon", "back": "Tokyo"}])
    assert call(http, access, "search_cards", query="ete")["cards"][0]["id"] == "e1"
    assert "error" in call(http, access, "update_card", id="nope", back="x")

    call(http, access, "update_card", id="old1", back="Tokyo (東京)")
    (update,) = fake_phone.pull(http, phone)
    assert {k: v for k, v in update.items() if k != "ts"} == {
        "op": "update", "id": "old1", "front": None, "back": "Tokyo (東京)", "deck": None}

def test_refresh_rotates_and_tampered_key_is_rejected(env):
    http, _, _ = env
    tokens, _ = connect(http)
    r = http.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": tokens["client_id"],
        },
    )
    assert r.status_code == 200, r.text
    fresh = r.json()
    assert fresh["refresh_token"] != tokens["refresh_token"]
    again = http.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": tokens["client_id"],
        },
    )
    assert again.status_code == 400 and again.json()["error"] == "invalid_grant"
    assert "id" in call(http, fresh["access_token"], "add_card", front="a", back="b")

    ident = fresh["access_token"].split(".")[0]
    forged = f"{ident}.{b64e(secrets.token_bytes(32))}"
    assert call(http, forged, "add_card", front="a", back="b").status_code == 401


def test_second_client_same_phone_and_revoke(env):
    http, _, _ = env
    first, phone = connect(http)
    second, phone2 = connect(
        http, state=phone, redirect="http://localhost:4567/callback"
    )
    assert phone2["device_id"] == phone["device_id"]
    call(http, second["access_token"], "add_card", front="from code", back="b")
    assert [o["front"] for o in fake_phone.pull(http, phone)] == ["from code"]

    auth = {"Authorization": f"Bearer {phone['device_id']}.{phone['device_secret']}"}
    assert len(http.get("/api/clients", headers=auth).json()["clients"]) == 2
    http.delete(f"/api/clients/{first['client_id']}", headers=auth)
    assert call(http, first["access_token"], "search_cards").status_code == 401
    assert "cards" in call(http, second["access_token"], "search_cards")


def test_claude_code_loopback_any_port(env):
    http, _, _ = env
    client_id = register(http, "http://localhost:1111/callback", name="Claude Code")
    tokens, _ = connect(
        http, redirect="http://localhost:2222/callback", client_id=client_id
    )
    assert tokens["access_token"]


def test_phone_api_requires_device_secret(env):
    http, _, _ = env
    _, phone = connect(http)
    bad = {"Authorization": f"Bearer {phone['device_id']}.wrong"}
    assert http.get("/api/inbox", headers=bad).status_code == 401


def test_link_page_and_assetlinks(env):
    http, _, _ = env
    assert "cardpass://pair" in http.get("/link").text
    r = http.get("/.well-known/assetlinks.json")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert {e["target"]["package_name"] for e in r.json()} == {"com.jg.flashpass.dev", "com.jg.flashpass"}


def test_phone_can_delete_all_its_data(env):
    http, app, _ = env
    tokens, phone = connect(http)
    call(http, tokens["access_token"], "add_card", front="a", back="b")
    fake_phone.upload_mirror(http, phone, [{"id": "x", "deck": "d", "front": "f", "back": "b"}])
    auth = {"Authorization": f"Bearer {phone['device_id']}.{phone['device_secret']}"}
    assert http.delete("/api/device", headers=auth).json() == {"ok": True}
    store = app.state.store
    for table in ("tokens", "inbox", "mirror", "devices"):
        assert store.one(f"SELECT COUNT(*) FROM {table}")[0] == 0, table
    assert call(http, tokens["access_token"], "search_cards").status_code == 401
    assert http.get("/api/inbox", headers=auth).status_code == 401
