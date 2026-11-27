"""Stand-in for the CardPass phone, to test the relay before/without the Android app.

  uv run python tools/fake_phone.py pair <pairing link: https://…/link#pid.secret or cardpass://pair#pid.secret>
  uv run python tools/fake_phone.py inbox          # fetch, decrypt, print, ack
  uv run python tools/fake_phone.py mirror cards.json   # upload [{"id","deck","front","back"}]

State (device id, device secret, key K) is kept in fake_phone.json next to this script.
"""

import json
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from cardpass_relay.store import b64d, b64e, seal, unseal  # noqa: E402

STATE = Path(__file__).with_name("fake_phone.json")


RELAY = "https://cardpass-justin.duckdns.org"  # pinned, like the app: never taken from the link


def parse_link(link: str) -> tuple[str, str]:
    """'…#pid.secret' -> (pid, secret)."""
    pid, secret = link.strip().rsplit("#", 1)[-1].split(".", 1)
    return pid, secret


def info(http, relay: str, pid: str, secret: str) -> dict:
    r = http.post(f"{relay}/pair/{pid}/info", json={"secret": secret})
    r.raise_for_status()
    return r.json()


def approve(http, relay: str, pid: str, secret: str, state: dict | None) -> dict:
    """Approve a pairing; creates the phone identity (device secret + K) on first use."""
    state = state or {"device_secret": secrets.token_urlsafe(32), "k": b64e(os.urandom(32))}
    body = {"secret": secret, "device_secret": state["device_secret"], "k": state["k"]}
    if state.get("device_id"):
        body["device_id"] = state["device_id"]
    r = http.post(f"{relay}/pair/{pid}", json=body)
    r.raise_for_status()
    return {**state, "relay": relay, "device_id": r.json()["device_id"]}


def _auth(state: dict) -> dict:
    return {"Authorization": f"Bearer {state['device_id']}.{state['device_secret']}"}


def pull(http, state: dict) -> list[dict]:
    r = http.get(f"{state['relay']}/api/inbox", headers=_auth(state))
    r.raise_for_status()
    items = r.json()["items"]
    k = b64d(state["k"])
    ops = [unseal(k, b64d(i["data"])) for i in items]
    if items:
        http.post(
            f"{state['relay']}/api/inbox/ack",
            headers=_auth(state),
            json={"ids": [i["id"] for i in items]},
        ).raise_for_status()
    return ops


def upload_mirror(http, state: dict, cards: list[dict]) -> None:
    blob = seal(b64d(state["k"]), {"cards": cards})
    http.put(
        f"{state['relay']}/api/mirror", headers=_auth(state), json={"data": b64e(blob)}
    ).raise_for_status()


if __name__ == "__main__":
    import httpx

    state = json.loads(STATE.read_text()) if STATE.exists() else None
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    with httpx.Client(timeout=15) as http:
        if cmd == "pair":
            pid, secret = parse_link(sys.argv[2])
            i = info(http, RELAY, pid, secret)
            print(f"Allow {i['client']} (returns to {i['redirect_host']})")
            state = approve(http, RELAY, pid, secret, state)
            STATE.write_text(json.dumps(state))
            STATE.chmod(0o600)
            print("paired, device", state["device_id"])
        elif cmd == "inbox" and state:
            for op in pull(http, state):
                print(json.dumps(op, ensure_ascii=False))
        elif cmd == "mirror" and state:
            upload_mirror(http, state, json.loads(Path(sys.argv[2]).read_text()))
            print("mirror uploaded")
        else:
            print(__doc__)
