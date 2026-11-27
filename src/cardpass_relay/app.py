"""CardPass relay: a remote MCP server (any MCP-capable assistant or agent) that
queues encrypted card operations for the CardPass Android app.

Privacy model ("encrypt on arrival / decrypt on request"):
- The phone generates a 256-bit key K at pairing. K travels inside every OAuth token the
  relay issues (token = "<id>.<K>"); the relay stores only sha256(id) and sha256(K).
- Card operations are encrypted with K as they arrive and stored as ciphertext. The phone's
  card copy (for search) is uploaded already encrypted with K.
- So at rest the relay cannot read anything; plaintext exists only in memory while a request
  carrying K is being handled. K never touches the disk (pending codes keep it in memory).
"""

import html
import unicodedata
import json
import secrets
import string
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import (
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response

from .store import Store, b64d, b64e, seal, sha, unseal

ACCESS_TTL = 3600
REFRESH_TTL = 90 * 24 * 3600
CODE_TTL = 600
PAIRING_TTL = 600
GUID_CHARS = string.ascii_letters + string.digits


def _fold(text: str) -> str:
    """Lowercase without accents: 'Été' -> 'ete'."""
    return "".join(c for c in unicodedata.normalize("NFD", text) if not unicodedata.combining(c)).lower()


class Client(OAuthClientInformationFull):
    """Accepts native clients' loopback redirects on any port (RFC 8252 §7.3)."""

    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        if redirect_uri is not None and redirect_uri not in (self.redirect_uris or []):
            u = urlparse(str(redirect_uri))
            if u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1"):
                for registered in self.redirect_uris or []:
                    r = urlparse(str(registered))
                    if (r.scheme, r.hostname, r.path) == (u.scheme, u.hostname, u.path):
                        return redirect_uri
        return super().validate_redirect_uri(redirect_uri)


@dataclass
class Pairing:
    secret: str
    client_id: str
    client_name: str
    params: AuthorizationParams
    created: float = field(default_factory=time.time)
    redirect: str | None = None


def _split(token: str) -> tuple[str, bytes] | None:
    """'<id>.<K>' -> (id, K), or None if malformed."""
    if token.count(".") != 1:
        return None
    ident, kb = token.split(".")
    try:
        k = b64d(kb)
    except ValueError:
        return None
    return (ident, k) if ident and len(k) == 32 else None


class Provider:
    def __init__(self, store: Store, base_url: str):
        self.store = store
        self.base = base_url
        self.pairings: dict[str, Pairing] = {}
        self.pending_k: dict[
            str, tuple[bytes, float]
        ] = {}  # code hash -> (K, expiry), memory only

    # --- Clients (dynamic registration) ---------------------------------------------

    async def get_client(self, client_id: str) -> Client | None:
        row = self.store.one("SELECT info FROM clients WHERE client_id = ?", client_id)
        return Client.model_validate_json(row[0]) if row else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        self.store.q(
            "INSERT OR REPLACE INTO clients (client_id, info) VALUES (?, ?)",
            client_info.client_id,
            client_info.model_dump_json(),
        )

    # --- Authorization = pairing with the phone ------------------------------------

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        now = time.time()
        for pid in [
            p for p, v in self.pairings.items() if now - v.created > PAIRING_TTL
        ]:
            del self.pairings[pid]
        pid = secrets.token_urlsafe(16)
        self.pairings[pid] = Pairing(
            secret=secrets.token_urlsafe(16),
            client_id=client.client_id or "",
            client_name=client.client_name or "MCP client",
            params=params,
        )
        return f"{self.base}/pair/{pid}"

    def pairing(self, pid: str) -> Pairing | None:
        p = self.pairings.get(pid)
        return p if p and time.time() - p.created <= PAIRING_TTL else None

    def approve(self, pid: str, device_id: str, k: bytes) -> str:
        p = self.pairings[pid]
        code = secrets.token_urlsafe(32)
        data = {
            "scopes": p.params.scopes or [],
            "code_challenge": p.params.code_challenge,
            "redirect_uri": str(p.params.redirect_uri),
            "redirect_uri_provided_explicitly": p.params.redirect_uri_provided_explicitly,
            "resource": p.params.resource,
        }
        expires = time.time() + CODE_TTL
        self.store.q(
            "INSERT INTO codes (code_hash, client_id, device_id, data, expires_at) VALUES (?, ?, ?, ?, ?)",
            sha(code),
            p.client_id,
            device_id,
            json.dumps(data),
            expires,
        )
        self.pending_k[sha(code)] = (k, expires)
        p.redirect = construct_redirect_uri(
            str(p.params.redirect_uri), code=code, state=p.params.state
        )
        return p.redirect

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ):
        row = self.store.one(
            "SELECT device_id, data, expires_at FROM codes WHERE code_hash = ? AND client_id = ?",
            sha(authorization_code),
            client.client_id,
        )
        if not row or row[2] < time.time():
            return None
        d = json.loads(row[1])
        return AuthorizationCode(
            code=authorization_code,
            scopes=d["scopes"],
            expires_at=row[2],
            client_id=client.client_id or "",
            code_challenge=d["code_challenge"],
            redirect_uri=AnyUrl(d["redirect_uri"]),
            redirect_uri_provided_explicitly=d["redirect_uri_provided_explicitly"],
            resource=d["resource"],
            subject=row[0],
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code
    ) -> OAuthToken:
        h = sha(authorization_code.code)
        self.store.q("DELETE FROM codes WHERE code_hash = ?", h)
        entry = self.pending_k.pop(h, None)
        if not entry or entry[1] < time.time():
            raise TokenError("invalid_grant", "authorization code expired, pair again")
        return self._issue(
            client,
            authorization_code.subject,
            authorization_code.scopes,
            authorization_code.resource,
            entry[0],
        )

    # --- Tokens ---------------------------------------------------------------------

    def _issue(
        self, client, device_id: str, scopes: list[str], resource: str | None, k: bytes
    ) -> OAuthToken:
        kb = b64e(k)
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = int(time.time())
        name = client.client_name or "MCP client"
        for ident, kind, ttl in (
            (access, "access", ACCESS_TTL),
            (refresh, "refresh", REFRESH_TTL),
        ):
            self.store.q(
                "INSERT INTO tokens (hash, kind, device_id, client_id, client_name, scopes, expires_at, resource) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                sha(ident),
                kind,
                device_id,
                client.client_id,
                name,
                " ".join(scopes),
                now + ttl,
                resource,
            )
        return OAuthToken(
            access_token=f"{access}.{kb}",
            expires_in=ACCESS_TTL,
            scope=" ".join(scopes) or None,
            refresh_token=f"{refresh}.{kb}",
        )

    def _token_row(self, token: str, kind: str):
        parts = _split(token)
        if not parts:
            return None
        ident, k = parts
        row = self.store.one(
            "SELECT t.device_id, t.client_id, t.scopes, t.expires_at, t.resource, d.k_check "
            "FROM tokens t JOIN devices d ON d.id = t.device_id WHERE t.hash = ? AND t.kind = ?",
            sha(ident),
            kind,
        )
        if not row or row[3] < time.time() or row[5] != sha(k):
            return None
        return row, k

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ):
        found = self._token_row(refresh_token, "refresh")
        if not found or found[0][1] != client.client_id:
            return None
        row, _ = found
        return RefreshToken(
            token=refresh_token,
            client_id=row[1],
            scopes=row[2].split(),
            expires_at=row[3],
            resource=row[4],
            subject=row[0],
        )

    async def exchange_refresh_token(
        self, client, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        ident, k = _split(refresh_token.token)  # type: ignore[misc]  # validated by load_refresh_token
        self.store.q("DELETE FROM tokens WHERE hash = ?", sha(ident))  # rotation
        return self._issue(
            client,
            refresh_token.subject or "",
            scopes or refresh_token.scopes,
            refresh_token.resource,
            k,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        found = self._token_row(token, "access")
        if not found:
            return None
        row, k = found
        return AccessToken(
            token=token,
            client_id=row[1],
            scopes=row[2].split(),
            expires_at=row[3],
            resource=row[4],
            subject=row[0],
            claims={"k": b64e(k)},
        )

    async def revoke_token(self, token) -> None:
        parts = _split(token.token)
        if parts:
            self.store.q("DELETE FROM tokens WHERE hash = ?", sha(parts[0]))


# --- Phone-side helpers ---------------------------------------------------------------


def _device_from(request: Request, store: Store) -> str | None:
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer ") or "." not in auth[7:]:
        return None
    device_id, secret = auth[7:].split(".", 1)
    row = store.one("SELECT secret_hash FROM devices WHERE id = ?", device_id)
    return device_id if row and secrets.compare_digest(row[0], sha(secret)) else None


def _caller() -> tuple[str, bytes]:
    token = get_access_token()
    if token is None or not token.subject or not token.claims:
        raise PermissionError("not authenticated")
    return token.subject, b64d(token.claims["k"])


def _cards(
    store: Store, device_id: str, k: bytes
) -> tuple[dict[str, dict], int | None]:
    """The phone's card copy with not-yet-synced operations applied on top."""
    cards: dict[str, dict] = {}
    updated = None
    row = store.one("SELECT data, updated FROM mirror WHERE device_id = ?", device_id)
    if row:
        for c in unseal(k, row[0]).get("cards", []):
            cards[c["id"]] = c
        updated = row[1]
    for (blob,) in store.q(
        "SELECT data FROM inbox WHERE device_id = ? ORDER BY id", device_id
    ):
        op = unseal(k, blob)
        card = cards.setdefault(op["id"], {"id": op["id"]})
        card.update(
            {
                key: op[key]
                for key in ("deck", "front", "back")
                if op.get(key) is not None
            }
        )
    return cards, updated


STYLE = """<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font-family:system-ui,sans-serif;max-width:460px;margin:40px auto;padding:0 16px;color:#1a1d24;background:#f7f8fa}
h1{font-size:1.4em}.qr{background:#fff;padding:12px;border-radius:12px;display:inline-block}
a.btn{display:inline-block;background:#ff5a0a;color:#fff;padding:12px 20px;border-radius:24px;text-decoration:none;font-weight:600}
.muted{color:#5c6370;font-size:.9em}</style>"""

PAIR_PAGE = """<!doctype html><html><head>{style}<title>Connect CardPass</title></head><body>
<h1>Connect CardPass to {client}</h1>
<p>Point your phone's camera at this code, then tap <b>Allow</b> in CardPass.</p>
<div class="qr">{qr}</div>
<p>On this phone already? <a class="btn" href="{app_link}">Open CardPass</a></p>
<p class="muted" id="s">Waiting for your phone… (expires in 10 minutes)</p>
<script>
setInterval(async () => {{
  const r = await fetch("{status_url}"); const j = await r.json();
  if (j.status === "approved") {{ document.getElementById("s").textContent = "Approved, returning…"; location.href = j.redirect; }}
  if (j.status === "expired") document.getElementById("s").textContent = "Expired. Start the connection again from your assistant.";
}}, 1500);
</script></body></html>"""

# Opened when the phone's camera follows the QR link but Android did not hand it to the app.
LINK_PAGE = """<!doctype html><html><head>{style}<title>Open CardPass</title></head><body>
<h1>Open CardPass</h1>
<p><a class="btn" id="o" href="#">Open CardPass</a></p>
<p class="muted">CardPass not installed? Get it on Google Play, then scan the code again.</p>
<script>document.getElementById("o").href = "cardpass://pair" + location.hash;</script>
</body></html>"""

# App Links: lets Android open CardPass directly from the QR link. Play builds are signed
# by Google (app signing key); staging is signed with the debug key.
APP_SIGNERS = {
    "com.jg.flashpass.dev": ["D6:D9:0E:F0:91:31:C6:0A:06:1B:F8:3F:77:A3:9E:23:28:7C:B1:96:6F:3D:62:8D:4B:0F:E6:7C:34:C8:B1:11"],
    "com.jg.flashpass": ["84:77:EF:6A:6F:95:01:BA:8C:15:49:92:AB:70:97:93:77:F6:7C:3C:9A:26:3E:09:DC:14:01:C6:66:64:7D:14"],
}


def create_app(base_url: str, db_path: str, allowed_hosts: list[str] | None = None):
    import segno

    store = Store(db_path)
    provider = Provider(store, base_url)
    server = MCPServer(
        name="CardPass",
        instructions=(
            "CardPass is the user's flashcard app on their Android phone; every card is a note they "
            "want to remember (front = question or title, back = answer or content). Use add_card to "
            "save something, search_cards to find existing cards, update_card to change one. Cards "
            "reach the phone at its next sync."
        ),
        auth_server_provider=provider,
        auth=AuthSettings(
            issuer_url=base_url,
            resource_server_url=f"{base_url}/mcp",
            client_registration_options=ClientRegistrationOptions(enabled=True),
            revocation_options=RevocationOptions(enabled=True),
            validate_token_resource=False,  # this server only issues tokens for itself
        ),
    )

    @server.tool()
    def add_card(
        front: str, back: str, deck: str | None = None, image_url: str | None = None
    ) -> dict:
        """Save a new card to the user's CardPass phone app.

        front: the question, prompt or title. back: the answer or the content to remember
        (plain text, line breaks allowed; put the source link here if there is one).
        deck: deck name, created if missing; omit to use the phone's default deck.
        image_url: optional public image URL, downloaded by the phone and shown on the back.
        Returns the card id, which update_card accepts.
        """
        device_id, k = _caller()
        card_id = "".join(secrets.choice(GUID_CHARS) for _ in range(10))
        op = {
            "op": "add",
            "id": card_id,
            "front": front,
            "back": back,
            "deck": deck,
            "image_url": image_url,
            "ts": int(time.time()),
        }
        store.q(
            "INSERT INTO inbox (device_id, data, created) VALUES (?, ?, ?)",
            device_id,
            seal(k, op),
            int(time.time()),
        )
        return {
            "id": card_id,
            "status": "queued, appears on the phone at its next sync",
        }

    @server.tool()
    def update_card(
        id: str,
        front: str | None = None,
        back: str | None = None,
        deck: str | None = None,
    ) -> dict:
        """Change an existing card (fields left empty stay as they are). Get the id from
        add_card or search_cards. Only cards created in CardPass can be edited, not imported Anki decks."""
        device_id, k = _caller()
        cards, updated = _cards(store, device_id, k)
        if updated is not None and id not in cards:
            return {"error": f"no card with id {id}; use search_cards to find it"}
        op = {
            "op": "update",
            "id": id,
            "front": front,
            "back": back,
            "deck": deck,
            "ts": int(time.time()),
        }
        store.q(
            "INSERT INTO inbox (device_id, data, created) VALUES (?, ?, ?)",
            device_id,
            seal(k, op),
            int(time.time()),
        )
        return {"id": id, "status": "update queued, applied at the phone's next sync"}

    @server.tool()
    def search_cards(query: str = "", limit: int = 20) -> dict:
        """Find the user's CardPass cards whose front, back or deck contain all the words of
        query (ignoring case and accents). Empty query lists cards. Returns ids usable with update_card."""
        device_id, k = _caller()
        cards, updated = _cards(store, device_id, k)
        words = _fold(query).split()
        hits = [c for c in cards.values()
                if all(w in _fold(" ".join(str(c.get(f, "")) for f in ("front", "back", "deck"))) for w in words)]
        result: dict = {
            "total_matches": len(hits),
            "cards": hits[: max(1, min(limit, 100))],
        }
        if updated is None:
            result["note"] = (
                "the phone has not uploaded its cards yet; only cards added through this connector are listed"
            )
        return result

    # --- Pairing pages (browser) and endpoint (phone) ---------------------------------

    @server.custom_route("/pair/{pid}", methods=["GET"])
    async def pair_page(request: Request) -> Response:
        pid = request.path_params["pid"]
        p = provider.pairing(pid)
        if not p:
            return HTMLResponse("<p>This connection request expired. Start again from your assistant.</p>", 404)
        # The link carries only "pid.secret"; the phone pins the relay host and asks it for the rest.
        token = f"{pid}.{p.secret}"
        return HTMLResponse(PAIR_PAGE.format(
            style=STYLE, client=html.escape(p.client_name),
            qr=segno.make(f"{base_url}/link#{token}", error="m").svg_inline(scale=6),
            app_link=f"cardpass://pair#{token}", status_url=f"{base_url}/pair/{pid}/status"))

    @server.custom_route("/link", methods=["GET"])
    async def link_page(request: Request) -> Response:
        return HTMLResponse(LINK_PAGE.format(style=STYLE))

    @server.custom_route("/.well-known/assetlinks.json", methods=["GET"])
    async def assetlinks(request: Request) -> Response:
        return JSONResponse([
            {"relation": ["delegate_permission/common.handle_all_urls"],
             "target": {"namespace": "android_app", "package_name": pkg, "sha256_cert_fingerprints": fps}}
            for pkg, fps in APP_SIGNERS.items() if fps])

    @server.custom_route("/pair/{pid}/info", methods=["POST"])
    async def pair_info(request: Request) -> Response:
        p = provider.pairing(request.path_params["pid"])
        body = await request.json()
        if not p or p.redirect or not secrets.compare_digest(str(body.get("secret", "")), p.secret):
            return JSONResponse({"error": "invalid or expired pairing"}, 400)
        return JSONResponse({"client": p.client_name, "redirect_host": urlparse(str(p.params.redirect_uri)).hostname})

    @server.custom_route("/pair/{pid}/status", methods=["GET"])
    async def pair_status(request: Request) -> Response:
        p = provider.pairing(request.path_params["pid"])
        if not p:
            return JSONResponse({"status": "expired"})
        return JSONResponse(
            {"status": "approved", "redirect": p.redirect}
            if p.redirect
            else {"status": "pending"}
        )

    @server.custom_route("/pair/{pid}", methods=["POST"])
    async def pair_approve(request: Request) -> Response:
        pid = request.path_params["pid"]
        p = provider.pairing(pid)
        body = await request.json()
        if (
            not p
            or p.redirect
            or not secrets.compare_digest(str(body.get("secret", "")), p.secret)
        ):
            return JSONResponse({"error": "invalid or expired pairing"}, 400)
        try:
            k = b64d(body["k"])
            device_secret = str(body["device_secret"])
        except (KeyError, ValueError):
            return JSONResponse({"error": "missing k or device_secret"}, 400)
        if len(k) != 32 or len(device_secret) < 32:
            return JSONResponse({"error": "bad key"}, 400)
        device_id = body.get("device_id")
        if device_id:
            row = store.one(
                "SELECT secret_hash, k_check FROM devices WHERE id = ?", device_id
            )
            if (
                not row
                or not secrets.compare_digest(row[0], sha(device_secret))
                or row[1] != sha(k)
            ):
                return JSONResponse({"error": "unknown device"}, 404)
        else:
            device_id = secrets.token_urlsafe(12)
            store.q(
                "INSERT INTO devices (id, secret_hash, k_check, created) VALUES (?, ?, ?, ?)",
                device_id,
                sha(device_secret),
                sha(k),
                int(time.time()),
            )
        provider.approve(pid, device_id, k)
        return JSONResponse({"device_id": device_id})

    # --- Phone API (Bearer <device_id>.<device_secret>) --------------------------------

    @server.custom_route("/api/inbox", methods=["GET"])
    async def inbox(request: Request) -> Response:
        device_id = _device_from(request, store)
        if not device_id:
            return JSONResponse({"error": "unauthorized"}, 401)
        rows = store.q(
            "SELECT id, data FROM inbox WHERE device_id = ? ORDER BY id LIMIT 500",
            device_id,
        )
        return JSONResponse({"items": [{"id": i, "data": b64e(d)} for i, d in rows]})

    @server.custom_route("/api/inbox/ack", methods=["POST"])
    async def inbox_ack(request: Request) -> Response:
        device_id = _device_from(request, store)
        if not device_id:
            return JSONResponse({"error": "unauthorized"}, 401)
        for i in (await request.json()).get("ids", []):
            store.q(
                "DELETE FROM inbox WHERE id = ? AND device_id = ?", int(i), device_id
            )
        return JSONResponse({"ok": True})

    @server.custom_route("/api/mirror", methods=["PUT"])
    async def mirror(request: Request) -> Response:
        device_id = _device_from(request, store)
        if not device_id:
            return JSONResponse({"error": "unauthorized"}, 401)
        data = b64d((await request.json())["data"])
        store.q(
            "INSERT OR REPLACE INTO mirror (device_id, data, updated) VALUES (?, ?, ?)",
            device_id,
            data,
            int(time.time()),
        )
        return JSONResponse({"ok": True})

    @server.custom_route("/api/clients", methods=["GET"])
    async def clients(request: Request) -> Response:
        device_id = _device_from(request, store)
        if not device_id:
            return JSONResponse({"error": "unauthorized"}, 401)
        rows = store.q(
            "SELECT DISTINCT client_id, client_name FROM tokens WHERE device_id = ? AND kind = 'refresh' "
            "AND expires_at > ?",
            device_id,
            int(time.time()),
        )
        return JSONResponse({"clients": [{"id": c, "name": n} for c, n in rows]})

    @server.custom_route("/api/clients/{client_id}", methods=["DELETE"])
    async def revoke_client(request: Request) -> Response:
        device_id = _device_from(request, store)
        if not device_id:
            return JSONResponse({"error": "unauthorized"}, 401)
        store.q(
            "DELETE FROM tokens WHERE device_id = ? AND client_id = ?",
            device_id,
            request.path_params["client_id"],
        )
        return JSONResponse({"ok": True})

    @server.custom_route("/api/device", methods=["DELETE"])
    async def delete_device(request: Request) -> Response:
        """Self-service deletion: everything the relay holds for this phone."""
        device_id = _device_from(request, store)
        if not device_id:
            return JSONResponse({"error": "unauthorized"}, 401)
        for table, column in (("tokens", "device_id"), ("codes", "device_id"), ("inbox", "device_id"),
                              ("mirror", "device_id"), ("devices", "id")):
            store.q(f"DELETE FROM {table} WHERE {column} = ?", device_id)
        return JSONResponse({"ok": True})

    host = urlparse(base_url).netloc
    app = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            allowed_hosts=allowed_hosts or [host, "127.0.0.1:*", "localhost:*"],
            allowed_origins=[base_url],
        ),
    )
    app.state.provider = provider
    app.state.store = store
    return app
