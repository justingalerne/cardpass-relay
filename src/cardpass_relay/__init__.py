import os
from urllib.parse import urlparse


def main() -> None:
    import uvicorn

    from .app import create_app

    base = os.environ.get("RELAY_URL", "http://127.0.0.1:8787")
    # Anciennes adresses encore acceptees (ex. cardpass-justin.duckdns.org pour l'app 3.0.0).
    aliases = [h for h in os.environ.get("RELAY_ALIASES", "").split(",") if h]
    hosts = [urlparse(base).netloc, *aliases, "127.0.0.1:*", "localhost:*"]
    app = create_app(base, os.environ.get("RELAY_DB", "relay.db"), allowed_hosts=hosts)
    # Single worker on purpose: pending authorization codes keep K in memory only.
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("RELAY_PORT", "8787")),
                proxy_headers=True, forwarded_allow_ips="127.0.0.1")
