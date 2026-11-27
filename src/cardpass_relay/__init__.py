import os


def main() -> None:
    import uvicorn

    from .app import create_app

    base = os.environ.get("RELAY_URL", "http://127.0.0.1:8787")
    app = create_app(base, os.environ.get("RELAY_DB", "relay.db"))
    # Single worker on purpose: pending authorization codes keep K in memory only.
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("RELAY_PORT", "8787")),
                proxy_headers=True, forwarded_allow_ips="127.0.0.1")
