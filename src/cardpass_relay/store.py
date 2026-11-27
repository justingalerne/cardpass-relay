"""SQLite storage. Never holds card text or the phone key K: only hashes and ciphertext."""

import base64
import hashlib
import json
import os
import sqlite3
import threading

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (client_id TEXT PRIMARY KEY, info TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, k_check TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tokens (
    hash TEXT PRIMARY KEY, kind TEXT NOT NULL, device_id TEXT NOT NULL, client_id TEXT NOT NULL,
    client_name TEXT NOT NULL, scopes TEXT NOT NULL, expires_at INTEGER NOT NULL, resource TEXT);
CREATE TABLE IF NOT EXISTS codes (
    code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, device_id TEXT NOT NULL,
    data TEXT NOT NULL, expires_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS inbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL, data BLOB NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mirror (device_id TEXT PRIMARY KEY, data BLOB NOT NULL, updated INTEGER NOT NULL);
"""


def sha(value: str | bytes) -> str:
    return hashlib.sha256(
        value.encode() if isinstance(value, str) else value
    ).hexdigest()


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def seal(k: bytes, obj) -> bytes:
    """AES-256-GCM, output = 12-byte nonce || ciphertext || 16-byte tag (same layout on Android)."""
    nonce = os.urandom(12)
    return nonce + AESGCM(k).encrypt(
        nonce, json.dumps(obj, ensure_ascii=False).encode(), None
    )


def unseal(k: bytes, blob: bytes):
    return json.loads(AESGCM(k).decrypt(blob[:12], blob[12:], None))


class Store:
    def __init__(self, path: str):
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._lock = threading.Lock()
        self._db.executescript(SCHEMA)

    def q(self, sql: str, *args) -> list[tuple]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def one(self, sql: str, *args) -> tuple | None:
        rows = self.q(sql, *args)
        return rows[0] if rows else None
