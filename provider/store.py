import re
import sqlite3
from pathlib import Path

import bcrypt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from common.security import now, public_jwk, random_token
from common.web import database, digest


class Store:
    def __init__(self, path, client_id, secret, callback):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).touch(mode=0o600, exist_ok=True)
        with database(path) as conn:
            conn.executescript("""
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS users (
                    sub TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                    password_hash BLOB NOT NULL, full_name TEXT NOT NULL,
                    email TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','user'))
                );
                CREATE TABLE IF NOT EXISTS clients (
                    client_id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    sid TEXT PRIMARY KEY, sub TEXT REFERENCES users(sub),
                    csrf TEXT NOT NULL, pending TEXT, expires INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS attempts (
                    address TEXT PRIMARY KEY, started INTEGER NOT NULL, count INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS grants (
                    code TEXT PRIMARY KEY, client_id TEXT REFERENCES clients(client_id),
                    redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL,
                    sub TEXT REFERENCES users(sub), nonce TEXT NOT NULL, scope TEXT NOT NULL,
                    expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0,
                    revoked INTEGER NOT NULL DEFAULT 0, access_hash TEXT UNIQUE,
                    access_expires INTEGER
                );
                CREATE TABLE IF NOT EXISTS signing_keys (
                    kid TEXT PRIMARY KEY, public_json TEXT NOT NULL,
                    private_pem BLOB, publish_until INTEGER
                );
            """)
        with database(path, write=True) as conn:
            conn.execute("""
                INSERT INTO clients(client_id, secret_hash, redirect_uri) VALUES(?,?,?)
                ON CONFLICT(client_id) DO UPDATE SET secret_hash=excluded.secret_hash,
                    redirect_uri=excluded.redirect_uri
                """, (client_id, digest(secret), callback))
            if not conn.execute("SELECT 1 FROM signing_keys WHERE private_pem IS NOT NULL").fetchone():
                self.rotate_key(conn)

    def rotate_key(self, conn):
        import json

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        kid = random_token(16)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        conn.execute("""UPDATE signing_keys SET private_pem=NULL, publish_until=?
                        WHERE private_pem IS NOT NULL""", (now() + 960,))
        conn.execute("INSERT INTO signing_keys VALUES(?,?,?,NULL)",
                     (kid, json.dumps(public_jwk(key, kid)), pem))
        return kid

    def create_user(self, username, password, name, email, role="user"):
        username, name, email = username.strip().lower(), name.strip(), email.strip()
        if (not re.fullmatch(r"[a-z0-9_.-]{3,40}", username) or not 1 <= len(name) <= 120
                or len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email)
                or not 12 <= len(password.encode()) <= 72):
            raise ValueError("Informe usuário de 3 a 40 caracteres, nome, e-mail e senha de 12 a 72 bytes.")
        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
        sub = random_token()
        try:
            with database(self.path, write=True) as conn:
                conn.execute("INSERT INTO users VALUES(?,?,?,?,?,?)",
                             (sub, username, password_hash, name, email, role))
        except sqlite3.IntegrityError as error:
            raise ValueError("Nome de usuário indisponível.") from error
        return sub

    def allow_attempt(self, address):
        current = now()
        with database(self.path, write=True) as conn:
            conn.execute("DELETE FROM attempts WHERE started <= ?", (current - 60,))
            row = conn.execute("SELECT count FROM attempts WHERE address=?", (address,)).fetchone()
            if row and row["count"] >= 5:
                return False
            conn.execute("""INSERT INTO attempts VALUES(?,?,1)
                            ON CONFLICT(address) DO UPDATE SET count=count+1""", (address, current))
            return True
