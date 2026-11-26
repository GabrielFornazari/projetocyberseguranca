from pathlib import Path

from common.security import now, random_token
from common.web import database, digest

FLOW_AGE = 600
IDLE = 1800
ABSOLUTE = 28800


def init_db(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).touch(mode=0o600, exist_ok=True)
    with database(path) as conn:
        conn.executescript("""
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY, user_name TEXT UNIQUE NOT NULL, full_name TEXT NOT NULL,
                oidc_iss TEXT NOT NULL, oidc_sub TEXT NOT NULL, role TEXT NOT NULL
                CHECK(role IN ('admin','user')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(oidc_iss, oidc_sub)
            );
            CREATE TABLE IF NOT EXISTS flows (
                sid TEXT PRIMARY KEY, state TEXT NOT NULL, nonce TEXT NOT NULL,
                verifier TEXT NOT NULL, expires INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                sid TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), csrf TEXT NOT NULL,
                started INTEGER NOT NULL, touched INTEGER NOT NULL
            );
        """)


def save_flow(path, previous_flow, sid, state, nonce, verifier):
    current = now()
    with database(path, write=True) as conn:
        conn.execute("DELETE FROM flows WHERE expires<=? OR sid=?", (current, digest(previous_flow)))
        conn.execute("INSERT INTO flows VALUES(?,?,?,?,?)",
                     (digest(sid), state, nonce, verifier, current + FLOW_AGE))


def consume_flow(path, sid):
    key = digest(sid)
    with database(path, write=True) as conn:
        flow = conn.execute("SELECT * FROM flows WHERE sid=?", (key,)).fetchone()
        conn.execute("DELETE FROM flows WHERE sid=?", (key,))
    return flow


def create_session(path, previous_session, claims):
    sid, csrf = random_token(), random_token()
    current = now()
    with database(path, write=True) as conn:
        user = conn.execute("SELECT id FROM users WHERE oidc_iss=? AND oidc_sub=?",
                            (claims["iss"], claims["sub"])).fetchone()
        if user:
            user_id = user["id"]
            conn.execute("UPDATE users SET full_name=?, role=? WHERE id=?",
                         (claims["name"], claims["role"], user_id))
        else:
            username = "oidc-" + digest(claims["iss"] + "\0" + claims["sub"])
            user_id = conn.execute("""INSERT INTO users(user_name,full_name,oidc_iss,oidc_sub,role)
                                     VALUES(?,?,?,?,?)""",
                                   (username, claims["name"], claims["iss"], claims["sub"],
                                    claims["role"])).lastrowid
        conn.execute("DELETE FROM sessions WHERE sid=? OR started<=? OR touched<=?",
                     (digest(previous_session), current - ABSOLUTE, current - IDLE))
        conn.execute("INSERT INTO sessions VALUES(?,?,?,?,?)", (digest(sid), user_id, csrf, current, current))
    return sid

def find_session(path, raw):
    if not raw:
        return None
    current = now()
    key = digest(raw)
    with database(path, write=True) as conn:
        row = conn.execute("""SELECT sessions.*, users.full_name, users.user_name, users.role
                              FROM sessions JOIN users ON users.id=sessions.user_id
                              WHERE sid=? AND started>? AND touched>?""",
                           (key, current - ABSOLUTE, current - IDLE)).fetchone()
        if row:
            conn.execute("UPDATE sessions SET touched=? WHERE sid=?", (current, key))
    return row

def end_session(path, session_hash, flow_sid):
    with database(path, write=True) as conn:
        conn.execute("DELETE FROM sessions WHERE sid=?", (session_hash,))
        conn.execute("DELETE FROM flows WHERE sid=?", (digest(flow_sid),))
