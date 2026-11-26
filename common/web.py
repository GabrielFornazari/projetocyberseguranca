import hashlib
import json
import os
import secrets
import sqlite3
import ssl
from contextlib import closing, contextmanager
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from common.views import render_page


def configure():
    for line in Path(".env").read_text().splitlines() if Path(".env").exists() else []:
        if line.strip() and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip())


def settings():
    configure()
    issuer = os.getenv("AUTH_ISSUER", "https://127.0.0.1:8444")
    callback = os.getenv("OIDC_REDIRECT_URI", "https://localhost:8443/callback")
    for url, path in ((issuer, ""), (callback, "/callback")):
        parts = urlsplit(url)
        if (parts.scheme != "https" or not parts.hostname or parts.path != path
                or parts.username or parts.password or parts.query or parts.fragment):
            raise SystemExit("Configure URLs HTTPS para o emissor e o callback.")
    secret = os.getenv("OIDC_CLIENT_SECRET", "")
    if len(secret) < 32:
        raise SystemExit("Configure OIDC_CLIENT_SECRET com pelo menos 32 caracteres.")
    return issuer, callback, os.getenv("OIDC_CLIENT_ID", "app-cybersecurity-33506"), secret


@contextmanager
def database(path, write=False):
    with closing(sqlite3.connect(path, timeout=10)) as conn, conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        if write:
            conn.execute("BEGIN IMMEDIATE")
        yield conn


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def equal(left, right):
    return secrets.compare_digest(left.encode(), right.encode())


def cookie(name, value, age):
    return f"{name}={value}; Max-Age={age}; Path=/; HttpOnly; Secure; SameSite=Lax"


class WebHandler(BaseHTTPRequestHandler):
    brand = ""
    theme = "light"
    server_version = "Cyber33506"
    form_origins = "'self'"

    def log_request(self, code="-", size="-"):
        self.log_message("%s %s %s", self.command, self.route, code)

    @property
    def route(self):
        return urlsplit(self.path).path

    def send(self, status, body=b"", content_type="text/html; charset=utf-8", headers=()):
        self.send_response(status)
        for name, value in (
            ("Content-Type", content_type), ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store"), ("Pragma", "no-cache"),
            ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff"),
            ("Content-Security-Policy", "default-src 'none'; style-src https://cdn.jsdelivr.net; "
             f"form-action {self.form_origins}; base-uri 'none'; frame-ancestors 'none'"),
            *headers,
        ):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def json(self, data, status=200, headers=()):
        self.send(status, json.dumps(data, ensure_ascii=False).encode(), "application/json", headers)

    def page(self, title, template, status=200, headers=(), **context):
        document = render_page(template, title, self.brand, self.theme, context)
        self.send(status, document.encode("utf-8"), headers=headers)

    def problem(self, message, status=400, headers=()):
        self.page("Não foi possível continuar", "common/problem", status, headers, message=message)

    def redirect(self, location, *cookies):
        self.send(302, headers=(("Location", location), *(("Set-Cookie", item) for item in cookies)))

    def get_cookie(self, name):
        try:
            item = SimpleCookie(self.headers.get("Cookie", "")).get(name)
            return item.value if item else ""
        except CookieError:
            return ""

    def parameters(self, posted=False):
        raw = urlsplit(self.path).query
        if posted:
            if self.headers.get_content_type() != "application/x-www-form-urlencoded":
                raise ValueError("Formato inválido")
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 16384:
                raise ValueError("Corpo inválido")
            raw = self.rfile.read(size).decode()
        values = parse_qs(raw, keep_blank_values=True, max_num_fields=32, errors="strict")
        if any(len(items) != 1 for items in values.values()):
            raise ValueError("Parâmetro repetido")
        return {name: items[0] for name, items in values.items()}

    def do_GET(self):
        self.dispatch(False)

    def do_POST(self):
        self.dispatch(True)

    def dispatch(self, posted):
        handler = self.routes.get((posted, self.route))
        if handler is None:
            return self.problem("Página não encontrada.", 404)
        try:
            getattr(self, handler)()
        except ValueError:
            self.problem("Requisição inválida.")


def serve(handler, url):
    address = urlsplit(url)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(os.getenv("TLS_CERT", "var/localhost.crt"),
                            os.getenv("TLS_KEY", "var/localhost.key"))
    host = os.getenv("BIND_HOST", "127.0.0.1")
    with ThreadingHTTPServer((host, address.port or 443), handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        print(f"{handler.brand} em {address.scheme}://{address.netloc}", flush=True)
        server.serve_forever()
