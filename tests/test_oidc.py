"""Verificações defensivas com SQLite temporário e requisições HTTP em memória."""
import io
import json
import re
import unittest
from email import policy
from email.parser import BytesParser
from http.cookies import SimpleCookie
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlencode, urlsplit

import bcrypt
from cryptography.hazmat.primitives.asymmetric import rsa

from client.oidc import OIDC
from client.server import Client, init_db
from common.security import b64u, jwt_encode, jwt_parts, now, public_jwk, random_token
from common.web import database
from provider.server import Provider
from provider.store import Store

ISSUER = "https://127.0.0.1:8444"
APP = "https://localhost:8443"
CALLBACK = APP + "/callback"
CLIENT_ID = "app-cybersecurity-33506"


class Response:
    def __init__(self, raw):
        head, self.body = raw.split(b"\r\n\r\n", 1)
        status, headers = head.split(b"\r\n", 1)
        self.status = int(status.split()[1])
        self.headers = BytesParser(policy=policy.HTTP).parsebytes(headers)
        self.location = self.headers.get("Location")

    def json(self):
        return json.loads(self.body)

    def csrf(self):
        return re.search(rb'name="csrf" value="([^"]+)"', self.body)[1].decode()


class Browser:
    def __init__(self, provider, client):
        self.handlers = {urlsplit(ISSUER).netloc: provider, urlsplit(APP).netloc: client}
        self.cookies = {}

    def request(self, url, form=None, token=None, browser=True):
        target = urlsplit(url)
        origin = target.netloc
        path = target.path + ("?" + target.query if target.query else "")
        data = b"" if form is None else urlencode(form).encode()
        method = "GET" if form is None else "POST"
        lines = [f"{method} {path} HTTP/1.1", f"Host: {origin}", "Connection: close"]
        if form is not None:
            lines.extend(("Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(data)}"))
        if browser:
            values = self.cookies.setdefault(origin, {})
            lines.append("Cookie: " + "; ".join(f"{key}={value}" for key, value in values.items()))
        if token:
            lines.append("Authorization: Bearer " + token)
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode() + data
        stream = io.BytesIO()
        handler_cls = self.handlers[origin]
        handler = handler_cls.__new__(handler_cls)
        handler.rfile, handler.wfile = io.BytesIO(raw), stream
        handler.client_address = ("127.0.0.1", 0)
        handler.handle()
        response = Response(stream.getvalue())
        if browser:
            for header in response.headers.get_all("Set-Cookie", []):
                for name, value in SimpleCookie(header).items():
                    if value["max-age"] == "0":
                        values.pop(name, None)
                    else:
                        values[name] = value.value
        return response


class LocalOIDC(OIDC):
    calls = []

    def request(self, url, form=None, token=None):
        self.calls.append(url)
        response = self.transport.request(url, form, token, browser=False)
        if response.status != 200:
            raise ValueError("Falha na comunicação OIDC")
        return response.json()


class ProtocolTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        secret = random_token()
        store = Store(root / "provider.sqlite3", CLIENT_ID, secret, CALLBACK)
        self.path_db = root / "client.sqlite3"
        init_db(self.path_db)
        self.oidc = LocalOIDC(ISSUER, CALLBACK, CLIENT_ID, secret, log_parts=True)
        self.oidc.calls = []
        self.provider = type("TestProvider", (Provider,), {
            "issuer": ISSUER, "callback": CALLBACK, "store": store,
            "dummy_hash": bcrypt.hashpw(random_token().encode(), bcrypt.gensalt(12)),
            "log_message": lambda *args: None,
        })
        client = type("TestClient", (Client,), {
            "oidc": self.oidc, "path_db": self.path_db, "log_message": lambda *args: None,
        })
        self.browser = Browser(self.provider, client)
        self.oidc.transport = self.browser
        self.request = self.browser.request
        self.password = random_token()

    def report(self, number, evidence):
        print(f"{number:02d} OK | {evidence}", flush=True)

    def test_provider_login_then_portal_authorization(self):
        self.provider.store.create_user(
            "marina", self.password, "Marina Teste", "marina@example.com",
        )
        login_url = ISSUER + "/entrar"
        login = self.request(login_url)
        self.assertEqual(login.status, 200)
        self.assertIn(b'action="/entrar"', login.body)
        credentials = {"username": "marina", "password": self.password}
        self.assertEqual(self.request(login_url, credentials).status, 400)
        signed_in = self.request(login_url, credentials | {"csrf": login.csrf()})
        self.assertEqual((signed_in.status, signed_in.location), (302, "/"))
        self.assertIn(b"Marina Teste", self.request(ISSUER + "/").body)
        self.assertFalse(self.oidc.calls)

        token_page = self.request(ISSUER + "/token")
        self.assertEqual((token_page.status, token_page.headers["Allow"], token_page.body), (405, "POST", b""))
        consent = self.request(self.request(APP + "/entrar").location)
        self.assertIn(b"Autorizar acesso", consent.body)
        callback = self.request(ISSUER + "/authorize", {"csrf": consent.csrf(), "action": "allow"})
        with self.assertLogs(level="INFO"):
            self.assertEqual(self.request(callback.location).location, "/conta")
        self.assertIn(ISSUER + "/token", self.oidc.calls)

    def test_protocol(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwks = [public_jwk(key, "teste")]
        timestamp = now()
        claims = {"iss": ISSUER, "sub": "sujeito-de-teste", "aud": CLIENT_ID, "azp": CLIENT_ID,
                  "exp": timestamp + 900, "iat": timestamp, "nonce": "nonce-de-teste",
                  "name": "Pessoa de Teste", "role": "user"}
        nonce = claims["nonce"]
        signed = jwt_encode(claims, key, "teste")
        self.assertEqual(self.oidc.validate(signed, nonce, jwks), claims)
        for number, alg in ((1, "none"), (2, "HS256")):
            header = b64u(json.dumps({"alg": alg, "kid": "teste"}).encode())
            token = header + "." + signed.split(".")[1] + "."
            with self.assertRaisesRegex(ValueError, "^algoritmo$"):
                self.oidc.validate(token, nonce, jwks)
            self.report(number, f"política de algoritmo rejeitou {alg} antes de usar qualquer chave")
        for number, field, value in (
            (3, "aud", "outro-cliente"), (4, "iss", "https://outro.example"),
            (5, "exp", timestamp - 1), (6, "iat", timestamp + 360), (7, "nonce", "diferente"),
        ):
            with self.assertRaisesRegex(ValueError, "^" + field + "$"):
                self.oidc.validate(jwt_encode(claims | {field: value}, key, "teste"), nonce, jwks)
            self.report(number, f"claim {field} rejeitado em fixture RS256")

        multi = claims | {"aud": [CLIENT_ID, "outro"]}
        self.assertEqual(self.oidc.validate(jwt_encode(multi, key, "teste"), nonce, jwks), multi)
        for invalid in (multi | {"azp": "outro"}, {k: v for k, v in multi.items() if k != "azp"}):
            with self.assertRaisesRegex(ValueError, "^azp$"):
                self.oidc.validate(jwt_encode(invalid, key, "teste"), nonce, jwks)
        with self.assertRaisesRegex(ValueError, "^kid$"):
            self.oidc.validate(signed, nonce, [])
        print("EXTRA OK | azp múltiplo e kid ausente verificados", flush=True)

        for query in ("?state=divergente", ""):
            self.request(APP + "/entrar")
            self.oidc.calls.clear()
            self.assertEqual(self.request(CALLBACK + query).status, 400)
            self.assertFalse(self.oidc.calls)
        self.report(8, "state divergente ou ausente: 400 e zero chamadas ao token endpoint")

        authorization = self.request(APP + "/registrar")
        self.assertIn("Secure", authorization.headers["Set-Cookie"])
        registration = self.request(authorization.location)
        consent = self.request(ISSUER + "/registrar", {"csrf": registration.csrf(), "username": "beatriz",
                               "name": "Beatriz Teste", "email": "beatriz@example.com", "password": self.password})
        callback = self.request(ISSUER + "/authorize", {"csrf": consent.csrf(), "action": "allow"})
        self.assertEqual(callback.status, 302)
        grants = parse_qs(urlsplit(callback.location).query)
        code = grants["code"][0]
        with database(self.path_db) as conn:
            flow = conn.execute("SELECT * FROM flows WHERE state=?", (grants["state"][0],)).fetchone()
        exchange = {"grant_type": "authorization_code", "code": code, "client_id": CLIENT_ID,
                    "client_secret": self.oidc.secret, "redirect_uri": CALLBACK, "code_verifier": flow["verifier"]}
        wrong = self.request(ISSUER + "/token", exchange | {"code_verifier": random_token()})
        self.assertEqual((wrong.status, wrong.json()["error"]), (400, "invalid_grant"))
        normal = self.request(ISSUER + "/token", exchange)
        self.assertEqual(normal.status, 200)
        self.assertEqual(normal.headers["Cache-Control"], "no-store")
        self.assertEqual(normal.headers["Pragma"], "no-cache")
        tokens = normal.json()
        access = tokens["access_token"]
        verified = self.oidc.validate(tokens["id_token"], flow["nonce"], self.request(ISSUER + "/jwks.json").json()["keys"])
        self.assertEqual(self.request(ISSUER + "/userinfo", token=access).json()["sub"], verified["sub"])
        replay = self.request(ISSUER + "/token", exchange)
        self.assertEqual((replay.status, replay.json()["error"]), (400, "invalid_grant"))
        self.assertEqual(self.request(ISSUER + "/userinfo", token=access).status, 401)
        self.report(9, "segunda troca: 400 invalid_grant; access token associado: 401")
        self.report(10, "verifier incorreto: 400 invalid_grant")
        params = parse_qs(urlsplit(authorization.location).query)
        params = {name: values[0] for name, values in params.items()}
        for suffix in ("/", "?extra=1", "/subcaminho"):
            invalid = self.request(ISSUER + "/authorize?" + urlencode(params | {"redirect_uri": CALLBACK + suffix}))
            self.assertEqual(invalid.status, 400)
            self.assertIsNone(invalid.location)
        self.report(11, "barra, query e subcaminho extras: 400 sem redirecionamento")
        _, _, raw, signature = jwt_parts(signed)
        changed = raw.decode() + "." + b64u(bytes([signature[0] ^ 1]) + signature[1:])
        with self.assertRaisesRegex(ValueError, "^assinatura$"):
            self.oidc.validate(changed, nonce, jwks)
        self.report(12, "assinatura alterada em um byte rejeitada")

        consent = self.request(self.request(APP + "/entrar").location)
        callback = self.request(ISSUER + "/authorize", {"csrf": consent.csrf(), "action": "allow"})
        with self.assertLogs(level="INFO") as logs:
            local = self.request(callback.location)
        print(next(line for line in logs.output if "assinatura_hex" in line).removeprefix("INFO:root:"), flush=True)
        self.assertEqual((local.status, local.location), (302, "/conta"))
        self.assertEqual(self.request(APP + "/conta").status, 200)
        with database(self.path_db) as conn:
            user = conn.execute("SELECT * FROM users").fetchone()
            self.assertEqual((user["oidc_iss"], user["oidc_sub"], user["role"]), (ISSUER, verified["sub"], "user"))
        self.assertEqual(self.request(APP + "/admin").status, 403)
        self.report(13, f"cadastro local id={user['id']}, vínculo (iss, sub); /admin: 403")
        issued = self.request(ISSUER + "/userinfo")
        self.assertEqual((issued.status, issued.headers["WWW-Authenticate"]), (401, "Bearer"))
        with database(self.provider.store.path, write=True) as conn:
            conn.execute("UPDATE grants SET access_expires=?, revoked=0 WHERE code IS NOT NULL", (now() - 1,))
        expired = self.request(ISSUER + "/userinfo", token=access)
        self.assertEqual((expired.status, expired.headers["WWW-Authenticate"]), (401, "Bearer"))
        self.report(14, "sem token e token expirado: 401, WWW-Authenticate: Bearer")
        account = self.request(APP + "/conta")
        self.assertEqual(self.request(APP + "/logout", {"csrf": account.csrf()}).status, 200)
        self.assertEqual(self.request(APP + "/admin").status, 401)
        page = self.request(ISSUER + "/logout")
        self.assertEqual(self.request(ISSUER + "/logout", {"csrf": page.csrf()}).status, 302)
        login = self.request(self.request(APP + "/entrar").location)
        for number in range(6):
            result = self.request(ISSUER + "/authorize",
                                  {"csrf": login.csrf(), "action": "login",
                                   "username": "beatriz", "password": "senha errada"})
            self.assertEqual(result.status, 401 if number < 5 else 429)
        self.report(15, "cinco falhas 401; sexta tentativa 429")
        with database(self.provider.store.path, write=True) as conn:
            conn.execute("DELETE FROM attempts")
        self.provider.store.create_user("admin", self.password, "Admin Teste", "admin@example.com", "admin")
        result = self.request(ISSUER + "/authorize", {
            "csrf": login.csrf(), "action": "login", "username": "admin", "password": self.password,
        })
        self.assertEqual(result.status, 200)
        denied = self.request(ISSUER + "/authorize", {"csrf": result.csrf(), "action": "deny"})
        self.assertEqual(self.request(denied.location).status, 400)
        self.assertEqual(self.request(APP + "/admin").status, 401)

        result = self.request(self.request(APP + "/entrar").location)
        callback = self.request(ISSUER + "/authorize", {"csrf": result.csrf(), "action": "allow"})
        with self.assertLogs(level="INFO"):
            self.assertEqual(self.request(callback.location).status, 302)
        self.assertEqual(self.request(APP + "/admin").status, 200)
        with database(self.path_db, write=True) as conn:
            conn.execute("UPDATE users SET role='user' WHERE role='admin'")
        self.assertEqual(self.request(APP + "/admin").status, 403)
        print("EXTRA OK | recusa não cria sessão; administrador 200 e após mudança local 403", flush=True)

        previous = self.request(ISSUER + "/jwks.json").json()["keys"][0]["kid"]
        with database(self.provider.store.path, write=True) as conn:
            new = self.provider.store.rotate_key(conn)
        keys = self.request(ISSUER + "/jwks.json").json()["keys"]
        self.assertEqual({jwk["kid"] for jwk in keys}, {previous, new})
        self.assertEqual(self.oidc.validate(tokens["id_token"], flow["nonce"], keys)["sub"], verified["sub"])
        print("EXTRA OK | rotação mantém verificação da assinatura anterior", flush=True)


if __name__ == "__main__":
    unittest.main()
