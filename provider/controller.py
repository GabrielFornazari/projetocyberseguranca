import json
import re
from urllib.parse import urlencode, urlsplit

import bcrypt

from common.security import now, random_token
from common.web import WebHandler, cookie, database, digest, equal
from provider.tokens import TOKEN_AGE, exchange, profile

SCOPES = ("openid", "profile", "email")
SESSION_AGE = 1800
SESSION = "__Host-provider_session"
RETRY = (("Retry-After", "60"),)
REQUIRED = ("response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
            "code_challenge", "code_challenge_method")


class Provider(WebHandler):
    brand = "Provedor de identidade"
    theme = "dark"
    routes = {
        (False, "/"): "home",
        (False, "/.well-known/openid-configuration"): "discovery",
        (False, "/jwks.json"): "jwks",
        (False, "/authorize"): "authorize",
        (True, "/authorize"): "authorize_post",
        (False, "/registrar"): "register",
        (False, "/entrar"): "login",
        (True, "/entrar"): "login_post",
        (True, "/registrar"): "register_post",
        (True, "/token"): "token",
        (False, "/token"): "token_method_not_allowed",
        (False, "/userinfo"): "userinfo",
        (True, "/userinfo"): "userinfo",
        (False, "/logout"): "logout_page",
        (True, "/logout"): "logout",
    }

    @property
    def form_origins(self):
        callback = urlsplit(self.callback)
        return f"'self' {callback.scheme}://{callback.netloc}"

    def db(self, write=False):
        return database(self.store.path, write)

    def session(self, conn):
        return conn.execute("SELECT * FROM sessions WHERE sid=? AND expires>?",
                            (digest(self.get_cookie(SESSION)), now())).fetchone()

    def new_session(self, conn, sub=None, pending=None):
        raw = random_token()
        csrf = random_token()
        conn.execute("DELETE FROM sessions WHERE expires<=? OR sid=?",
                     (now(), digest(self.get_cookie(SESSION))))
        conn.execute("INSERT INTO sessions VALUES(?,?,?,?,?)",
                     (digest(raw), sub, csrf, pending, now() + SESSION_AGE))
        return csrf, ("Set-Cookie", cookie(SESSION, raw, SESSION_AGE))

    def home(self):
        with self.db() as conn:
            session = self.session(conn)
            user = None
            if session and session["sub"]:
                user = conn.execute("SELECT full_name FROM users WHERE sub=?", (session["sub"],)).fetchone()
        self.page(
            "Conta do provedor", "provider/home",
            full_name=user["full_name"] if user else "",
            login_hidden="hidden" if user else "",
            account_hidden="" if user else "hidden",
            portal_login=urlsplit(self.callback)._replace(path="/entrar").geturl(),
        )

    def discovery(self):
        self.json({
            "issuer": self.issuer, "authorization_endpoint": self.issuer + "/authorize",
            "token_endpoint": self.issuer + "/token", "userinfo_endpoint": self.issuer + "/userinfo",
            "jwks_uri": self.issuer + "/jwks.json", "scopes_supported": list(SCOPES),
            "response_types_supported": ["code"], "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"], "id_token_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post"],
            "subject_types_supported": ["public"],
        })

    def jwks(self):
        with self.db() as conn:
            rows = conn.execute("SELECT public_json FROM signing_keys WHERE publish_until IS NULL OR publish_until>?",
                                (now(),)).fetchall()
        self.json({"keys": [json.loads(row["public_json"]) for row in rows]})

    def authorize(self):
        params = self.parameters()
        if any(not params.get(name) for name in REQUIRED):
            return self.problem("invalid_request")
        with self.db() as conn:
            client = conn.execute("SELECT * FROM clients WHERE client_id=?", (params["client_id"],)).fetchone()
        if not client or params["redirect_uri"] != client["redirect_uri"]:
            return self.problem("Cliente ou URI de retorno inválidos.")
        if not client["enabled"]:
            return self.problem("unauthorized_client")
        if (params["response_type"] != "code" or params["code_challenge_method"] != "S256"
                or not re.fullmatch(r"[A-Za-z0-9_-]{43}", params["code_challenge"])
                or any(not re.fullmatch(r"[!-~]{16,512}", params[name]) for name in ("state", "nonce"))):
            return self.problem("invalid_request")
        scopes = params["scope"].split()
        if "openid" not in scopes or set(scopes) - set(SCOPES):
            return self.problem("invalid_scope")
        pending = json.dumps({name: params[name] for name in REQUIRED})
        with self.db(True) as conn:
            old = self.session(conn)
            sub = old["sub"] if old else None
            csrf, header = self.new_session(conn, sub, pending)
        if sub:
            return self.consent(csrf, params, header)
        if params.get("screen") == "register":
            return self.registration_form(csrf, header)
        self.login_form(csrf, header)

    def login_form(self, csrf, header=None, failed=False, standalone=False):
        self.page(
            "Entrar no provedor", "provider/login",
            status=401 if failed else 200, headers=(header,) if header else (),
            csrf=csrf, error_hidden="" if failed else "hidden",
            login_action="/entrar" if standalone else "/authorize",
        )

    def consent(self, csrf, params, header):
        self.page(
            "Autorizar acesso", "provider/consent", headers=(header,), csrf=csrf,
            client_id=params["client_id"], scope=params["scope"],
        )

    def authorize_post(self):
        data = self.parameters(True)
        action = data.get("action")
        with self.db() as conn:
            session = self.session(conn)
        if not session or not session["pending"] or not equal(data.get("csrf", ""), session["csrf"]):
            return self.problem("A autorização expirou. Inicie novamente pelo portal.")
        if action == "login" and not session["sub"]:
            return self.authenticate(session, data)
        if action not in ("allow", "deny") or not session["sub"]:
            return self.problem("Consentimento inválido.")
        params = json.loads(session["pending"])
        result = {"state": params["state"]}
        with self.db(True) as conn:
            current = self.session(conn)
            if not current or not current["pending"]:
                return self.problem("Consentimento encerrado.")
            conn.execute("UPDATE sessions SET pending=NULL WHERE sid=?", (current["sid"],))
            if action == "allow":
                code = random_token()
                conn.execute("DELETE FROM grants WHERE expires<?", (now() - TOKEN_AGE,))
                conn.execute("""INSERT INTO grants(code,client_id,redirect_uri,challenge,sub,nonce,scope,expires)
                                VALUES(?,?,?,?,?,?,?,?)""",
                             (digest(code), params["client_id"], params["redirect_uri"],
                              params["code_challenge"], current["sub"], params["nonce"], params["scope"], now() + 60))
                result["code"] = code
            else:
                result.update(error="access_denied", error_description="Consentimento recusado.")
        self.redirect(params["redirect_uri"] + "?" + urlencode(result))

    def login(self):
        with self.db(True) as conn:
            session = self.session(conn)
            if not session:
                csrf, header = self.new_session(conn)
        if not session:
            return self.login_form(csrf, header, standalone=True)
        if session["sub"]:
            return self.redirect("/")
        self.login_form(session["csrf"], standalone=not session["pending"])

    def login_post(self):
        data = self.parameters(True)
        with self.db() as conn:
            session = self.session(conn)
        if (not session or session["pending"] or session["sub"]
                or not equal(data.get("csrf", ""), session["csrf"])):
            return self.problem("Formulário expirado. Abra a página de login novamente.")
        self.authenticate(session, data)

    def authenticate(self, session, data):
        if not self.store.allow_attempt(self.client_address[0]):
            return self.problem("Muitas tentativas. Aguarde um minuto.", 429, RETRY)
        with self.db() as conn:
            user = conn.execute("SELECT * FROM users WHERE username=?",
                                (data.get("username", "").strip().lower(),)).fetchone()
        password = data.get("password", "").encode()
        valid = bcrypt.checkpw(password[:72], user["password_hash"] if user else self.dummy_hash)
        pending = session["pending"]
        if not user or len(password) > 72 or not valid:
            return self.login_form(session["csrf"], failed=True, standalone=not pending)
        with self.db(True) as conn:
            if not self.session(conn):
                return self.problem("O formulário expirou. Abra a página de login novamente.")
            csrf, header = self.new_session(conn, user["sub"], pending)
        if pending:
            return self.consent(csrf, json.loads(pending), header)
        self.redirect("/", header[1])

    def register(self):
        with self.db(True) as conn:
            session = self.session(conn)
            if session:
                return self.registration_form(session["csrf"])
            csrf, header = self.new_session(conn)
        self.registration_form(csrf, header)

    def registration_form(self, csrf, header=None, error=None):
        self.page(
            "Criar conta no provedor", "provider/register",
            status=400 if error else 200, headers=(header,) if header else (),
            csrf=csrf, error=error or "", error_hidden="" if error else "hidden",
        )

    def register_post(self):
        data = self.parameters(True)
        with self.db() as conn:
            session = self.session(conn)
        if not session or not equal(data.get("csrf", ""), session["csrf"]):
            return self.problem("Formulário expirado. Abra o cadastro novamente.")
        if not self.store.allow_attempt("register:" + self.client_address[0]):
            return self.problem("Muitas tentativas. Aguarde um minuto.", 429, RETRY)
        try:
            sub = self.store.create_user(*(data.get(name, "") for name in ("username", "password", "name", "email")))
        except ValueError as error:
            return self.registration_form(session["csrf"], error=str(error))
        with self.db(True) as conn:
            current = self.session(conn)
            if not current:
                return self.problem("Conta criada. Inicie a autenticação pelo portal.")
            csrf, header = self.new_session(conn, sub, current["pending"])
        if current["pending"]:
            return self.consent(csrf, json.loads(current["pending"]), header)
        portal_url = urlsplit(self.callback)._replace(path="").geturl()
        self.page("Conta criada", "provider/account_created", headers=(header,), portal_url=portal_url)

    def token_error(self, error):
        if error == "invalid_client":
            return self.json({"error": error}, 401, (("WWW-Authenticate", 'Basic realm="token"'),))
        return self.json({"error": error}, 400)

    def token_method_not_allowed(self):
        self.send(405, headers=(("Allow", "POST"),))

    def token(self):
        try:
            data = self.parameters(True)
        except ValueError:
            return self.token_error("invalid_request")
        names = ("grant_type", "code", "redirect_uri", "code_verifier")
        if any(not data.get(name) for name in names) or self.headers.get("Authorization"):
            return self.token_error("invalid_request")
        if data["grant_type"] != "authorization_code":
            return self.token_error("unsupported_grant_type")
        error, response = exchange(self.store.path, self.issuer, data)
        if error:
            return self.token_error(error)
        self.json(response)

    def userinfo(self):
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() == "bearer" and re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            with self.db() as conn:
                row = conn.execute("""SELECT users.*, grants.scope FROM grants JOIN users USING(sub)
                                      WHERE access_hash=? AND access_expires>? AND revoked=0""",
                                   (digest(token), now())).fetchone()
            if row:
                return self.json(profile(row, row["scope"].split()))
        self.json({"error": "invalid_token"}, 401, (("WWW-Authenticate", "Bearer"),))

    def logout_page(self):
        with self.db() as conn:
            session = self.session(conn)
        if not session:
            return self.page("Sessão encerrada", "provider/logged_out")
        self.page("Encerrar sessão do provedor", "provider/logout", csrf=session["csrf"])

    def logout(self):
        csrf = self.parameters(True).get("csrf", "")
        with self.db(True) as conn:
            session = self.session(conn)
            if not session or not equal(csrf, session["csrf"]):
                return self.problem("Sessão inválida.")
            conn.execute("DELETE FROM sessions WHERE sid=?", (session["sid"],))
        self.redirect("/", cookie(SESSION, "", 0))

