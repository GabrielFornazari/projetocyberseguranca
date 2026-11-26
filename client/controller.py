import logging
import re
from urllib.parse import urlencode

from client import store
from common.security import now, pkce_challenge, random_token
from common.web import WebHandler, cookie, equal

FLOW = "__Host-oidc_flow"
SESSION = "__Host-portal_session"


class Client(WebHandler):
    brand = "Portal Cyber Security"
    routes = {
        (False, "/"): "home",
        (False, "/entrar"): "start",
        (False, "/registrar"): "start",
        (False, "/callback"): "callback",
        (False, "/conta"): "account",
        (False, "/admin"): "admin",
        (True, "/logout"): "logout",
    }

    def home(self):
        if self.session():
            return self.redirect("/conta")
        self.page("Acesse sua conta", "client/home")

    def start(self):
        try:
            metadata = self.oidc.discovery()
        except ValueError:
            return self.problem("O provedor está indisponível. Tente novamente.", 502)
        opaque, state, nonce, verifier = (random_token() for _ in range(4))
        store.save_flow(self.path_db, self.get_cookie(FLOW), opaque, state, nonce, verifier)
        params = {
            "response_type": "code", "client_id": self.oidc.client_id, "redirect_uri": self.oidc.callback,
            "scope": "openid profile email", "state": state, "nonce": nonce,
            "code_challenge": pkce_challenge(verifier), "code_challenge_method": "S256",
        }
        if self.route == "/registrar":
            params["screen"] = "register"
        self.redirect(
            metadata["authorization_endpoint"] + "?" + urlencode(params),
            cookie(FLOW, opaque, store.FLOW_AGE),
        )

    def callback(self):
        expired = (("Set-Cookie", cookie(FLOW, "", 0)),)
        flow = store.consume_flow(self.path_db, self.get_cookie(FLOW))
        try:
            params = self.parameters()
        except ValueError:
            params = {}
        if not flow or flow["expires"] <= now() or not equal(params.get("state", ""), flow["state"]):
            logging.info("Callback abortado antes da troca: state inválido")
            return self.problem("A tentativa de login expirou ou é inválida. Comece novamente.", 400, expired)
        if "error" in params:
            logging.info("Provedor recusou a autorização")
            return self.problem("A autorização foi recusada. Você pode tentar novamente.", 400, expired)
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", params.get("code", "")):
            return self.problem("Código de autorização ausente ou inválido.", 400, expired)
        try:
            claims = self.oidc.authenticate(params["code"], flow["verifier"], flow["nonce"])
        except ValueError as error:
            logging.info("Autenticação OIDC recusada: %s", error)
            return self.problem("Não foi possível confirmar sua identidade. Tente novamente.", 400, expired)
        session = store.create_session(self.path_db, self.get_cookie(SESSION), claims)
        self.redirect(
            "/conta", cookie(FLOW, "", 0), cookie(SESSION, session, store.ABSOLUTE),
        )

    def session(self):
        return store.find_session(self.path_db, self.get_cookie(SESSION))

    def account(self):
        user = self.session()
        if not user:
            return self.redirect("/")
        self.page(
            "Sua conta", "client/account",
            full_name=user["full_name"], user_name=user["user_name"], role=user["role"],
            user_id=user["user_id"], csrf=user["csrf"],
            admin_link_hidden="" if user["role"] == "admin" else "hidden",
        )

    def admin(self):
        user = self.session()
        if not user:
            return self.problem("Entre no portal para acessar esta área.", 401)
        if user["role"] != "admin":
            return self.problem("Seu perfil não permite acesso a esta área.", 403)
        self.page("Área administrativa", "client/admin")

    def logout(self):
        data = self.parameters(True)
        user = self.session()
        if not user or not equal(data.get("csrf", ""), user["csrf"]):
            return self.problem("Sessão inválida.")
        store.end_session(self.path_db, user["sid"], self.get_cookie(FLOW))
        self.page(
            "Sessão do portal encerrada", "client/logout",
            headers=(("Set-Cookie", cookie(SESSION, "", 0)), ("Set-Cookie", cookie(FLOW, "", 0))),
            provider_logout=self.oidc.issuer + "/logout",
        )
