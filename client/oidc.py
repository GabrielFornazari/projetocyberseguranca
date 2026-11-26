import json
import logging
import re
import ssl
from urllib.error import URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from cryptography.exceptions import InvalidSignature

from common.security import access_token_hash, jwt_parts, now, verify_rs256
from common.web import equal

ENDPOINTS = ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri")
ALGORITHMS = ("RS256",)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OIDC:
    def __init__(self, issuer, callback, client_id, secret, ca_file=None, log_parts=False):
        self.issuer, self.callback, self.client_id, self.secret = issuer, callback, client_id, secret
        self.log_parts = log_parts
        context = ssl.create_default_context(cafile=ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.http = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())

    def request(self, url, form=None, token=None):
        headers = {"Accept": "application/json"}
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if token:
            headers["Authorization"] = "Bearer " + token
        request = Request(url, None if form is None else urlencode(form).encode(), headers)
        try:
            with self.http.open(request, timeout=5) as response:
                data = json.loads(response.read(65537))
        except (URLError, OSError, ValueError) as error:
            raise ValueError("Falha na comunicação OIDC") from error
        if not isinstance(data, dict):
            raise ValueError("Resposta OIDC inválida")
        return data

    def discovery(self):
        metadata = self.request(self.issuer + "/.well-known/openid-configuration")
        if metadata.get("issuer") != self.issuer:
            raise ValueError("issuer da descoberta")
        for field in ENDPOINTS:
            endpoint = metadata.get(field)
            if not isinstance(endpoint, str):
                raise ValueError("endpoint ausente")
            url = urlsplit(endpoint)
            if (url.scheme != "https" or url.netloc != urlsplit(self.issuer).netloc
                    or url.fragment or url.query or url.username or url.password):
                raise ValueError("endpoint fora do emissor HTTPS")
        return metadata

    def exchange(self, metadata, code, verifier):
        return self.request(metadata["token_endpoint"], {
            "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
            "redirect_uri": self.callback, "client_id": self.client_id, "client_secret": self.secret,
        })

    def validate(self, token, nonce, keys):
        if not isinstance(token, str) or len(token) > 16384:
            raise ValueError("formato do ID Token")
        header, _, _, signature = jwt_parts(token)
        if header.get("alg") not in ALGORITHMS or "crit" in header:
            raise ValueError("algoritmo")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid or not isinstance(keys, list):
            raise ValueError("kid")
        matches = [key for key in keys if isinstance(key, dict) and key.get("kid") == kid]
        if len(matches) != 1:
            raise ValueError("kid")
        key = matches[0]
        if (key.get("kty"), key.get("use"), key.get("alg")) != ("RSA", "sig", "RS256"):
            raise ValueError("tipo de chave")
        try:
            _, claims = verify_rs256(token, key)
        except (InvalidSignature, ValueError, KeyError, TypeError) as error:
            raise ValueError("assinatura") from error
        if claims.get("iss") != self.issuer:
            raise ValueError("iss")
        aud = claims.get("aud")
        aud = [aud] if isinstance(aud, str) else aud
        if not isinstance(aud, list) or any(not isinstance(item, str) for item in aud) or self.client_id not in aud:
            raise ValueError("aud")
        if (len(aud) > 1 or "azp" in claims) and claims.get("azp") != self.client_id:
            raise ValueError("azp")
        current = now()
        if type(claims.get("exp")) is not int or claims["exp"] <= current:
            raise ValueError("exp")
        if type(claims.get("iat")) is not int or claims["iat"] > current + 30 or claims["iat"] >= claims["exp"]:
            raise ValueError("iat")
        if not isinstance(claims.get("nonce"), str) or not equal(claims["nonce"], nonce):
            raise ValueError("nonce")
        if not isinstance(claims.get("sub"), str) or not 1 <= len(claims["sub"]) <= 255:
            raise ValueError("sub")
        if claims.get("role") not in ("admin", "user") or not isinstance(claims.get("name"), str):
            raise ValueError("perfil")
        if self.log_parts:
            logging.info("ID Token validado header=%s payload=%s assinatura_hex=%s",
                         json.dumps(header), json.dumps(claims), signature.hex())
        return claims

    def authenticate(self, code, verifier, nonce):
        metadata = self.discovery()
        tokens = self.exchange(metadata, code, verifier)
        keys = self.request(metadata["jwks_uri"]).get("keys")
        claims = self.validate(tokens.get("id_token"), nonce, keys)
        access = tokens.get("access_token")
        if (tokens.get("token_type") != "Bearer" or not isinstance(access, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{43}", access)):
            raise ValueError("access token")
        binding = claims.get("at_hash")
        if not isinstance(binding, str) or not equal(binding, access_token_hash(access)):
            raise ValueError("at_hash")
        userinfo = self.request(metadata["userinfo_endpoint"], token=access)
        if userinfo.get("sub") != claims["sub"]:
            raise ValueError("sub do UserInfo")
        return claims
