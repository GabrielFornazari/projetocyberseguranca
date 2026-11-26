"""Small, dependency-light OAuth/OIDC security helpers used by both components."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers


def b64u(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64ud(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise ValueError("base64url inválido")
    decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if b64u(decoded) != value:
        raise ValueError("base64url não canônico")
    return decoded


def random_token(size: int = 32) -> str:
    return b64u(secrets.token_bytes(size))


def pkce_challenge(verifier: str) -> str:
    return b64u(hashlib.sha256(verifier.encode()).digest())


def access_token_hash(token: str) -> str:
    return b64u(hashlib.sha256(token.encode("ascii")).digest()[:16])


def json_bytes(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def jwt_encode(payload: dict[str, Any], private_key: rsa.RSAPrivateKey, kid: str) -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    signing_input = f"{b64u(json_bytes(header))}.{b64u(json_bytes(payload))}".encode()
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return signing_input.decode() + "." + b64u(signature)


def jwt_parts(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    pieces = token.split(".")
    if len(pieces) != 3:
        raise ValueError("JWT must have three parts")
    header = json.loads(b64ud(pieces[0]))
    payload = json.loads(b64ud(pieces[1]))
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT inválido")
    return header, payload, f"{pieces[0]}.{pieces[1]}".encode(), b64ud(pieces[2])


def verify_rs256(token: str, jwk: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    header, payload, signing_input, signature = jwt_parts(token)
    if header.get("alg") != "RS256":
        raise ValueError("algorithm is not allowed")
    if header.get("kid") != jwk.get("kid"):
        raise ValueError("unknown signing key")
    public_key = RSAPublicNumbers(int.from_bytes(b64ud(jwk["e"]), "big"), int.from_bytes(b64ud(jwk["n"]), "big")).public_key()
    public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    return header, payload


def public_jwk(private_key: rsa.RSAPrivateKey, kid: str) -> dict[str, str]:
    numbers = private_key.public_key().public_numbers()
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
            "n": b64u(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
            "e": b64u(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big"))}


def now() -> int:
    return int(time.time())


def html_escape(value: Any) -> str:
    from html import escape
    return escape(str(value), quote=True)
