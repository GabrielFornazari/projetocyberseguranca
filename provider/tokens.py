import re

from cryptography.hazmat.primitives import serialization

from common.security import access_token_hash, jwt_encode, now, pkce_challenge, random_token
from common.web import database, digest, equal

TOKEN_AGE = 900


def profile(user, scope):
    claims = {"sub": user["sub"]}
    if "profile" in scope:
        claims["name"] = user["full_name"]
    if "email" in scope:
        claims.update(email=user["email"], email_verified=False)
    return claims


def exchange(path, issuer, data):
    with database(path, write=True) as conn:
        client = conn.execute("SELECT * FROM clients WHERE client_id=?", (data.get("client_id"),)).fetchone()
        if not client or not equal(digest(data.get("client_secret", "")), client["secret_hash"]):
            return "invalid_client", None
        if not client["enabled"]:
            return "unauthorized_client", None
        grant = conn.execute("SELECT * FROM grants WHERE code=?", (digest(data["code"]),)).fetchone()
        if not grant or grant["client_id"] != client["client_id"]:
            return "invalid_grant", None
        if grant["used"]:
            conn.execute("UPDATE grants SET revoked=1 WHERE code=?", (grant["code"],))
            return "invalid_grant", None
        issued = now()
        if (grant["expires"] <= issued or grant["redirect_uri"] != data["redirect_uri"]
                or not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", data["code_verifier"])
                or not equal(grant["challenge"], pkce_challenge(data["code_verifier"]))):
            return "invalid_grant", None

        user = conn.execute("SELECT * FROM users WHERE sub=?", (grant["sub"],)).fetchone()
        signing = conn.execute("SELECT * FROM signing_keys WHERE private_pem IS NOT NULL").fetchone()
        key = serialization.load_pem_private_key(signing["private_pem"], None)
        access = random_token()
        claims = profile(user, grant["scope"].split())
        claims.update(iss=issuer, aud=grant["client_id"], azp=grant["client_id"],
                      exp=issued + TOKEN_AGE, iat=issued, nonce=grant["nonce"], role=user["role"],
                      at_hash=access_token_hash(access))
        id_token = jwt_encode(claims, key, signing["kid"])
        conn.execute("UPDATE grants SET used=1, access_hash=?, access_expires=? WHERE code=?",
                     (digest(access), issued + TOKEN_AGE, grant["code"]))
        return None, {"access_token": access, "token_type": "Bearer", "expires_in": TOKEN_AGE,
                      "scope": grant["scope"], "id_token": id_token}
