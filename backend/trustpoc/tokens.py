"""Layer 7: the decision token.

The app never acts on the decision itself, and the bank's business APIs never trust what the app
says the decision was. /v1/collect returns a short-lived token made by this server; the app
forwards it with the business request (transfer, add payee...), and the business API checks it
with POST /v1/verify-token.

The token is opaque: its claims are encrypted (AES-256-GCM, which also authenticates them), so
the app - and whoever controls it - cannot read the outcome out of it and learn which inputs
pass. It is issued the same way for every outcome. Rewriting the server's answer inside the app
gains nothing, because the token cannot be forged or edited.

It is also bound to the hardware-attested install key that signed the collect request
(claim "kfp", the key's SHA-256 thumbprint). A business API that also verifies the request's
signature passes that key's thumbprint as "key_fp", so a token copied off a clean device does
not work for a request signed by a different key.

    token  = "v2." base64url(12-byte nonce || AES-GCM(claims JSON, aad="v2"))
    claims = {"sid", "iid", "act", "lvl", "out", "kfp", "iat", "exp", "kid"}
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TOKEN_TTL_S = 300
PREFIX = "v2."


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Signer:
    def __init__(self, secret: bytes | None = None, ttl_s: int = TOKEN_TTL_S):
        env = os.environ.get("TOKEN_SECRET", "")
        # Without a configured secret, tokens stay valid only until the process restarts.
        self.secret = secret or (env.encode() if env else secrets.token_bytes(32))
        self._aead = AESGCM(hashlib.sha256(b"decision-token-v2|" + self.secret).digest())
        self._nonce_key = hashlib.sha256(b"decision-token-v2-nonce|" + self.secret).digest()
        self.kid = hashlib.sha256(self.secret).hexdigest()[:8]
        self.ttl_s = ttl_s
        self._used: dict[str, float] = {}
        self._lock = threading.Lock()

    def issue(self, *, session_pk: str, install_id: str, action: str, level: int, outcome: str,
              issued_at: float, key_fp: str | None = None) -> str:
        claims = {"sid": session_pk, "iid": install_id, "act": action, "lvl": level, "out": outcome,
                  "kfp": key_fp, "iat": int(issued_at), "exp": int(issued_at) + self.ttl_s, "kid": self.kid}
        plain = json.dumps(claims, separators=(",", ":"), sort_keys=True).encode()
        # Nonce derived from the claims (SIV-style): a client retry of the same session gets the
        # same token, and a nonce only repeats for an identical message.
        nonce = hmac.new(self._nonce_key, plain, hashlib.sha256).digest()[:12]
        ct = self._aead.encrypt(nonce, plain, PREFIX.encode())
        return PREFIX + _b64(nonce + ct)

    def verify(self, token: str, *, action: str | None = None, install_id: str | None = None,
               key_fp: str | None = None, consume: bool = False, now: float | None = None) -> dict:
        """{"valid": bool, "problem": str | None, "claims": {...} | None}"""
        now = now if now is not None else time.time()
        try:
            if not token.startswith(PREFIX):
                raise ValueError
            raw = _unb64(token[len(PREFIX):])
            claims = json.loads(self._aead.decrypt(raw[:12], raw[12:], PREFIX.encode()))
        except InvalidTag:
            return {"valid": False, "problem": "not issued by this server, or altered", "claims": None}
        except (ValueError, TypeError):
            return {"valid": False, "problem": "malformed token", "claims": None}
        problem = None
        if claims.get("exp", 0) < now:
            problem = "expired"
        elif action and claims.get("act") != action:
            problem = f"issued for action {claims.get('act')!r}"
        elif install_id and claims.get("iid") != install_id:
            problem = "issued to another install"
        elif key_fp and claims.get("kfp") != key_fp:
            problem = "issued to another install key" if claims.get("kfp") else "not bound to an attested key"
        elif consume:
            with self._lock:
                for k, exp in list(self._used.items()):
                    if exp < now:
                        del self._used[k]
                if claims["sid"] in self._used:
                    problem = "already used"
                else:
                    self._used[claims["sid"]] = claims["exp"]
        return {"valid": problem is None, "problem": problem, "claims": claims}
