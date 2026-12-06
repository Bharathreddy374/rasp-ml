"""Layer 7: the signed decision token.

The app never acts on the decision itself, and the bank's business APIs never trust what the app
says the decision was. /v1/collect returns a short-lived token signed by this server; the app
forwards it with the business request (transfer, add payee...), and the business API checks it
with POST /v1/verify-token, or locally with the same TOKEN_SECRET.

Changing the response inside the app (the hook that rewrote the server's answer in memory)
gains nothing: the token still says what the server decided, and it cannot be re-signed.

    token = base64url(claims JSON) "." base64url(HMAC-SHA256(TOKEN_SECRET, claims part))
    claims = {"v":1, "sid": stored session id, "iid": install id, "act": action, "lvl": level,
              "out": allow|step_up|block, "iat": unix time, "exp": iat + TTL, "kid": key id}
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

TOKEN_TTL_S = 300


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Signer:
    def __init__(self, secret: bytes | None = None, ttl_s: int = TOKEN_TTL_S):
        env = os.environ.get("TOKEN_SECRET", "")
        # Without a configured secret, tokens stay valid only until the process restarts.
        self.secret = secret or (env.encode() if env else secrets.token_bytes(32))
        self.kid = hashlib.sha256(self.secret).hexdigest()[:8]
        self.ttl_s = ttl_s
        self._used: dict[str, float] = {}
        self._lock = threading.Lock()

    def issue(self, *, session_pk: str, install_id: str, action: str, level: int, outcome: str, issued_at: float) -> str:
        claims = {"v": 1, "sid": session_pk, "iid": install_id, "act": action, "lvl": level,
                  "out": outcome, "iat": int(issued_at), "exp": int(issued_at) + self.ttl_s, "kid": self.kid}
        body = _b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
        return body + "." + _b64(hmac.new(self.secret, body.encode(), hashlib.sha256).digest())

    def verify(self, token: str, *, action: str | None = None, install_id: str | None = None,
               consume: bool = False, now: float | None = None) -> dict:
        """{"valid": bool, "problem": str | None, "claims": {...} | None}"""
        now = now if now is not None else time.time()
        try:
            body, mac = token.split(".")
            if not hmac.compare_digest(_unb64(mac), hmac.new(self.secret, body.encode(), hashlib.sha256).digest()):
                return {"valid": False, "problem": "bad signature", "claims": None}
            claims = json.loads(_unb64(body))
        except (ValueError, TypeError):
            return {"valid": False, "problem": "malformed token", "claims": None}
        problem = None
        if claims.get("exp", 0) < now:
            problem = "expired"
        elif action and claims.get("act") != action:
            problem = f"issued for action {claims.get('act')!r}"
        elif install_id and claims.get("iid") != install_id:
            problem = "issued to another install"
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
