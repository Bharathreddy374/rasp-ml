"""HTTP layer. Six endpoints, nothing else.

  GET  /health               liveness + database + model status                (open)
  GET  /v1/challenge         a fresh server nonce for key attestation, plus the
                             shield's proof-of-code regions for that nonce     (COLLECT_API_KEY if set)
  POST /v1/collect           receive a rasp_collect_v2 payload, run the pipeline,
                             store everything, return the decision             (COLLECT_API_KEY if set)
  GET  /v1/sessions/{id}     one stored session: payload, retrievals, result   (admin)
  GET  /v1/sessions          list sessions, filter by install_id / min_level   (admin)
  GET  /v1/model             model card: features, thresholds, evaluation      (admin)
  POST /v1/verify-token      for the bank's business APIs: is this decision token genuine,
                             fresh, for this action and install? (COLLECT_API_KEY if set)

RESPONSE_DETAIL=minimal (production) answers /v1/collect with only the outcome and the signed
token, so the app (and whoever controls it) never learns which check fired. The default, full,
returns everything for development.

Admin endpoints return 403 until ADMIN_TOKEN is set; send it as `X-Admin-Token`.

Edge headers (X-Ja3-Hash, X-Client-Rtt-Ms) are only trusted when EDGE_SECRET is set and the
request carries the same value in X-Edge-Secret, i.e. it came through our own edge worker
(edge/cloudflare-worker.js). Without that, a client could send any value.
The pipeline itself is in trustpoc/pipeline.py; this module only does I/O, limits and auth.
"""
import hmac
import ipaddress
import json
import logging
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import ValidationError

from .attestation import TrustStore
from .integrity import Challenger
from .shield import Builds, spec as shield_spec
from .tokens import Signer
from .pipeline import Pipeline
from .geo import GeoIP, scope_of
from .retrieval import PROXY_HEADERS, Request as RequestFacts
from .schema import CollectPayload
from .scoring import ModelService
from .store import MemoryStore, PostgresStore, Store, StoreError

log = logging.getLogger("trustpoc")
BASE = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = {"expected_cert_sha256": [], "release_manifests": []}
EDGE_HEADERS = ("x-edge-secret", "x-ja3-hash", "x-client-rtt-ms")


@dataclass
class Settings:
    store: str = "postgres"                 # postgres | memory
    database_url: str = ""
    db_schema: str = "public"
    admin_token: str = ""
    collect_api_key: str = ""
    ml_mode: str = "enforce"                # enforce | shadow
    trust_proxy: bool = False
    max_body_kb: int = 256
    edge_secret: str = ""
    response_detail: str = "full"           # full | minimal
    data_dir: Path = BASE / "data"
    config_path: Path = BASE / "config.json"

    @staticmethod
    def from_env() -> "Settings":
        e = os.environ.get
        return Settings(
            store=e("STORE", "postgres"), database_url=e("DATABASE_URL", ""), db_schema=e("DB_SCHEMA", "public"),
            admin_token=e("ADMIN_TOKEN", ""), collect_api_key=e("COLLECT_API_KEY", ""),
            ml_mode=e("ML_MODE", "enforce"), trust_proxy=e("TRUST_PROXY", "0") == "1",
            max_body_kb=int(e("MAX_BODY_KB", "256")), edge_secret=e("EDGE_SECRET", ""),
            response_detail=e("RESPONSE_DETAIL", "full"),
        )


def load_config(path: Path) -> dict:
    return {**DEFAULT_CONFIG, **json.loads(path.read_text())} if path.exists() else dict(DEFAULT_CONFIG)


def build_store(s: Settings) -> Store:
    if s.store == "memory":
        log.warning("STORE=memory: results are lost on restart. Development and tests only.")
        return MemoryStore()
    if not s.database_url:
        raise RuntimeError("DATABASE_URL is not set. Set it, or set STORE=memory for a throwaway run.")
    return PostgresStore(s.database_url, s.db_schema)


# Edge networks that sit in front of the hosting platform and append their own address to
# X-Forwarded-For (Render is fronted by Cloudflare). Source: cloudflare.com/ips-v4 and /ips-v6.
EDGE_PROXY_NETWORKS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32")]


def _is_proxy_hop(ip: str) -> bool:
    """An internal hop (private / loopback / link-local) or a known edge-proxy address."""
    if scope_of(ip) in ("private", "loopback", "link_local"):
        return True
    addr = ipaddress.ip_address(ip)
    return any(addr.version == n.version and addr in n for n in EDGE_PROXY_NETWORKS)


def forwarded_client(header: str) -> str | None:
    """The client address from X-Forwarded-For behind trusted proxies.

    Each proxy APPENDS the address it received the request from, so the chain is
    "<anything the client sent>, <client>, <internal proxy hops>". Walk it from the right,
    skip the proxies' own hops (internal addresses and known edge networks) and return the first
    other address. Entries left of it come from the client and can be forged, so they are never used.
    On Render the chain ends "<client>, <Cloudflare edge>, <internal 10.x hop>".
    """
    hops = [h.strip() for h in header.split(",") if h.strip()]
    for hop in reversed(hops):
        if scope_of(hop) == "invalid":
            break
        if not _is_proxy_hop(hop):
            return hop
    return hops[-1] if hops and scope_of(hops[-1]) != "invalid" else None


def _rtt(value: str | None) -> float | None:
    try:
        v = float(value) if value else None
    except ValueError:
        return None
    return v if v is not None and 0 <= v < 60000 else None


def create_app(settings: Settings | None = None, store: Store | None = None,
               model: ModelService | None = None, trust: TrustStore | None = None,
               challenger: Challenger | None = None, signer: Signer | None = None) -> FastAPI:
    s = settings or Settings.from_env()
    store = store or build_store(s)
    model = model or ModelService(s.data_dir, s.ml_mode)
    geo = GeoIP(s.data_dir / "geo")
    trust = trust or TrustStore(s.data_dir / "attestation_roots")
    challenger = challenger or Challenger()
    signer = signer or Signer()
    pipeline = Pipeline(store, model, load_config(s.config_path), geo, trust, challenger,
                        Builds(s.data_dir / "shield_builds" if not os.environ.get("SHIELD_BUILDS_DIR") else None), signer)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await run_in_threadpool(store.migrate)  # fail fast: the service must not start without its tables
        log.info("ready: store=%s model=%s mode=%s", s.store, "loaded" if model.models else "missing", model.mode)
        yield

    app = FastAPI(title="Device trust collector", version="3.0", lifespan=lifespan,
                  description="Receives rasp_collect_v2 payloads, scores them with rules and an ML model, "
                              "and stores the session and the result.")

    def require_admin(token: str | None) -> None:
        if not s.admin_token:
            raise HTTPException(403, "admin endpoints are disabled: set ADMIN_TOKEN")
        if not token or not hmac.compare_digest(token, s.admin_token):
            raise HTTPException(401, "invalid admin token")

    def client_ip(request: Request) -> str | None:
        if s.trust_proxy:
            ip = forwarded_client(request.headers.get("x-forwarded-for", ""))
            if ip:
                return ip
        return request.client.host if request.client else None

    @app.get("/health")
    def health():
        db = store.ping()
        body = {"status": "ok" if db else "degraded", "database": "ok" if db else "unreachable",
                "model": "loaded" if model.models else "missing", "ml_mode": model.mode, "geo_data": geo.available}
        if not db:
            raise HTTPException(503, body)
        return body

    def require_key(x_api_key: str | None) -> None:
        if s.collect_api_key and not (x_api_key and hmac.compare_digest(x_api_key, s.collect_api_key)):
            raise HTTPException(401, "invalid or missing X-Api-Key")

    @app.get("/v1/challenge")
    def challenge(x_api_key: str | None = Header(default=None)):
        require_key(x_api_key)
        nonce = challenger.issue()
        return {"nonce": nonce, "expires_in": challenger.ttl_s, "shield": shield_spec(challenger.secret, nonce)}

    @app.post("/v1/collect")
    async def collect(request: Request, x_api_key: str | None = Header(default=None)):
        require_key(x_api_key)
        raw = await request.body()
        if len(raw) > s.max_body_kb * 1024:
            raise HTTPException(413, f"payload larger than {s.max_body_kb} KB")
        try:
            payload = CollectPayload.model_validate_json(raw)
        except ValidationError as exc:
            raise HTTPException(422, [{"field": ".".join(str(p) for p in e["loc"]), "problem": e["msg"]}
                                      for e in exc.errors(include_url=False, include_context=False, include_input=False)]) from exc
        names = [k.decode("latin-1").lower() for k, _ in request.headers.raw]
        h = request.headers
        from_edge = bool(s.edge_secret) and hmac.compare_digest(h.get("x-edge-secret", ""), s.edge_secret)
        added_by_proxy = (set(PROXY_HEADERS) if s.trust_proxy else set()) | (set(EDGE_HEADERS) if from_edge else set())
        facts = RequestFacts(
            client_ip=client_ip(request), user_agent=h.get("user-agent"), payload_bytes=len(raw),
            header_names=[n for n in names if n not in added_by_proxy and n != "x-rasp-signature"],
            # behind a trusted proxy its own headers are expected; otherwise they mean the client used a proxy
            proxy_headers=[] if s.trust_proxy else [n for n in PROXY_HEADERS if n in names],
            ja3=(h.get("x-ja3-hash") or None) if from_edge else None,
            rtt_ms=_rtt(h.get("x-client-rtt-ms")) if from_edge else None,
            signature=h.get("x-rasp-signature") or None)
        try:
            result = await run_in_threadpool(pipeline.run, payload, facts, raw)
        except StoreError as exc:
            log.error("storage failed: %s", exc)
            # Nothing was stored, so the client may retry the same session_id safely.
            raise HTTPException(503, "storage unavailable; retry the same session_id") from exc
        d = result["decision"]
        log.info("session %s install=%s level=%s (rules %s, ml %s) outcome=%s duplicate=%s",
                 result["id"], result["install_id"], d["level"], d["rules_level"], d["ml_level"],
                 d["outcome"], result["duplicate"])
        if s.response_detail == "minimal":
            # Layer 7: the device learns the outcome and gets the token, never which check fired.
            return {"id": result["id"], "decision": {"outcome": d["outcome"], "action": d["action"],
                                                    "token": d["token"], "token_expires_in": d["token_expires_in"]}}
        return result

    @app.post("/v1/verify-token")
    async def verify_token(request: Request, x_api_key: str | None = Header(default=None)):
        """For the bank's business APIs: {"token", "action"?, "install_id"?, "key_fp"?, "consume"?}.
        key_fp: SHA-256 thumbprint of the key that signed the business request; the token must
        have been issued to that same attested install key."""
        require_key(x_api_key)
        try:
            body = json.loads(await request.body() or b"{}")
            token = body["token"]
            if not isinstance(token, str) or len(token) > 2048:
                raise ValueError
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(422, "body must be JSON with a \"token\" string") from exc
        out = signer.verify(token, action=body.get("action"), install_id=body.get("install_id"),
                            key_fp=body.get("key_fp"), consume=bool(body.get("consume")))
        claims = out["claims"] or {}
        return {"valid": out["valid"], "problem": out["problem"], "outcome": claims.get("out"),
                "level": claims.get("lvl"), "action": claims.get("act"), "install_id": claims.get("iid"),
                "session": claims.get("sid"), "expires_at": claims.get("exp"), "key_bound": bool(claims.get("kfp"))}

    @app.get("/v1/sessions/{pk}")
    def get_session(pk: str, x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        record = store.get(pk)
        if record is None:
            raise HTTPException(404, "no such session")
        return record

    @app.get("/v1/sessions")
    def list_sessions(install_id: str | None = None, min_level: int | None = Query(default=None, ge=1, le=5),
                      limit: int = Query(default=50, ge=1, le=500), x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        return {"sessions": store.list_sessions(install_id, min_level, limit)}

    @app.get("/v1/model")
    def model_card(x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        return model.info()

    return app
