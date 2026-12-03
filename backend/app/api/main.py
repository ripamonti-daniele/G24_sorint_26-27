"""
Enterprise Cyber Range - FastAPI REST & WebSocket API
Connects the deterministic SimulationEngine, NetworkEngine, AttackCatalog,
DefenseEngine, SocEngine, RiskEngine, AcademyEngine, and Repository to the UI.
"""
from __future__ import annotations
import asyncio
import copy
import os
import re
import secrets
import sys
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.db.storage import CyberRangeRepository
from app.engines.academy_engine import AcademyEngine
from app.engines.attack_catalog import (
    ATTACK_BY_ID,
    ATTACK_CATALOG,
    PREBUILT_ATTACK_CHAINS,
)
from app.engines.defense_engine import DefenseEngine, default_defenses
from app.engines.network_engine import NetworkEngine
from app.engines.simulation_engine import SimulationEngine
from app.models.device_catalog import DEVICE_CATALOG
from app.models.schemas import (
    AttackChain,
    AttackChainStep,
    ComparisonResult,
    DeviceStatus,
    Severity,
    Topology,
)
from app.topologies.sorint_msp import build_sorint_msp_topology


# --- Request Payloads ---
class ReachabilityRequest(BaseModel):
    source_id: str
    target_id: str
    port: Optional[int] = None
    protocol: str = "TCP"
    require_same_l2: bool = False


class StartAttackRequest(BaseModel):
    attack_id: str
    source_device_id: str
    target_device_id: str
    mode: str = Field(default="run", pattern="^(run|step|stream)$")
    reset_first: bool = True
    speed: float = Field(default=1.0, ge=0.25, le=4.0)


class StartChainRequest(BaseModel):
    chain_id: Optional[str] = None
    custom_chain: Optional[AttackChain] = None
    mode: str = Field(default="run", pattern="^(run|step|stream)$")
    reset_first: bool = True
    speed: float = Field(default=1.0, ge=0.25, le=4.0)


class SpeedRequest(BaseModel):
    speed: float = Field(ge=0.25, le=4.0)


class DefenseUpdateRequest(BaseModel):
    enabled: Optional[bool] = None
    level: Optional[int] = Field(default=None, ge=1, le=3)


class DefensePresetRequest(BaseModel):
    mode: str = Field(pattern="^(unprotected|hardened)$")


class CompareConfigsRequest(BaseModel):
    attack_id: str
    source_device_id: str
    target_device_id: str
    config_a_defenses: Optional[List[str]] = None
    config_b_defenses: Optional[List[str]] = None


class OpenIncidentRequest(BaseModel):
    title: str
    alert_ids: List[str] = Field(default_factory=list)
    severity: Severity = Severity.HIGH


class AlertStatusRequest(BaseModel):
    status: str = Field(pattern="^(open|investigating|contained|resolved|false_positive)$")


class IncidentStatusRequest(BaseModel):
    status: str = Field(pattern="^(open|investigating|contained|eradicated|recovered)$")
    note: Optional[str] = None


class IsolateDeviceRequest(BaseModel):
    device_id: str


class BlockTrafficRequest(BaseModel):
    firewall_id: Optional[str] = None
    src_cidr: str
    dst_cidr: str = "0.0.0.0/0"
    port: str = "ANY"


class DisableAccountRequest(BaseModel):
    device_id: str
    username: str


class VulnScanRequest(BaseModel):
    target_device_id: Optional[str] = None


class RestoreDeviceRequest(BaseModel):
    device_id: str


class QuizSubmitRequest(BaseModel):
    user_id: str = "analyst-default"
    level: str = "Tutti"
    answers: Dict[str, int]


class DuplicateTopologyRequest(BaseModel):
    name: Optional[str] = None


class RegisterRequest(BaseModel):
    username: str
    email: str
    password: str
    full_name: str = ""
    role: str = "SOC Analyst"


class LoginRequest(BaseModel):
    identifier: str
    password: str


class SyncStateRequest(BaseModel):
    active_tab: str = "dashboard"
    topology: Optional[Topology] = None


def _extract_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    parts = authorization.split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return authorization.strip() or None


_SESSION_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{8,64}$")

_DEFAULT_ALLOWED_ORIGINS = [
    "https://enterprise-cyber-range-production.up.railway.app",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]


def _require_auth_enabled() -> bool:
    return os.getenv("REQUIRE_AUTH", "false").strip().lower() in ("1", "true", "yes", "on")


def _docs_enabled() -> bool:
    raw = os.getenv("ENABLE_DOCS")
    if raw is not None and raw.strip() != "":
        return raw.strip().lower() in ("1", "true", "yes", "on")
    return not _require_auth_enabled()


def _trusted_proxy_hops() -> int:
    raw = os.getenv("TRUSTED_PROXY_HOPS")
    if raw is not None and raw.strip() != "":
        try:
            return max(0, int(raw.strip()))
        except ValueError:
            return 0
    if os.getenv("RAILWAY_ENVIRONMENT") or os.getenv("RAILWAY_PUBLIC_DOMAIN"):
        return 1
    return 0


def _build_allowed_origins() -> List[str]:
    env_origins = os.getenv("ALLOWED_ORIGINS", "").strip()
    if env_origins:
        return [o.strip().rstrip("/") for o in env_origins.split(",") if o.strip()]
    origins = list(_DEFAULT_ALLOWED_ORIGINS)
    railway_domain = os.getenv("RAILWAY_PUBLIC_DOMAIN", "").strip().lstrip("https://").lstrip("http://").rstrip("/")
    if railway_domain:
        url = f"https://{railway_domain}"
        if url not in origins:
            origins.append(url)
    return origins


def _get_client_ip(request: Request) -> str:
    hops = _trusted_proxy_hops()
    if hops > 0:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            if parts:
                idx = max(0, len(parts) - hops)
                return parts[idx]
        real_ip = request.headers.get("x-real-ip", "").strip()
        if real_ip:
            return real_ip
    return request.client.host if request.client else "unknown"


def _validate_session_id(x_session_id: Optional[str]) -> Optional[str]:
    if x_session_id is None:
        return None
    sid = x_session_id.strip()
    if not sid:
        return None
    if not _SESSION_ID_RE.match(sid):
        raise HTTPException(
            status_code=400,
            detail="Header X-Session-Id non valido: richiesti 8-64 caratteri alfanumerici, '_' o '-'.",
        )
    return sid


class SlidingWindowRateLimiter:
    """Thread/async-loop friendly in-memory sliding-window rate limiter with bounded memory."""

    def __init__(self, max_keys: int = 2000) -> None:
        self.max_keys = max_keys
        self._buckets: Dict[str, Tuple[int, deque]] = {}
        self._last_prune: float = time.monotonic()

    def _prune(self, now: float) -> None:
        expired_keys: List[str] = []
        for k, (win, dq) in self._buckets.items():
            cutoff = now - win
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                expired_keys.append(k)
        for k in expired_keys:
            self._buckets.pop(k, None)
        while len(self._buckets) >= self.max_keys:
            oldest_key = min(
                self._buckets.keys(),
                key=lambda k: self._buckets[k][1][-1] if self._buckets[k][1] else 0.0,
            )
            self._buckets.pop(oldest_key, None)
        self._last_prune = now

    def check(self, key: str, limit: int, window_seconds: int = 60) -> Tuple[bool, int]:
        now = time.monotonic()
        if (now - self._last_prune) > 30.0 or len(self._buckets) >= self.max_keys:
            self._prune(now)
        entry = self._buckets.get(key)
        if entry is None:
            dq: deque = deque()
            self._buckets[key] = (window_seconds, dq)
        else:
            _, dq = entry
        cutoff = now - window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= limit:
            retry_after = max(1, int(window_seconds - (now - dq[0])) + 1)
            return False, retry_after
        dq.append(now)
        return True, 0


def _enforce_rate_limit(request: Request, bucket: str, limit: int, window_seconds: int = 60) -> None:
    rt = get_runtime()
    ip = _get_client_ip(request)
    allowed, retry_after = rt.rate_limiter.check(f"{bucket}:{ip}", limit=limit, window_seconds=window_seconds)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Troppi tentativi o richieste ravvicinate. Riprova tra qualche secondo.",
            headers={"Retry-After": str(retry_after)},
        )


def get_optional_user(authorization: Optional[str] = Header(default=None)) -> Optional[Dict[str, Any]]:
    tok = _extract_token(authorization)
    if not tok:
        return None
    return get_runtime().repo.get_user_by_token(tok)


def require_user(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    tok = _extract_token(authorization)
    if not tok:
        raise HTTPException(status_code=401, detail="Autenticazione richiesta")
    user = get_runtime().repo.get_user_by_token(tok)
    if not user:
        raise HTTPException(status_code=401, detail="Sessione non valida o scaduta")
    return user


# --- Connection Manager & Isolated Session Runtime ---
class ConnectionManager:
    def __init__(self):
        self.clients: List[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.clients.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.clients:
            self.clients.remove(ws)

    async def broadcast(self, payload: Dict[str, Any]) -> None:
        dead: List[WebSocket] = []
        for ws in list(self.clients):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


class SessionContext:
    """Isolated runtime state (simulation engine, WebSockets, active task) per user or guest session."""

    def __init__(self, key: str, topology: Topology, owner_id: Optional[str] = None):
        self.key = key
        self.engine = SimulationEngine(topology)
        self.ws_manager = ConnectionManager()
        self.stream_task: Optional[asyncio.Task] = None
        self.current_owner_id: Optional[str] = owner_id
        self.last_accessed: float = time.monotonic()

    def touch(self) -> None:
        self.last_accessed = time.monotonic()

    async def broadcast_state(self) -> None:
        await self.ws_manager.broadcast({"type": "simulation_state", "data": self.engine.get_state()})

    async def cancel_stream(self) -> None:
        if self.stream_task and not self.stream_task.done():
            self.stream_task.cancel()
            try:
                await self.stream_task
            except asyncio.CancelledError:
                pass
        self.stream_task = None


class AppRuntime:
    MAX_AUTH_SESSIONS = 200
    MAX_GUEST_SESSIONS = 80
    MAX_SESSIONS = MAX_GUEST_SESSIONS
    SESSION_TTL_SECONDS = 6 * 3600
    MAX_WS_TICKETS = 500
    WS_TICKET_TTL_SECONDS = 20

    def __init__(self):
        self.repo = CyberRangeRepository()
        self.academy = AcademyEngine()
        self.rate_limiter = SlidingWindowRateLimiter()
        self.auth_sessions: Dict[str, SessionContext] = {}
        self.guest_sessions: Dict[str, SessionContext] = {}
        self.ws_tickets: Dict[str, Tuple[str, float]] = {}
        self._seed_presets()
        self.get_session("default")

    @property
    def sessions(self) -> Dict[str, SessionContext]:
        return {**self.auth_sessions, **self.guest_sessions}

    @property
    def default_session(self) -> SessionContext:
        return self.get_session("default")

    @property
    def engine(self) -> SimulationEngine:
        return self.default_session.engine

    @engine.setter
    def engine(self, value: SimulationEngine) -> None:
        self.default_session.engine = value

    @property
    def ws_manager(self) -> ConnectionManager:
        return self.default_session.ws_manager

    def _seed_presets(self) -> None:
        existing = {t["id"] for t in self.repo.list_topologies()}
        if "sorint-msp-default" not in existing:
            self.repo.save_topology(build_sorint_msp_topology(protected_preset=False))
        if "sorint-msp-protected" not in existing:
            self.repo.save_topology(build_sorint_msp_topology(protected_preset=True))

    def _evict_pool(self, pool: Dict[str, SessionContext], max_size: int, protected_key: Optional[str] = None) -> None:
        now = time.monotonic()
        expired = [
            k for k, ctx in pool.items()
            if k != protected_key
            and (now - ctx.last_accessed) > self.SESSION_TTL_SECONDS
            and not ctx.ws_manager.clients
            and not (ctx.stream_task and not ctx.stream_task.done())
        ]
        for k in expired:
            pool.pop(k, None)
        while len(pool) >= max_size:
            candidates = [
                (ctx.last_accessed, k) for k, ctx in pool.items()
                if k != protected_key
                and not ctx.ws_manager.clients
                and not (ctx.stream_task and not ctx.stream_task.done())
            ]
            if not candidates:
                candidates = [(ctx.last_accessed, k) for k, ctx in pool.items() if k != protected_key]
            if not candidates:
                break
            candidates.sort()
            _, oldest_key = candidates[0]
            old_ctx = pool.pop(oldest_key, None)
            if old_ctx and old_ctx.stream_task and not old_ctx.stream_task.done():
                old_ctx.stream_task.cancel()

    def has_session(self, key: str) -> bool:
        pool = self.auth_sessions if key.startswith("user:") else self.guest_sessions
        return key in pool

    def get_session(self, key: str = "default") -> SessionContext:
        is_auth = key.startswith("user:")
        pool = self.auth_sessions if is_auth else self.guest_sessions
        max_size = self.MAX_AUTH_SESSIONS if is_auth else self.MAX_GUEST_SESSIONS
        protected = None if is_auth else "default"

        ctx = pool.get(key)
        if ctx is not None:
            ctx.touch()
            return ctx

        if len(pool) >= max_size or len(pool) > 20:
            self._evict_pool(pool, max_size=max_size, protected_key=protected)

        topo: Optional[Topology] = None
        owner_id: Optional[str] = None
        if is_auth:
            owner_id = key.split(":", 1)[1]
            ws = self.repo.load_user_workspace(owner_id)
            if ws and ws.get("topology"):
                topo = ws["topology"]
        if topo is None:
            topo = build_sorint_msp_topology(protected_preset=False)
        ctx = SessionContext(key=key, topology=topo, owner_id=owner_id)
        pool[key] = ctx
        return ctx

    def issue_ws_ticket(self, session_key: str) -> str:
        now = time.monotonic()
        expired = [t for t, (_, exp) in self.ws_tickets.items() if now > exp]
        for t in expired:
            self.ws_tickets.pop(t, None)
        while len(self.ws_tickets) >= self.MAX_WS_TICKETS:
            oldest = min(self.ws_tickets.keys(), key=lambda t: self.ws_tickets[t][1])
            self.ws_tickets.pop(oldest, None)
        ticket = secrets.token_urlsafe(32)
        self.ws_tickets[ticket] = (session_key, now + self.WS_TICKET_TTL_SECONDS)
        return ticket

    def consume_ws_ticket(self, ticket: Optional[str]) -> Optional[str]:
        if not ticket:
            return None
        entry = self.ws_tickets.pop(ticket, None)
        now = time.monotonic()
        if not entry:
            return None
        session_key, expires_at = entry
        if now > expires_at:
            return None
        return session_key

    def persist_if_completed(self, ctx: SessionContext, scenario_name: str, owner_id: Optional[str] = None) -> None:
        if ctx.engine.status == "completed":
            state = ctx.engine.get_state()
            eff_owner = owner_id or ctx.current_owner_id
            self.repo.save_simulation_run(
                sim_id=state["simulation_id"],
                topology_id=ctx.engine.topology.id,
                scenario_name=scenario_name,
                risk_report=state["risk_report"],
                full_state=state,
                owner_id=eff_owner,
            )

    async def broadcast_state(self) -> None:
        await self.default_session.broadcast_state()

    async def cancel_stream(self) -> None:
        for ctx in list(self.auth_sessions.values()) + list(self.guest_sessions.values()):
            await ctx.cancel_stream()

    async def run_stream_loop(self, ctx: SessionContext, scenario_name: str) -> None:
        try:
            while ctx.engine.status == "running" and ctx.engine.pending_steps:
                ctx.engine.step()
                await ctx.broadcast_state()
                if not ctx.engine.pending_steps or ctx.engine.status != "running":
                    break
                delay = max(0.2, 0.9 / max(0.25, ctx.engine.speed))
                await asyncio.sleep(delay)
            self.persist_if_completed(ctx, scenario_name)
            await ctx.broadcast_state()
        except asyncio.CancelledError:
            pass


runtime: Optional[AppRuntime] = None


def get_runtime() -> AppRuntime:
    global runtime
    if runtime is None:
        runtime = AppRuntime()
    return runtime


def get_session_ctx(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_session_id: Optional[str] = Header(default=None, alias="X-Session-Id"),
) -> SessionContext:
    rt = get_runtime()
    tok = _extract_token(authorization)
    user = rt.repo.get_user_by_token(tok) if tok else None
    if user:
        ctx = rt.get_session(f"user:{user['id']}")
        ctx.current_owner_id = user["id"]
        return ctx
    if _require_auth_enabled():
        raise HTTPException(status_code=401, detail="Autenticazione richiesta per accedere alla piattaforma")
    sid = _validate_session_id(x_session_id)
    ws_key = f"sess:{sid}" if sid else "default"
    if not rt.has_session(ws_key):
        _enforce_rate_limit(request, "guest_session_create", limit=10, window_seconds=60)
    return rt.get_session(ws_key)


@asynccontextmanager
async def lifespan(app: FastAPI):
    rt = get_runtime()
    yield
    await rt.cancel_stream()


app = FastAPI(
    title="Enterprise Cyber Range API (SORINT Lab Model)",
    version="2.1.0",
    description="Interactive Infrastructure, Cyber Attack Simulation, SOC & Defense Center, Academy, and Risk Analysis API.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_build_allowed_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Session-Id"],
)

_DOCS_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://fastapi.tiangolo.com; "
    "font-src 'self' data: https://cdn.jsdelivr.net; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)

_APP_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self' ws: wss:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    path = request.url.path
    norm_path = path.rstrip("/") or "/"
    is_docs = norm_path in ("/docs", "/docs/oauth2-redirect", "/redoc") or path == "/openapi.json"
    if is_docs and not _docs_enabled():
        response = JSONResponse(status_code=404, content={"detail": "Not Found"})
    else:
        response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Content-Security-Policy", _DOCS_CSP if is_docs else _APP_CSP)
    forwarded_proto = request.headers.get("x-forwarded-proto", "").lower()
    if request.url.scheme == "https" or forwarded_proto == "https" or os.getenv("RAILWAY_ENVIRONMENT"):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


# =============================================================================
# AUTHENTICATION & CLOUD SYNC
# =============================================================================
@app.post("/api/auth/register")
def register_user(
    req: RegisterRequest,
    request: Request,
    x_session_id: Optional[str] = Header(default=None, alias="X-Session-Id"),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "auth_register", limit=10, window_seconds=60)
    sid = _validate_session_id(x_session_id)
    rt = get_runtime()
    try:
        user = rt.repo.create_user(
            username=req.username,
            email=req.email,
            password=req.password,
            full_name=req.full_name,
            role=req.role,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    token = rt.repo.create_session(user["id"])
    source_key = f"sess:{sid}" if (sid and rt.has_session(f"sess:{sid}")) else "default"
    initial_topo = copy.deepcopy(rt.get_session(source_key).engine.topology)
    rt.repo.save_user_workspace(user["id"], "dashboard", initial_topo)
    user_ctx = rt.get_session(f"user:{user['id']}")
    user_ctx.current_owner_id = user["id"]
    user_ctx.engine.load_topology(initial_topo)
    return {"ok": True, "token": token, "user": user}


@app.post("/api/auth/login")
def login_user(req: LoginRequest, request: Request) -> Dict[str, Any]:
    _enforce_rate_limit(request, "auth_login", limit=12, window_seconds=60)
    rt = get_runtime()
    user = rt.repo.authenticate_user(req.identifier, req.password)
    if not user:
        raise HTTPException(status_code=401, detail="Credenziali non valide")
    token = rt.repo.create_session(user["id"])
    ws = rt.repo.load_user_workspace(user["id"])
    rt.get_session(f"user:{user['id']}")
    return {
        "ok": True,
        "token": token,
        "user": user,
        "has_synced_workspace": ws is not None,
        "last_synced_at": ws["updated_at"] if ws else None,
    }


@app.post("/api/auth/logout")
def logout_user(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    tok = _extract_token(authorization)
    if tok:
        get_runtime().repo.delete_session(tok)
    return {"ok": True}


@app.get("/api/auth/me")
def get_me(user: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    return {"user": user}


@app.get("/api/sync/state")
def get_sync_state(user: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    rt = get_runtime()
    ctx = rt.get_session(f"user:{user['id']}")
    ws = rt.repo.load_user_workspace(user["id"])
    return {
        "user": user,
        "has_workspace": ws is not None,
        "active_tab": ws["active_tab"] if ws else "dashboard",
        "active_topology_id": ws["active_topology_id"] if ws else ctx.engine.topology.id,
        "last_synced_at": ws["updated_at"] if ws else None,
        "counts": {
            "topologies": len(rt.repo.list_topologies(owner_id=user["id"])),
            "custom_chains": len(rt.repo.list_custom_chains(owner_id=user["id"])),
            "simulation_runs": len(rt.repo.list_simulation_runs(limit=100, owner_id=user["id"])),
            "quiz_attempts": len(rt.repo.get_quiz_progress(user_id=user["id"])),
        },
    }


@app.put("/api/sync/state")
def put_sync_state(req: SyncStateRequest, user: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    rt = get_runtime()
    ctx = rt.get_session(f"user:{user['id']}")
    topo = req.topology or ctx.engine.topology
    saved = rt.repo.save_user_workspace(user["id"], req.active_tab, topo)
    return saved


@app.post("/api/sync/restore")
async def restore_sync_state(user: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    rt = get_runtime()
    ctx = rt.get_session(f"user:{user['id']}")
    ws = rt.repo.load_user_workspace(user["id"])
    if not ws:
        return {
            "restored": False,
            "active_tab": "dashboard",
            "state": ctx.engine.get_state(),
            "last_synced_at": None,
        }
    await ctx.cancel_stream()
    ctx.current_owner_id = user["id"]
    ctx.engine.load_topology(ws["topology"])
    await ctx.broadcast_state()
    return {
        "restored": True,
        "active_tab": ws["active_tab"],
        "last_synced_at": ws["updated_at"],
        "state": ctx.engine.get_state(),
    }


# =============================================================================
# HEALTH & DASHBOARD
# =============================================================================
@app.get("/api/health")
def health() -> Dict[str, Any]:
    rt = get_runtime()
    default_ctx = rt.guest_sessions.get("default")
    return {
        "status": "ok",
        "database": "postgresql" if rt.repo._use_postgres else "sqlite",
        "require_auth": _require_auth_enabled(),
        "docs_enabled": _docs_enabled(),
        "active_sessions": len(rt.auth_sessions) + len(rt.guest_sessions),
        "active_auth_sessions": len(rt.auth_sessions),
        "active_guest_sessions": len(rt.guest_sessions),
        "active_simulation_id": default_ctx.engine.simulation_id if default_ctx else None,
        "active_topology_id": default_ctx.engine.topology.id if default_ctx else None,
        "attacks_count": len(ATTACK_CATALOG),
        "devices_catalog_count": len(DEVICE_CATALOG),
    }


@app.get("/api/public/overview")
def public_overview() -> Dict[str, Any]:
    """Public non-sensitive summary for external readers, crawlers, and integrations."""
    ref_topo = build_sorint_msp_topology(protected_preset=False)
    ref_devices = [d for d in ref_topo.devices if d.device_type != "internet"]
    docs_on = _docs_enabled()
    links: Dict[str, str] = {
        "app": "/",
        "about": "/about",
        "health": "/api/health",
    }
    if docs_on:
        links["api_docs"] = "/docs"
    return {
        "platform": "Enterprise Cyber Range — SORINT.lab MSP Simulation Platform",
        "version": "2.1.0",
        "docs_enabled": docs_on,
        "description": (
            "Piattaforma interattiva didattica e tecnica per modellare infrastrutture Managed IT Services "
            "multi-tenant (SORINT.lab model), simulare catene di attacco informatico e testare risposte SOC/SOAR."
        ),
        "access_policy": {
            "require_auth": _require_auth_enabled(),
            "guest_mode_enabled": not _require_auth_enabled(),
            "session_isolation": "Isolated auth (user:<id>) & guest (sess:<id>) workspace pools; single-use WS tickets",
        },
        "modules": [
            {"id": "dashboard", "name": "Dashboard Operativa", "summary": "KPI infrastruttura, stato difese, vulnerabilità simulate, alert SOC e risk score."},
            {"id": "network-lab", "name": "Enterprise Network Lab", "summary": f"Editor visuale tipo Packet Tracer con {len(DEVICE_CATALOG)} template dispositivi, VLAN, firewall ACL, routing L2/L3 e multi-tenant MSP."},
            {"id": "attack-sim", "name": "Simulatore Attacchi & Kill Chain", "summary": f"Motore deterministico con {len(ATTACK_CATALOG)} tecniche MITRE ATT&CK, {len(PREBUILT_ATTACK_CHAINS)} attack chain pronte, builder custom e live streaming WebSocket."},
            {"id": "soc-defense", "name": "SOC & Defense Center", "summary": f"Alert triage SIEM, isolamento host, blocchi firewall, scansioni vulnerabilità, SOAR containment, {len(ref_topo.defenses)} controlli difesa e comparatore Config A vs B."},
            {"id": "academy", "name": "Cybersecurity Academy", "summary": "Moduli guidati, drill investigativi interattivi su topologia reale e quiz con storico."},
            {"id": "risk-impact", "name": "Risk & Impact Analysis", "summary": "Valutazione esecutiva esposizione multi-tenant, impatto SLA MSP, perdite stimate (Monte Carlo 1.000 run) e raccomandazioni prioritizzate."},
        ],
        "counts": {
            "device_templates": len(DEVICE_CATALOG),
            "attack_techniques": len(ATTACK_CATALOG),
            "prebuilt_chains": len(PREBUILT_ATTACK_CHAINS),
            "reference_devices": len(ref_devices),
            "reference_vlans": len(ref_topo.vlans),
            "reference_defenses": len(ref_topo.defenses),
        },
        "reference_vlans": [
            {
                "vlan_id": v.vlan_id,
                "name": v.name,
                "zone": v.zone,
                "tenant_id": v.tenant_id,
                "cidr": v.subnet,
                "isolated": v.isolated,
            }
            for v in ref_topo.vlans
        ],
        "attack_catalog_summary": [
            {
                "id": a.id,
                "name": a.name,
                "category": a.category,
                "difficulty": a.difficulty,
                "mitre_techniques": a.mitre_techniques,
            }
            for a in ATTACK_CATALOG
        ],
        "links": links,
    }


@app.get("/about", response_class=HTMLResponse, include_in_schema=False)
def about_page() -> HTMLResponse:
    """Server-rendered informational overview readable without JavaScript."""
    ref_topo = build_sorint_msp_topology(protected_preset=False)
    ref_devices = [d for d in ref_topo.devices if d.device_type != "internet"]
    docs_on = _docs_enabled()
    docs_btn = '<a class="btn btn-secondary" href="/docs">Documentazione OpenAPI (/docs)</a>' if docs_on else ""
    vlan_rows = "\n".join(
        f"<tr><td>VLAN {v.vlan_id}</td><td>{v.name}</td><td>{v.zone}</td><td>{v.tenant_id}</td><td><code>{v.subnet}</code></td><td>{'Isolata' if v.isolated else 'Condivisa'}</td></tr>"
        for v in ref_topo.vlans
    )
    attack_items = "\n".join(
        f"<li><strong>{a.name}</strong> ({a.category} — {a.difficulty}) — MITRE: {', '.join(a.mitre_techniques)}</li>"
        for a in ATTACK_CATALOG
    )
    html = f"""<!doctype html>
<html lang="it">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Enterprise Cyber Range — Panoramica Piattaforma (SORINT.lab MSP Model)</title>
  <meta name="description" content="Panoramica tecnica pubblica di Enterprise Cyber Range: simulatore infrastrutture MSP multi-tenant, Network Lab L2/L3, Attack Simulation MITRE ATT&amp;CK, SOC/SOAR Defense Center e Academy." />
  <meta property="og:type" content="website" />
  <meta property="og:title" content="Enterprise Cyber Range — SORINT.lab MSP Simulation Platform" />
  <meta property="og:description" content="Piattaforma interattiva multi-tenant per simulare architetture aziendali, attacchi informatici avanzati e difese SOC/SOAR." />
  <style>
    :root {{ color-scheme: dark; }}
    body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #020617; color: #e2e8f0; line-height: 1.6; }}
    main {{ max-width: 1000px; margin: 0 auto; padding: 2.5rem 1.25rem 4rem; }}
    header {{ border-bottom: 1px solid #1e293b; padding-bottom: 1.5rem; margin-bottom: 2rem; }}
    h1 {{ margin: 0 0 .5rem; font-size: 2rem; color: #f8fafc; }}
    h2 {{ margin: 2rem 0 .75rem; font-size: 1.3rem; color: #38bdf8; border-left: 3px solid #38bdf8; padding-left: .65rem; }}
    p, li {{ color: #cbd5e1; }}
    .badge {{ display: inline-block; padding: .2rem .65rem; border-radius: 999px; font-size: .78rem; font-weight: 600; background: #0f172a; border: 1px solid #334155; color: #38bdf8; margin-right: .4rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1rem; margin-top: 1rem; }}
    .card {{ background: #0f172a; border: 1px solid #1e293b; border-radius: .75rem; padding: 1rem 1.15rem; }}
    .card h3 {{ margin: 0 0 .4rem; font-size: 1.05rem; color: #f1f5f9; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: .75rem; font-size: .9rem; }}
    th, td {{ border: 1px solid #1e293b; padding: .5rem .65rem; text-align: left; }}
    th {{ background: #0f172a; color: #94a3b8; }}
    code {{ background: #1e293b; padding: .1rem .35rem; border-radius: 4px; color: #7dd3fc; }}
    .actions {{ margin-top: 1.25rem; display: flex; flex-wrap: wrap; gap: .75rem; }}
    .btn {{ display: inline-block; padding: .6rem 1.1rem; border-radius: .5rem; text-decoration: none; font-weight: 600; font-size: .9rem; }}
    .btn-primary {{ background: #0284c7; color: #fff; }}
    .btn-secondary {{ background: #0f172a; color: #e2e8f0; border: 1px solid #334155; }}
  </style>
</head>
<body>
  <main>
    <header>
      <div>
        <span class="badge">SORINT.lab Reference Model</span>
        <span class="badge">MSP Multi-Tenant Simulation</span>
        <span class="badge">Security-Hardened v2.1</span>
      </div>
      <h1>Enterprise Cyber Range — MSP Simulation Platform</h1>
      <p>Piattaforma interattiva per progettare topologie aziendali realistiche, simulare kill chain MITRE ATT&amp;CK con prerequisiti tecnici reali L2/L3/VLAN/Firewall e testare contromisure SOC/SOAR.</p>
      <div class="actions">
        <a class="btn btn-primary" href="/">Apri l'Applicazione Interattiva</a>
        <a class="btn btn-secondary" href="/api/public/overview">JSON Pubblico (/api/public/overview)</a>
        {docs_btn}
      </div>
    </header>

    <section>
      <h2>Le 6 Sezioni della Piattaforma</h2>
      <div class="grid">
        <div class="card"><h3>1. Dashboard Operativa</h3><p>Panoramica real-time di dispositivi, server attivi, segmenti di rete, posture difensiva, alert SOC e punteggio di rischio.</p></div>
        <div class="card"><h3>2. Enterprise Network Lab</h3><p>Canvas visuale drag-and-drop con {len(DEVICE_CATALOG)} template di dispositivi, configurazione IP/Subnet/VLAN/ACL/Routing e verifica raggiungibilità reale.</p></div>
        <div class="card"><h3>3. Attack Simulation</h3><p>{len(ATTACK_CATALOG)} attacchi singoli e {len(PREBUILT_ATTACK_CHAINS)} attack chain pronte (oltre a chain custom) eseguibili in modalità Run All, Step-by-Step o Live Streaming WebSocket.</p></div>
        <div class="card"><h3>4. SOC &amp; Defense Center</h3><p>Correlazione alert SIEM, isolamento host, blocco regole NGFW, disable account, vulnerabilità, containment SOAR e comparatore A/B tra preset Standard e Hardened.</p></div>
        <div class="card"><h3>5. Cybersecurity Academy</h3><p>Moduli formativi su multi-tenancy MSP, Kill Chain e Zero Trust con drill investigativi e quiz valutati.</p></div>
        <div class="card"><h3>6. Risk &amp; Impact Analysis</h3><p>Analisi impatto finanziario stimato, rischio SLA verso clienti tenant e raccomandazioni di hardening ordinate per efficacia.</p></div>
      </div>
    </section>

    <section>
      <h2>Modello di Riferimento MSP ({len(ref_devices)} Dispositivi, {len(ref_topo.vlans)} VLAN)</h2>
      <p>La topologia di riferimento modella un Managed Services Provider con servizi condivisi, SOC centrale e due ambienti clienti separati (<code>tenant-alpha</code> e <code>tenant-beta</code>) per studiare la propagazione trasversale in assenza di segmentazione e l'efficacia delle difese.</p>
      <table>
        <thead><tr><th>VLAN</th><th>Nome</th><th>Zona</th><th>Tenant</th><th>Subnet</th><th>Stato Preset Base</th></tr></thead>
        <tbody>{vlan_rows}</tbody>
      </table>
    </section>

    <section>
      <h2>Catalogo Tecniche di Attacco ({len(ATTACK_CATALOG)} Tecniche)</h2>
      <ul>{attack_items}</ul>
    </section>

    <section>
      <h2>Architettura di Accesso e Isolamento Multi-Utente</h2>
      <p>La piattaforma supporta sia <strong>Modalità Ospite</strong> immediata con workspace isolato lato server per browser (<code>X-Session-Id</code>), sia <strong>Account &amp; Cloud Sync</strong> autenticato tramite Bearer token persistito su PostgreSQL/SQLite. I canali WebSocket usano ticket monouso opachi emessi via <code>POST /api/ws/ticket</code> (TTL 20s, zero JWT in URL), con pool di sessione separati per utenti autenticati e ospiti, header di sicurezza HTTP (CSP, X-Frame-Options, nosniff, HSTS) e rate limiting proxy-aware.</p>
    </section>
  </main>
</body>
</html>"""
    return HTMLResponse(content=html)


@app.get("/api/dashboard/summary")
def dashboard_summary(ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = ctx.current_owner_id
    state = ctx.engine.get_state()
    topo = ctx.engine.topology
    def_engine = DefenseEngine(topo)
    mttd, mttr_factor, posture_score = def_engine.compute_timing_metrics()

    total_devices = len([d for d in topo.devices if d.device_type != "internet"])
    active_servers = len([
        d for d in topo.devices
        if d.category.value in ("server", "virtualization_cloud", "storage_backup")
        and d.status not in (DeviceStatus.DOWN, DeviceStatus.ENCRYPTED)
    ])
    total_servers = len([
        d for d in topo.devices
        if d.category.value in ("server", "virtualization_cloud", "storage_backup")
    ])
    enabled_defenses = len([d for d in topo.defenses if d.enabled])
    sim_vulns = sum(len([v for v in d.vulnerabilities if not v.patched]) for d in topo.devices)
    sim_vulns += sum(len([s for s in d.services if s.vulnerable]) for d in topo.devices)

    compromised_count = len([
        d for d in topo.devices
        if d.status in (DeviceStatus.COMPROMISED, DeviceStatus.ENCRYPTED, DeviceStatus.DOWN)
    ])
    isolated_count = len([d for d in topo.devices if d.status == DeviceStatus.ISOLATED])
    open_alerts = [a for a in ctx.engine.soc_engine.alerts if a.status in ("open", "investigating")]
    open_incidents = [i for i in ctx.engine.soc_engine.incidents if i.status not in ("recovered",)]

    return {
        "topology_id": topo.id,
        "topology_name": topo.name,
        "tenants": topo.tenants,
        "total_devices": total_devices,
        "active_servers": active_servers,
        "total_servers": total_servers,
        "network_segments": len(topo.vlans),
        "active_links": len([l for l in topo.links if l.active]),
        "total_links": len(topo.links),
        "enabled_defenses": enabled_defenses,
        "total_defenses": len(topo.defenses),
        "defense_posture_pct": posture_score,
        "mttd_hours": mttd,
        "mttr_factor": mttr_factor,
        "simulated_vulnerabilities": sim_vulns,
        "available_attacks": len(ATTACK_CATALOG),
        "available_chains": len(PREBUILT_ATTACK_CHAINS) + len(rt.repo.list_custom_chains(owner_id=owner_id)),
        "compromised_devices": compromised_count,
        "isolated_devices": isolated_count,
        "open_alerts_count": len(open_alerts),
        "open_incidents_count": len(open_incidents),
        "recent_alerts": [a.model_dump() for a in ctx.engine.soc_engine.alerts[:6]],
        "recent_simulations": rt.repo.list_simulation_runs(limit=10, owner_id=owner_id),
        "risk_report": state["risk_report"],
        "simulation_status": state["status"],
        "simulation_tick": state["tick"],
    }


# =============================================================================
# CATALOGS (DEVICES, ATTACKS, ATTACK CHAINS)
# =============================================================================
@app.get("/api/catalog/devices")
def list_device_catalog(_: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    return {"devices": DEVICE_CATALOG, "count": len(DEVICE_CATALOG)}


@app.get("/api/catalog/attacks")
def list_attacks(
    category: Optional[str] = None,
    difficulty: Optional[str] = None,
    search: Optional[str] = None,
    _: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    items = ATTACK_CATALOG
    if category and category != "Tutte":
        items = [a for a in items if a.category.lower() == category.lower()]
    if difficulty and difficulty != "Tutte":
        items = [a for a in items if a.difficulty.lower() == difficulty.lower()]
    if search:
        q = search.lower().strip()
        items = [
            a for a in items
            if q in a.name.lower()
            or q in a.description.lower()
            or any(q in m.lower() for m in a.mitre_techniques)
            or q in a.category.lower()
        ]
    categories = sorted(list({a.category for a in ATTACK_CATALOG}))
    return {"attacks": [a.model_dump() for a in items], "count": len(items), "categories": categories}


@app.get("/api/catalog/chains")
def list_chains(ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = ctx.current_owner_id
    custom = rt.repo.list_custom_chains(owner_id=owner_id)
    return {
        "prebuilt": [c.model_dump() for c in PREBUILT_ATTACK_CHAINS],
        "custom": [c.model_dump() for c in custom],
        "all": [c.model_dump() for c in PREBUILT_ATTACK_CHAINS] + [c.model_dump() for c in custom],
    }


@app.post("/api/catalog/chains")
def save_custom_chain(chain: AttackChain, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    rt = get_runtime()
    for step in chain.steps:
        if step.attack_id not in ATTACK_BY_ID:
            raise HTTPException(status_code=400, detail=f"Attacco sconosciuto nello step {step.step_order}: {step.attack_id}")
    if not chain.id:
        chain.id = f"custom-chain-{uuid.uuid4().hex[:6]}"
    saved = rt.repo.save_custom_chain(chain, owner_id=ctx.current_owner_id)
    return {"ok": True, "chain": saved.model_dump()}


@app.delete("/api/catalog/chains/{chain_id}")
def delete_custom_chain(chain_id: str, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    rt = get_runtime()
    deleted = rt.repo.delete_custom_chain(chain_id, owner_id=ctx.current_owner_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Attack chain personalizzata non trovata")
    return {"ok": True}


# =============================================================================
# TOPOLOGIES & NETWORK LAB
# =============================================================================
@app.get("/api/topologies")
def list_topologies(ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = ctx.current_owner_id
    return {"topologies": rt.repo.list_topologies(owner_id=owner_id), "active_id": ctx.engine.topology.id}


@app.get("/api/topologies/active")
def get_active_topology(ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    return {"topology": ctx.engine.topology.model_dump()}


@app.post("/api/topologies")
async def save_topology(
    topology: Topology,
    activate: bool = Query(default=True),
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = ctx.current_owner_id
    if not topology.id:
        topology.id = f"topo-{uuid.uuid4().hex[:8]}"
    if not topology.defenses:
        topology.defenses = default_defenses(protected_preset=False)
    saved = rt.repo.save_topology(topology, owner_id=owner_id)
    if owner_id:
        rt.repo.save_user_workspace(owner_id, "network-lab", saved)
    if activate:
        await ctx.cancel_stream()
        ctx.engine.load_topology(saved)
        await ctx.broadcast_state()
    return {"ok": True, "topology": saved.model_dump()}


@app.put("/api/topologies/active")
async def update_active_topology(
    topology: Topology,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    """Live update from Network Lab editor without necessarily resetting simulation ID."""
    rt = get_runtime()
    await ctx.cancel_stream()
    if not topology.defenses:
        topology.defenses = copy.deepcopy(ctx.engine.topology.defenses)
    ctx.engine.load_topology(topology)
    if ctx.current_owner_id:
        rt.repo.save_user_workspace(ctx.current_owner_id, "network-lab", ctx.engine.topology)
    await ctx.broadcast_state()
    return {"ok": True, "topology": ctx.engine.topology.model_dump()}


@app.post("/api/topologies/load/{topology_id}")
async def load_topology(topology_id: str, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    rt = get_runtime()
    topo = rt.repo.load_topology(topology_id)
    if not topo:
        raise HTTPException(status_code=404, detail=f"Topologia '{topology_id}' non trovata")
    await ctx.cancel_stream()
    ctx.engine.load_topology(topo)
    await ctx.broadcast_state()
    return {"ok": True, "topology": ctx.engine.topology.model_dump(), "state": ctx.engine.get_state()}


@app.post("/api/topologies/preset/{preset_name}")
async def load_preset(preset_name: str, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    if preset_name not in ("default", "protected"):
        raise HTTPException(status_code=400, detail="Preset valido: 'default' o 'protected'")
    topo = build_sorint_msp_topology(protected_preset=(preset_name == "protected"))
    await ctx.cancel_stream()
    ctx.engine.load_topology(topo)
    await ctx.broadcast_state()
    return {"ok": True, "topology": ctx.engine.topology.model_dump(), "state": ctx.engine.get_state()}


@app.post("/api/topologies/{topology_id}/duplicate")
def duplicate_topology(
    topology_id: str,
    body: Optional[DuplicateTopologyRequest] = None,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    rt = get_runtime()
    if topology_id == ctx.engine.topology.id:
        src = copy.deepcopy(ctx.engine.topology)
    else:
        src = rt.repo.load_topology(topology_id)
    if not src:
        raise HTTPException(status_code=404, detail="Topologia sorgente non trovata")
    clone = copy.deepcopy(src)
    clone.id = f"topo-{uuid.uuid4().hex[:8]}"
    clone.is_preset = False
    clone.name = (body.name if body and body.name else f"Copia di {src.name}")
    saved = rt.repo.save_topology(clone, owner_id=ctx.current_owner_id)
    return {"ok": True, "topology": saved.model_dump()}


@app.delete("/api/topologies/{topology_id}")
def delete_topology(topology_id: str, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    rt = get_runtime()
    if topology_id in ("sorint-msp-default", "sorint-msp-protected"):
        raise HTTPException(status_code=400, detail="I preset di riferimento SORINT non possono essere eliminati")
    deleted = rt.repo.delete_topology(topology_id, owner_id=ctx.current_owner_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Topologia non trovata")
    return {"ok": True}


@app.post("/api/network/reachability")
def test_reachability(req: ReachabilityRequest, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    ne = NetworkEngine(ctx.engine.topology)
    res = ne.check_reachability(
        req.source_id,
        req.target_id,
        port=req.port,
        protocol=req.protocol,
        require_same_l2=req.require_same_l2,
    )
    return res.model_dump()


# =============================================================================
# DEFENSES & CONFIG A vs CONFIG B COMPARATOR
# =============================================================================
@app.get("/api/defenses")
def get_defenses(ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    de = DefenseEngine(ctx.engine.topology)
    mttd, mttr_factor, posture = de.compute_timing_metrics()
    return {
        "defenses": [d.model_dump() for d in ctx.engine.topology.defenses],
        "mttd_hours": mttd,
        "mttr_factor": mttr_factor,
        "posture_score": posture,
    }


@app.put("/api/defenses/{defense_id}")
async def update_defense(
    defense_id: str,
    req: DefenseUpdateRequest,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    updated = None
    for topo in (ctx.engine.topology, ctx.engine.initial_topology):
        for df in topo.defenses:
            if df.id == defense_id:
                if req.enabled is not None:
                    df.enabled = req.enabled
                if req.level is not None:
                    df.level = req.level
                updated = df
        if defense_id == "network_segmentation" and req.enabled is not None:
            for v in topo.vlans:
                if v.vlan_id in (100, 200):
                    v.isolated = req.enabled
            for dev in topo.devices:
                for rule in dev.firewall_rules:
                    if rule.id in ("FW-06", "FW-07"):
                        rule.action = "deny" if req.enabled else "allow"
    if not updated:
        raise HTTPException(status_code=404, detail=f"Difesa '{defense_id}' non trovata")
    ctx.engine.network_engine.refresh()
    ctx.engine.defense_engine = DefenseEngine(ctx.engine.topology)
    await ctx.broadcast_state()
    return {"ok": True, "defense": updated.model_dump(), "defenses": [d.model_dump() for d in ctx.engine.topology.defenses]}


@app.post("/api/defenses/apply-preset")
async def apply_defense_preset(
    req: DefensePresetRequest,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    hardened = (req.mode == "hardened")
    for topo in (ctx.engine.topology, ctx.engine.initial_topology):
        topo.defenses = default_defenses(protected_preset=hardened)
        for v in topo.vlans:
            if v.vlan_id in (100, 200):
                v.isolated = hardened
        for dev in topo.devices:
            dev.protections.edr = hardened or dev.device_type in ("siem_server", "edr_server")
            dev.protections.mfa = hardened or dev.device_type in ("siem_server", "edr_server")
            dev.protections.pam_enforced = hardened or dev.device_type in ("siem_server", "edr_server", "immutable_backup")
            dev.protections.waf_enabled = hardened
            dev.protections.ips_enabled = hardened
            dev.protections.dns_security = hardened
            dev.protections.zero_trust_agent = hardened
            dev.protections.immutable_backup = hardened or dev.device_type == "immutable_backup"
            dev.protections.patched = hardened or dev.device_type in ("siem_server", "edr_server")
            for rule in dev.firewall_rules:
                if rule.id in ("FW-06", "FW-07"):
                    rule.action = "deny" if hardened else "allow"
    ctx.engine.network_engine.refresh()
    ctx.engine.defense_engine = DefenseEngine(ctx.engine.topology)
    await ctx.broadcast_state()
    return {"ok": True, "mode": req.mode, "defenses": [d.model_dump() for d in ctx.engine.topology.defenses]}


@app.post("/api/simulation/compare")
def compare_configurations(
    req: CompareConfigsRequest,
    request: Request,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_compare", limit=15, window_seconds=60)
    if req.attack_id not in ATTACK_BY_ID:
        raise HTTPException(status_code=404, detail=f"Attacco '{req.attack_id}' non trovato")
    res: ComparisonResult = ctx.engine.compare_configurations(
        attack_id=req.attack_id,
        source_device_id=req.source_device_id,
        target_device_id=req.target_device_id,
        config_a_defenses=req.config_a_defenses,
        config_b_defenses=req.config_b_defenses,
    )
    return res.model_dump()


# =============================================================================
# SIMULATION ENGINE CONTROLS
# =============================================================================
@app.get("/api/simulation/state")
def get_simulation_state(ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    return ctx.engine.get_state()


@app.get("/api/simulation/runs")
def get_simulation_runs(
    limit: int = 20,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    return {"runs": get_runtime().repo.list_simulation_runs(limit=limit, owner_id=ctx.current_owner_id)}


@app.post("/api/simulation/start-attack")
async def start_attack(
    req: StartAttackRequest,
    request: Request,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_start", limit=25, window_seconds=60)
    rt = get_runtime()
    owner_id = ctx.current_owner_id
    await ctx.cancel_stream()
    ctx.engine.speed = req.speed
    prep = ctx.engine.prepare_single_attack(
        req.attack_id, req.source_device_id, req.target_device_id, reset_first=req.reset_first
    )
    if not prep.get("ok"):
        raise HTTPException(status_code=400, detail=prep.get("error", "Errore avvio simulazione"))

    attack_name = ATTACK_BY_ID[req.attack_id].name
    if req.mode == "run":
        state = ctx.engine.run_all()
        rt.persist_if_completed(ctx, attack_name, owner_id=owner_id)
        await ctx.broadcast_state()
        return state
    elif req.mode == "step":
        ctx.engine.status = "paused"
        state = ctx.engine.step()
        rt.persist_if_completed(ctx, attack_name, owner_id=owner_id)
        await ctx.broadcast_state()
        return state
    else:
        ctx.engine.status = "running"
        await ctx.broadcast_state()
        ctx.stream_task = asyncio.create_task(rt.run_stream_loop(ctx, attack_name))
        return ctx.engine.get_state()


@app.post("/api/simulation/start-chain")
async def start_chain(
    req: StartChainRequest,
    request: Request,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_start", limit=25, window_seconds=60)
    rt = get_runtime()
    owner_id = ctx.current_owner_id
    await ctx.cancel_stream()
    ctx.engine.speed = req.speed

    chain: Optional[AttackChain] = req.custom_chain
    if not chain and req.chain_id:
        all_chains = PREBUILT_ATTACK_CHAINS + rt.repo.list_custom_chains(owner_id=owner_id)
        chain = next((c for c in all_chains if c.id == req.chain_id), None)
    if not chain:
        raise HTTPException(status_code=404, detail="Attack Chain non trovata o non fornita")

    prep = ctx.engine.prepare_attack_chain(chain, reset_first=req.reset_first)
    if not prep.get("ok"):
        raise HTTPException(status_code=400, detail=prep.get("error", "Errore preparazione catena"))

    if req.mode == "run":
        state = ctx.engine.run_all()
        rt.persist_if_completed(ctx, chain.name, owner_id=owner_id)
        await ctx.broadcast_state()
        return state
    elif req.mode == "step":
        ctx.engine.status = "paused"
        state = ctx.engine.step()
        rt.persist_if_completed(ctx, chain.name, owner_id=owner_id)
        await ctx.broadcast_state()
        return state
    else:
        ctx.engine.status = "running"
        await ctx.broadcast_state()
        ctx.stream_task = asyncio.create_task(rt.run_stream_loop(ctx, chain.name))
        return ctx.engine.get_state()


@app.post("/api/simulation/step")
async def step_simulation(request: Request, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_step", limit=60, window_seconds=60)
    rt = get_runtime()
    if ctx.engine.pending_steps and ctx.engine.status in ("idle", "paused", "running"):
        ctx.engine.status = "paused"
    state = ctx.engine.step()
    scenario_name = (
        ATTACK_BY_ID[ctx.engine.current_attack_id].name
        if ctx.engine.current_attack_id in ATTACK_BY_ID
        else (ctx.engine.current_chain_id or "Simulazione Step-by-Step")
    )
    rt.persist_if_completed(ctx, scenario_name, owner_id=ctx.current_owner_id)
    await ctx.broadcast_state()
    return state


async def _play_ctx(rt: AppRuntime, ctx: SessionContext) -> Dict[str, Any]:
    if not ctx.engine.pending_steps:
        return ctx.engine.get_state()
    ctx.engine.status = "running"
    scenario_name = (
        ATTACK_BY_ID[ctx.engine.current_attack_id].name
        if ctx.engine.current_attack_id in ATTACK_BY_ID
        else (ctx.engine.current_chain_id or "Attack Chain")
    )
    await ctx.cancel_stream()
    ctx.stream_task = asyncio.create_task(rt.run_stream_loop(ctx, scenario_name))
    return ctx.engine.get_state()


@app.post("/api/simulation/play")
async def play_simulation(request: Request, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_step", limit=60, window_seconds=60)
    return await _play_ctx(get_runtime(), ctx)


@app.post("/api/simulation/pause")
async def pause_simulation(ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    await ctx.cancel_stream()
    state = ctx.engine.pause()
    await ctx.broadcast_state()
    return state


@app.post("/api/simulation/resume")
async def resume_simulation(request: Request, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_step", limit=60, window_seconds=60)
    return await _play_ctx(get_runtime(), ctx)


@app.post("/api/simulation/stop")
async def stop_simulation(ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    await ctx.cancel_stream()
    state = ctx.engine.stop()
    await ctx.broadcast_state()
    return state


@app.post("/api/simulation/reset")
async def reset_simulation(ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    await ctx.cancel_stream()
    ctx.engine.reset()
    state = ctx.engine.get_state()
    await ctx.broadcast_state()
    return state


@app.put("/api/simulation/speed")
async def set_simulation_speed(req: SpeedRequest, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    ctx.engine.speed = req.speed
    await ctx.broadcast_state()
    return {"ok": True, "speed": ctx.engine.speed}


# =============================================================================
# SOC & DEFENSE CENTER
# =============================================================================
@app.get("/api/soc/overview")
def soc_overview(ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    topo = ctx.engine.topology
    compromised = [
        d.model_dump() for d in topo.devices
        if d.status in (DeviceStatus.COMPROMISED, DeviceStatus.ENCRYPTED, DeviceStatus.DOWN, DeviceStatus.DEGRADED, DeviceStatus.ISOLATED)
    ]
    return {
        "alerts": [a.model_dump() for a in ctx.engine.soc_engine.alerts],
        "incidents": [i.model_dump() for i in ctx.engine.soc_engine.incidents],
        "system_logs": ctx.engine.soc_engine.system_logs[:150],
        "affected_devices": compromised,
        "defenses": [d.model_dump() for d in topo.defenses],
    }


@app.post("/api/soc/incidents")
async def open_incident(req: OpenIncidentRequest, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    inc = ctx.engine.soc_engine.open_incident(req.title, req.alert_ids, severity=req.severity)
    await ctx.broadcast_state()
    return {"ok": True, "incident": inc.model_dump()}


@app.patch("/api/soc/alerts/{alert_id}")
async def update_alert(
    alert_id: str,
    req: AlertStatusRequest,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    res = ctx.engine.soc_engine.update_alert_status(alert_id, req.status)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res["message"])
    await ctx.broadcast_state()
    return res


@app.patch("/api/soc/incidents/{incident_id}")
async def update_incident(
    incident_id: str,
    req: IncidentStatusRequest,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    res = ctx.engine.soc_engine.update_incident_status(incident_id, req.status, req.note)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res["message"])
    await ctx.broadcast_state()
    return res


@app.post("/api/soc/actions/isolate")
async def soc_isolate(req: IsolateDeviceRequest, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    res = ctx.engine.soc_engine.isolate_device(req.device_id, tick=ctx.engine.tick)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res["message"])
    ctx.engine.network_engine.refresh()
    ctx.engine._emit("soc_action", Severity.MEDIUM, res["message"], target_id=req.device_id)
    await ctx.broadcast_state()
    return res


@app.post("/api/soc/actions/block")
async def soc_block(req: BlockTrafficRequest, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    res = ctx.engine.soc_engine.block_communication(
        req.firewall_id or "ngfw-01", req.src_cidr, req.dst_cidr, req.port, tick=ctx.engine.tick
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res["message"])
    ctx.engine.network_engine.refresh()
    ctx.engine._emit("soc_action", Severity.MEDIUM, res["message"])
    await ctx.broadcast_state()
    return res


@app.post("/api/soc/actions/disable-account")
async def soc_disable_account(
    req: DisableAccountRequest,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    res = ctx.engine.soc_engine.disable_account(req.device_id, req.username, tick=ctx.engine.tick)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res["message"])
    ctx.engine._emit("soc_action", Severity.LOW, res["message"], target_id=req.device_id)
    await ctx.broadcast_state()
    return res


@app.post("/api/soc/actions/scan")
async def soc_vuln_scan(req: VulnScanRequest, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    res = ctx.engine.soc_engine.run_vulnerability_scan(req.target_device_id, tick=ctx.engine.tick)
    ctx.engine._emit("soc_action", Severity.LOW, res["message"], target_id=req.target_device_id)
    await ctx.broadcast_state()
    return res


@app.post("/api/soc/actions/soar-contain")
async def soc_soar_contain(ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    res = ctx.engine.soc_engine.run_soar_containment(tick=ctx.engine.tick)
    ctx.engine.network_engine.refresh()
    ctx.engine._emit("soc_action", Severity.HIGH, res["message"])
    await ctx.broadcast_state()
    return res


@app.post("/api/soc/actions/restore")
async def soc_restore(req: RestoreDeviceRequest, ctx: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    res = ctx.engine.soc_engine.restore_device(req.device_id, tick=ctx.engine.tick)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res["message"])
    ctx.engine.network_engine.refresh()
    ctx.engine._emit("recovery", Severity.LOW, res["message"], target_id=req.device_id)
    await ctx.broadcast_state()
    return res


# =============================================================================
# CYBERSECURITY ACADEMY & QUIZZES
# =============================================================================
@app.get("/api/academy/modules")
def academy_modules(_: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    mods = get_runtime().academy.get_modules()
    return {"modules": mods, "count": len(mods)}


@app.get("/api/academy/drill")
def academy_drill(_: SessionContext = Depends(get_session_ctx)) -> Dict[str, Any]:
    return get_runtime().academy.get_drill()


@app.get("/api/academy/quiz")
def academy_quiz(
    level: Optional[str] = None,
    module_id: Optional[str] = None,
    _: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    qs = get_runtime().academy.get_quiz_questions(level=level, module_id=module_id)
    return {"questions": qs, "count": len(qs)}


@app.post("/api/academy/quiz/submit")
def submit_quiz(
    req: QuizSubmitRequest,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    rt = get_runtime()
    graded = rt.academy.grade_quiz(req.answers, level=req.level)
    eff_uid = ctx.current_owner_id or req.user_id
    saved = rt.repo.save_quiz_result(eff_uid, graded)
    return saved


@app.get("/api/academy/quiz/progress")
def quiz_progress(
    user_id: str = "analyst-default",
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    eff_uid = ctx.current_owner_id or user_id
    return {"history": get_runtime().repo.get_quiz_progress(user_id=eff_uid)}


# =============================================================================
# RISK & IMPACT ANALYSIS
# =============================================================================
@app.get("/api/risk/report")
def get_risk_report(
    request: Request,
    seed: int = 42,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "risk_report", limit=25, window_seconds=60)
    report = ctx.engine.risk_engine.calculate_report(ctx.engine.simulation_id, seed=seed)
    return report.model_dump()


# =============================================================================
# WEBSOCKET TICKET & LIVE SIMULATION STREAM
# =============================================================================
@app.post("/api/ws/ticket")
def issue_websocket_ticket(
    request: Request,
    response: Response,
    ctx: SessionContext = Depends(get_session_ctx),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "ws_ticket", limit=30, window_seconds=60)
    rt = get_runtime()
    ticket = rt.issue_ws_ticket(ctx.key)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return {"ticket": ticket, "expires_in": rt.WS_TICKET_TTL_SECONDS}


@app.websocket("/ws/simulation/{sim_id}")
async def simulation_websocket(
    websocket: WebSocket,
    sim_id: str,
    ticket: Optional[str] = Query(default=None),
    token: Optional[str] = Query(default=None),
):
    if token is not None or "token" in websocket.query_params:
        await websocket.close(code=1008, reason="Parametro token in query string non consentito")
        return
    rt = get_runtime()
    ws_key = rt.consume_ws_ticket(ticket)
    if not ws_key:
        await websocket.close(code=1008, reason="WebSocket ticket mancante, scaduto o già utilizzato")
        return
    if _require_auth_enabled() and not ws_key.startswith("user:"):
        await websocket.close(code=1008, reason="Autenticazione richiesta")
        return
    ctx = rt.get_session(ws_key)
    await ctx.ws_manager.connect(websocket)
    try:
        await websocket.send_json({"type": "simulation_state", "data": ctx.engine.get_state()})
        while True:
            raw = await websocket.receive_text()
            ctx.touch()
            if raw == "ping":
                await websocket.send_json({"type": "pong"})
            elif raw == "get_state":
                await websocket.send_json({"type": "simulation_state", "data": ctx.engine.get_state()})
    except WebSocketDisconnect:
        ctx.ws_manager.disconnect(websocket)
    except Exception:
        ctx.ws_manager.disconnect(websocket)


# =============================================================================
# STATIC FRONTEND SPA SERVING (single-server / standalone EXE mode)
# =============================================================================
def _resolve_frontend_dist() -> Optional[Path]:
    candidates: List[Path] = []
    env_dir = os.getenv("FRONTEND_DIST_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / "frontend_dist")
    app_root = Path(__file__).resolve().parents[2]
    candidates.append(app_root / "frontend_dist")
    candidates.append(app_root / "frontend" / "dist")
    candidates.append(Path(__file__).resolve().parents[3] / "frontend" / "dist")
    for cand in candidates:
        if (cand / "index.html").is_file():
            return cand
    return None


_FRONTEND_DIST = _resolve_frontend_dist()
if _FRONTEND_DIST:
    _assets_dir = _FRONTEND_DIST / "assets"
    if _assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="frontend_assets")

    @app.get("/", include_in_schema=False)
    def serve_spa_root():
        return FileResponse(str(_FRONTEND_DIST / "index.html"))

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa_fallback(full_path: str):
        if full_path.startswith("api/") or full_path.startswith("ws/"):
            raise HTTPException(status_code=404, detail="Endpoint non trovato")
        target = (_FRONTEND_DIST / full_path).resolve()
        if str(target).startswith(str(_FRONTEND_DIST.resolve())) and target.is_file():
            return FileResponse(str(target))
        return FileResponse(str(_FRONTEND_DIST / "index.html"))
