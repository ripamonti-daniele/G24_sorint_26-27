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
from app.engines.classroom_engine import (
    ClassroomManager,
    ClassroomRoom,
    build_incident_report_payload,
    compute_scorecard,
    render_incident_report_markdown,
    sanitize_alert_for_trainee,
    sanitize_soc_overview_for_trainee,
    sanitize_state_for_trainee,
)
from app.engines.defense_engine import DefenseEngine, default_defenses
from app.engines.network_engine import NetworkEngine
from app.engines.simulation_engine import SimulationEngine, sanitize_baseline_topology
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


class UnblockRuleRequest(BaseModel):
    rule_id: str
    firewall_id: Optional[str] = None


class NoiseConfigRequest(BaseModel):
    noise_level: str = Field(pattern="^(off|low|medium|high)$")
    seed: Optional[int] = None


class AlertTriageRequest(BaseModel):
    action: str = Field(pattern="^(investigating|dismissed_fp|escalated_tp)$")
    note: Optional[str] = None


class ClassroomCreateRequest(BaseModel):
    display_name: str = "Instructor"


class ClassroomJoinRequest(BaseModel):
    room_code: str = Field(min_length=4, max_length=24)
    display_name: str = "SOC Analyst"


class ClassroomRevealRequest(BaseModel):
    room_code: Optional[str] = None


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


def _rate_limit_scale() -> float:
    raw = os.getenv("RATE_LIMIT_SCALE", "1.0").strip()
    try:
        val = float(raw)
    except ValueError:
        return 1.0
    return max(0.5, min(20.0, val))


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
    scaled_limit = max(1, int(round(limit * _rate_limit_scale())))
    allowed, retry_after = rt.rate_limiter.check(f"{bucket}:{ip}", limit=scaled_limit, window_seconds=window_seconds)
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
        self.lock: asyncio.Lock = asyncio.Lock()
        self.current_owner_id: Optional[str] = owner_id
        self.last_accessed: float = time.monotonic()

    def touch(self) -> None:
        self.last_accessed = time.monotonic()

    async def broadcast_state(self) -> None:
        state = self.engine.get_state()
        await self.ws_manager.broadcast({
            "type": "simulation_state",
            "state_epoch": state.get("state_epoch", 1),
            "data": state,
        })

    async def cancel_stream(self) -> None:
        if self.stream_task and not self.stream_task.done():
            self.stream_task.cancel()
            try:
                await self.stream_task
            except asyncio.CancelledError:
                pass
        self.stream_task = None


class ActiveContext:
    """Resolved request scope binding a caller session to either Solo sandbox or a shared Classroom."""

    def __init__(
        self,
        caller_key: str,
        caller_ctx: SessionContext,
        room: Optional[ClassroomRoom],
        role: str,
    ):
        self.caller_key = caller_key
        self.caller_ctx = caller_ctx
        self.room = room
        self.role = role

    @property
    def engine(self) -> SimulationEngine:
        return self.room.engine if self.room else self.caller_ctx.engine

    @property
    def lock(self) -> asyncio.Lock:
        return self.room.lock if self.room else self.caller_ctx.lock

    @property
    def owner_id(self) -> Optional[str]:
        return self.caller_ctx.current_owner_id

    @property
    def is_blind_trainee(self) -> bool:
        return self.role == "trainee" and self.room is not None and not self.room.revealed

    @property
    def actor_label(self) -> str:
        if self.room:
            if self.role == "instructor":
                return f"Instructor ({self.room.instructor_name})"
            t = self.room.trainees.get(self.caller_key)
            if t:
                return f"Trainee ({t['display_name']})"
        return self.caller_ctx.current_owner_id or "SOC Analyst"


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
        self.classroom = ClassroomManager()
        self.room_stream_tasks: Dict[str, asyncio.Task] = {}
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

    def build_classroom_status(self, caller_key: str) -> Dict[str, Any]:
        room, role = self.classroom.get_caller_room(caller_key)
        if not room:
            ctx = self.auth_sessions.get(caller_key) or self.guest_sessions.get(caller_key)
            return {
                "role": "solo",
                "room_code": None,
                "blind_active": False,
                "revealed": False,
                "participants_count": 1,
                "trainees": [],
                "noise_level": ctx.engine.soc_engine.noise_level if ctx else "off",
                "scorecard": None,
                "revealed_truth": None,
            }
        is_blind_hidden = (role == "trainee" and not room.revealed)
        scorecard_data = None if is_blind_hidden else compute_scorecard(room.engine).model_dump()
        truth_data = None
        if not is_blind_hidden:
            truth_data = {
                "attack_id": room.engine.current_attack_id,
                "chain_id": room.engine.current_chain_id,
                "scenario_name": room.engine.current_scenario_name,
                "noise_level": room.engine.soc_engine.noise_level,
            }
        return {
            "role": role,
            "room_code": room.room_code,
            "instructor_name": room.instructor_name,
            "blind_active": room.blind_active and not room.revealed,
            "revealed": room.revealed,
            "participants_count": 1 + len(room.trainees),
            "trainees": [
                {"display_name": t["display_name"], "joined_at": t["joined_at"]}
                for t in room.trainees.values()
            ],
            "noise_level": None if is_blind_hidden else room.engine.soc_engine.noise_level,
            "scorecard": scorecard_data,
            "revealed_truth": truth_data,
        }

    def serialize_state_for_caller(self, caller_key: str) -> Dict[str, Any]:
        room, role = self.classroom.get_caller_room(caller_key)
        if room:
            raw = room.engine.get_state()
            payload = sanitize_state_for_trainee(raw) if (role == "trainee" and not room.revealed) else raw
            payload["classroom"] = self.build_classroom_status(caller_key)
            return payload
        ctx = self.get_session(caller_key)
        payload = ctx.engine.get_state()
        payload["classroom"] = self.build_classroom_status(caller_key)
        return payload

    async def cancel_room_stream(self, room_code: str) -> None:
        task = self.room_stream_tasks.pop(room_code, None)
        if task and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    async def cancel_scope_stream(self, scope: ActiveContext) -> None:
        if scope.room:
            await self.cancel_room_stream(scope.room.room_code)
        else:
            await scope.caller_ctx.cancel_stream()

    async def _reset_scope_locked(self, scope: ActiveContext) -> Dict[str, Any]:
        """Must be called while holding scope.lock."""
        await self.cancel_scope_stream(scope)
        if scope.room:
            scope.room.reset_round()
        else:
            scope.caller_ctx.engine.reset()
        await self.broadcast_scope(scope)
        return self.serialize_state_for_caller(scope.caller_key)

    async def broadcast_for_caller(self, caller_key: str) -> None:
        room, _ = self.classroom.get_caller_room(caller_key)
        if room:
            await self.broadcast_room(room)
        else:
            ctx = self.get_session(caller_key)
            payload = self.serialize_state_for_caller(caller_key)
            await ctx.ws_manager.broadcast({
                "type": "simulation_state",
                "state_epoch": payload.get("state_epoch", 1),
                "data": payload,
            })

    async def broadcast_scope(self, scope: ActiveContext) -> None:
        if scope.room:
            await self.broadcast_room(scope.room)
        else:
            payload = self.serialize_state_for_caller(scope.caller_key)
            await scope.caller_ctx.ws_manager.broadcast({
                "type": "simulation_state",
                "state_epoch": payload.get("state_epoch", 1),
                "data": payload,
            })

    async def broadcast_room(self, room: ClassroomRoom) -> None:
        keys = [room.instructor_session_key] + list(room.trainees.keys())
        for k in keys:
            ctx = self.auth_sessions.get(k) or self.guest_sessions.get(k)
            if ctx and ctx.ws_manager.clients:
                payload = self.serialize_state_for_caller(k)
                await ctx.ws_manager.broadcast({
                    "type": "simulation_state",
                    "state_epoch": payload.get("state_epoch", 1),
                    "data": payload,
                })

    async def broadcast_state(self) -> None:
        await self.broadcast_for_caller("default")

    async def cancel_stream(self) -> None:
        for ctx in list(self.auth_sessions.values()) + list(self.guest_sessions.values()):
            await ctx.cancel_stream()
        for rc in list(self.room_stream_tasks.keys()):
            await self.cancel_room_stream(rc)

    async def run_stream_loop(self, ctx: SessionContext, scenario_name: str, expected_epoch: int) -> None:
        try:
            while True:
                async with ctx.lock:
                    if (
                        ctx.engine.state_epoch != expected_epoch
                        or ctx.engine.status != "running"
                        or not ctx.engine.pending_steps
                    ):
                        break
                    ctx.engine.step()
                    if ctx.engine.state_epoch != expected_epoch:
                        break
                    await self.broadcast_for_caller(ctx.key)
                    if not ctx.engine.pending_steps or ctx.engine.status != "running":
                        break
                    delay = max(0.2, 0.9 / max(0.25, ctx.engine.speed))
                await asyncio.sleep(delay)
            async with ctx.lock:
                if ctx.engine.state_epoch == expected_epoch:
                    self.persist_if_completed(ctx, scenario_name)
                    await self.broadcast_for_caller(ctx.key)
        except asyncio.CancelledError:
            pass

    async def run_room_stream_loop(self, room: ClassroomRoom, scenario_name: str, expected_epoch: int) -> None:
        try:
            while True:
                async with room.lock:
                    if (
                        room.engine.state_epoch != expected_epoch
                        or room.engine.status != "running"
                        or not room.engine.pending_steps
                    ):
                        break
                    room.engine.step()
                    if room.engine.state_epoch != expected_epoch:
                        break
                    await self.broadcast_room(room)
                    if not room.engine.pending_steps or room.engine.status != "running":
                        break
                    delay = max(0.2, 0.9 / max(0.25, room.engine.speed))
                await asyncio.sleep(delay)
            async with room.lock:
                if room.engine.state_epoch == expected_epoch:
                    if room.engine.status == "completed":
                        inst_ctx = self.auth_sessions.get(room.instructor_session_key) or self.guest_sessions.get(room.instructor_session_key)
                        owner_id = inst_ctx.current_owner_id if inst_ctx else None
                        state = room.engine.get_state()
                        self.repo.save_simulation_run(
                            sim_id=state["simulation_id"],
                            topology_id=room.engine.topology.id,
                            scenario_name=scenario_name,
                            risk_report=state["risk_report"],
                            full_state=state,
                            owner_id=owner_id,
                        )
                    await self.broadcast_room(room)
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


def get_active_scope(ctx: SessionContext = Depends(get_session_ctx)) -> ActiveContext:
    rt = get_runtime()
    room, role = rt.classroom.get_caller_room(ctx.key)
    return ActiveContext(caller_key=ctx.key, caller_ctx=ctx, room=room, role=role)


def require_instructor_or_solo(scope: ActiveContext = Depends(get_active_scope)) -> ActiveContext:
    if scope.role == "trainee":
        raise HTTPException(
            status_code=403,
            detail="Azione riservata all'Instructor (non consentita al ruolo Trainee).",
        )
    return scope


@asynccontextmanager
async def lifespan(app: FastAPI):
    rt = get_runtime()
    yield
    await rt.cancel_stream()


app = FastAPI(
    title="Enterprise Cyber Range API (SORINT Lab Model)",
    version="3.0.0",
    description="Interactive Infrastructure, Cyber Attack Simulation, Blind SOC Classroom, Alert Fatigue, Collateral Containment & Risk Analysis API.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_build_allowed_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Session-Id", "X-Instructor-Key"],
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
    async with ctx.lock:
        await ctx.cancel_stream()
        ctx.current_owner_id = user["id"]
        ctx.engine.load_topology(ws["topology"])
        await rt.broadcast_for_caller(ctx.key)
        return {
            "restored": True,
            "active_tab": ws["active_tab"],
            "last_synced_at": ws["updated_at"],
            "state": rt.serialize_state_for_caller(ctx.key),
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
        "version": "3.1.0",
        "database": "postgresql" if rt.repo._use_postgres else "sqlite",
        "require_auth": _require_auth_enabled(),
        "docs_enabled": _docs_enabled(),
        "rate_limit_scale": _rate_limit_scale(),
        "active_sessions": len(rt.auth_sessions) + len(rt.guest_sessions),
        "active_auth_sessions": len(rt.auth_sessions),
        "active_guest_sessions": len(rt.guest_sessions),
        "active_classrooms": len(rt.classroom.rooms),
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
        "version": "3.1.0",
        "docs_enabled": docs_on,
        "tutorial_enabled": True,
        "description": (
            "Piattaforma interattiva didattica e tecnica per modellare infrastrutture Managed IT Services "
            "multi-tenant (SORINT.lab model), simulare catene di attacco informatico e condurre esercitazioni Blind SOC."
        ),
        "access_policy": {
            "require_auth": _require_auth_enabled(),
            "guest_mode_enabled": not _require_auth_enabled(),
            "session_isolation": "Isolated auth (user:<id>) & guest (sess:<id>) pools; Blind SOC classrooms; single-use WS tickets",
        },
        "modules": [
            {"id": "dashboard", "name": "Dashboard Operativa", "summary": "KPI infrastruttura, stato difese, vulnerabilità simulate, alert SOC e risk score."},
            {"id": "network-lab", "name": "Enterprise Network Lab", "summary": f"Editor visuale tipo Packet Tracer con {len(DEVICE_CATALOG)} template dispositivi, VLAN, firewall ACL, routing L2/L3 e multi-tenant MSP."},
            {"id": "attack-sim", "name": "Simulatore Attacchi & Kill Chain", "summary": f"Motore deterministico con {len(ATTACK_CATALOG)} tecniche MITRE ATT&CK, {len(PREBUILT_ATTACK_CHAINS)} attack chain pronte, builder custom e live streaming WebSocket."},
            {"id": "soc-defense", "name": "SOC & Defense Center", "summary": f"Alert triage TP/FP, Alert Fatigue configurabile, contenimento reversibile con danni collaterali, modalità aula Blind SOC e {len(ref_topo.defenses)} controlli difesa."},
            {"id": "academy", "name": "Cybersecurity Academy", "summary": "Moduli guidati, drill investigativi interattivi su topologia reale e quiz con storico."},
            {"id": "risk-impact", "name": "Risk & Impact Analysis", "summary": "Valutazione esecutiva esposizione multi-tenant, SLA Tenant, costi collaterali, Monte Carlo 1.000 run ed export Debriefing Report."},
            {"id": "tutorial", "name": "Guida & Tutorial Interattivo", "summary": "Checklist onboarding 5 minuti, 4 missioni pratiche guidate, mappa 10 VLAN MSP, azioni/rollback SOC e modalità adattiva Blind SOC Trainee."},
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
  <meta name="description" content="Panoramica tecnica pubblica di Enterprise Cyber Range: simulatore infrastrutture MSP multi-tenant, Blind SOC d'aula, Alert Fatigue, Network Lab L2/L3 e SOC/SOAR Defense Center." />
  <meta property="og:type" content="website" />
  <meta property="og:title" content="Enterprise Cyber Range v3.1 — SORINT.lab MSP Simulation Platform" />
  <meta property="og:description" content="Piattaforma interattiva multi-tenant con Guida Interattiva integrata, modalità Blind SOC d'aula, Alert Fatigue, danni collaterali reversibili ed export Debriefing." />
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
        <span class="badge">Security-Hardened v3.1 — Interactive Guide &amp; Blind SOC Edition</span>
      </div>
      <h1>Enterprise Cyber Range — MSP Simulation Platform</h1>
      <p>Piattaforma interattiva per progettare topologie aziendali realistiche, simulare kill chain MITRE ATT&amp;CK con prerequisiti tecnici reali L2/L3/VLAN/Firewall ed eseguire esercitazioni Blind SOC d'aula con Alert Fatigue e analisi danni collaterali.</p>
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
        <div class="card"><h3>2. Enterprise Network Lab</h3><p>Canvas visuale drag-and-drop con {len(DEVICE_CATALOG)} template di dispositivi, configurazione IP/Subnet/VLAN/ACL/Routing e verifica raggiungibilità reale (modalità sola lettura in Blind SOC).</p></div>
        <div class="card"><h3>3. Attack Simulation</h3><p>{len(ATTACK_CATALOG)} attacchi singoli e {len(PREBUILT_ATTACK_CHAINS)} attack chain pronte (oltre a chain custom) eseguibili in modalità Run All, Step-by-Step o Live Streaming WebSocket.</p></div>
        <div class="card"><h3>4. SOC &amp; Defense Center</h3><p>Correlazione alert SIEM, triage TP/FP con Alert Fatigue configurabile, isolamento e rollback reversibile con calcolo danni collaterali, containment SOAR e Blind SOC Debriefing.</p></div>
        <div class="card"><h3>5. Cybersecurity Academy</h3><p>Moduli formativi su multi-tenancy MSP, Kill Chain e Zero Trust con drill investigativi e quiz valutati.</p></div>
        <div class="card"><h3>6. Risk &amp; Impact Analysis</h3><p>Analisi impatto finanziario stimato, stato SLA multi-tenant, costi da contenimento errato, Monte Carlo ed export Report Markdown/JSON.</p></div>
        <div class="card"><h3>7. Guida &amp; Tutorial Interattivo</h3><p>Onboarding "Primi 5 Minuti", 4 missioni pratiche hands-on, mappa delle 10 VLAN, guida al rollback SOC e vista difensiva dedicata per Trainee Blind SOC.</p></div>
      </div>
    </section>

    <section id="quickstart">
      <h2>Come Iniziare in 60 Secondi (Quickstart)</h2>
      <ol>
        <li><strong>Apri la SPA e segui la Guida Interattiva</strong>: accedi come Ospite o con Account Cloud Sync e apri <em>Guida &amp; Tutorial</em> dalla barra laterale (o pulsante <code>? Guida</code> in alto).</li>
        <li><strong>Esplora le 10 VLAN nel Network Lab</strong>: ispeziona i 36 dispositivi e verifica i percorsi L2/L3 con <em>Test Raggiungibilità</em>.</li>
        <li><strong>Simula &amp; Contieni in tempo reale</strong>: lancia un attacco o una Attack Chain sul preset baseline, gestisci alert FP/TP nella <em>SOC Console</em> ed evita danni collaterali su nodi core condivisi.</li>
        <li><strong>Confronta, Resetta o Avvia un’Aula Blind SOC</strong>: verifica il risparmio su preset Hardened, usa <em>Reset Atomico</em> oppure crea una stanza condivisa <code>SRN-XXXX</code> per l’aula.</li>
      </ol>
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
      <h2>Architettura di Accesso, Blind SOC e Isolamento Multi-Utente</h2>
      <p>La piattaforma supporta sia <strong>Modalità Ospite</strong> immediata con workspace isolato lato server per browser (<code>X-Session-Id</code>), sia <strong>Account &amp; Cloud Sync</strong> autenticato su PostgreSQL/SQLite, sia stanze d'aula <strong>Blind SOC</strong> (<code>/api/classroom/*</code>) con enforcement anti-spoiler server-side. I canali WebSocket usano ticket monouso opachi emessi via <code>POST /api/ws/ticket</code> (TTL 20s, zero JWT in URL), header di sicurezza HTTP e rate limiting proxy-aware scalabile (<code>RATE_LIMIT_SCALE</code>).</p>
    </section>
  </main>
</body>
</html>"""
    return HTMLResponse(content=html)


@app.get("/api/dashboard/summary")
def dashboard_summary(scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = scope.owner_id
    state = rt.serialize_state_for_caller(scope.caller_key)
    topo = scope.engine.topology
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
    open_alerts = [a for a in scope.engine.soc_engine.alerts if a.status in ("open", "investigating")]
    open_incidents = [i for i in scope.engine.soc_engine.incidents if i.status not in ("recovered",)]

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
        "compromised_devices": compromised_count if not scope.is_blind_trainee else 0,
        "isolated_devices": isolated_count,
        "open_alerts_count": len(open_alerts),
        "open_incidents_count": len(open_incidents),
        "recent_alerts": state["alerts"][:6],
        "recent_simulations": [] if scope.is_blind_trainee else rt.repo.list_simulation_runs(limit=10, owner_id=owner_id),
        "risk_report": state["risk_report"],
        "simulation_status": state["status"],
        "simulation_tick": state["tick"],
    }


# =============================================================================
# BLIND SOC CLASSROOM (INSTRUCTOR / TRAINEE ROOMS)
# =============================================================================
@app.post("/api/classroom/create")
async def create_classroom(
    req: ClassroomCreateRequest,
    request: Request,
    response: Response,
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "classroom_create", limit=10, window_seconds=60)
    rt = get_runtime()
    async with scope.caller_ctx.lock:
        await scope.caller_ctx.cancel_stream()
        room = rt.classroom.create_room(
            caller_key=scope.caller_key,
            topology=scope.caller_ctx.engine.initial_topology,
            noise_level=scope.caller_ctx.engine.soc_engine.noise_level,
            noise_seed=scope.caller_ctx.engine.soc_engine.noise_seed,
            display_name=req.display_name,
            min_epoch=scope.caller_ctx.engine.state_epoch,
        )
    response.headers["Cache-Control"] = "no-store"
    await rt.broadcast_room(room)
    return {
        "ok": True,
        "room_code": room.room_code,
        "instructor_key": room.instructor_key,
        "role": "instructor",
        "blind_active": room.blind_active,
        "revealed": room.revealed,
        "state": rt.serialize_state_for_caller(scope.caller_key),
    }


@app.post("/api/classroom/join")
async def join_classroom(
    req: ClassroomJoinRequest,
    request: Request,
    response: Response,
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "classroom_join", limit=20, window_seconds=60)
    rt = get_runtime()
    try:
        room, role = rt.classroom.join_room(
            caller_key=scope.caller_key,
            room_code=req.room_code,
            display_name=req.display_name,
        )
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    response.headers["Cache-Control"] = "no-store"
    await rt.broadcast_room(room)
    return {
        "ok": True,
        "room_code": room.room_code,
        "role": role,
        "blind_active": room.blind_active and not room.revealed,
        "revealed": room.revealed,
        "state": rt.serialize_state_for_caller(scope.caller_key),
    }


@app.post("/api/classroom/leave")
async def leave_classroom(
    response: Response,
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    rt = get_runtime()
    old_room = scope.room
    old_role = scope.role
    old_epoch = old_room.engine.state_epoch if old_room else 0
    member_keys = (
        [old_room.instructor_session_key] + list(old_room.trainees.keys())
        if old_room
        else []
    )
    if old_room and old_role == "instructor":
        await rt.cancel_room_stream(old_room.room_code)
    rt.classroom.leave_room(scope.caller_key)
    async with scope.caller_ctx.lock:
        scope.caller_ctx.engine.state_epoch = max(scope.caller_ctx.engine.state_epoch + 1, old_epoch + 1)
    response.headers["Cache-Control"] = "no-store"

    if old_room:
        if old_role == "trainee":
            await rt.broadcast_room(old_room)
        else:
            for k in member_keys:
                if k != scope.caller_key:
                    await rt.broadcast_for_caller(k)

    await rt.broadcast_for_caller(scope.caller_key)
    return {
        "ok": True,
        "role": "solo",
        "state": rt.serialize_state_for_caller(scope.caller_key),
    }


@app.post("/api/classroom/reveal")
async def reveal_classroom(
    response: Response,
    req: Optional[ClassroomRevealRequest] = None,
    x_instructor_key: Optional[str] = Header(default=None, alias="X-Instructor-Key"),
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    rt = get_runtime()
    room = scope.room
    if not room and req and req.room_code:
        room = rt.classroom.rooms.get(req.room_code.strip().upper())
    if not room:
        raise HTTPException(status_code=404, detail="Nessuna stanza Blind SOC attiva")

    authorized = (scope.caller_key == room.instructor_session_key) or (
        bool(x_instructor_key) and secrets.compare_digest(x_instructor_key or "", room.instructor_key)
    )
    if not authorized:
        raise HTTPException(status_code=403, detail="Solo l'Instructor può terminare e rivelare il Debriefing")

    async with room.lock:
        await rt.cancel_room_stream(room.room_code)
        room.revealed = True
        room.engine.state_epoch += 1
        scorecard = compute_scorecard(room.engine)
        room.engine._emit(
            "summary",
            Severity.LOW,
            f"DEBRIEFING AVVIATO dall'Instructor: scenario reale sbloccato (Punteggio SOC {scorecard.score}/100 — {scorecard.grade}).",
            details={"scorecard": scorecard.model_dump()},
        )
        response.headers["Cache-Control"] = "no-store"
        await rt.broadcast_room(room)
        return {
            "ok": True,
            "room_code": room.room_code,
            "revealed": True,
            "scorecard": scorecard.model_dump(),
            "state": rt.serialize_state_for_caller(scope.caller_key),
        }


@app.get("/api/classroom/status")
def classroom_status(
    response: Response,
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    return get_runtime().build_classroom_status(scope.caller_key)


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
def list_chains(scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = scope.owner_id
    custom = [] if scope.is_blind_trainee else rt.repo.list_custom_chains(owner_id=owner_id)
    return {
        "prebuilt": [c.model_dump() for c in PREBUILT_ATTACK_CHAINS],
        "custom": [c.model_dump() for c in custom],
        "all": [c.model_dump() for c in PREBUILT_ATTACK_CHAINS] + [c.model_dump() for c in custom],
    }


@app.post("/api/catalog/chains")
def save_custom_chain(chain: AttackChain, scope: ActiveContext = Depends(require_instructor_or_solo)) -> Dict[str, Any]:
    rt = get_runtime()
    for step in chain.steps:
        if step.attack_id not in ATTACK_BY_ID:
            raise HTTPException(status_code=400, detail=f"Attacco sconosciuto nello step {step.step_order}: {step.attack_id}")
    if not chain.id:
        chain.id = f"custom-chain-{uuid.uuid4().hex[:6]}"
    saved = rt.repo.save_custom_chain(chain, owner_id=scope.owner_id)
    return {"ok": True, "chain": saved.model_dump()}


@app.delete("/api/catalog/chains/{chain_id}")
def delete_custom_chain(chain_id: str, scope: ActiveContext = Depends(require_instructor_or_solo)) -> Dict[str, Any]:
    rt = get_runtime()
    deleted = rt.repo.delete_custom_chain(chain_id, owner_id=scope.owner_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Attack chain personalizzata non trovata")
    return {"ok": True}


# =============================================================================
# TOPOLOGIES & NETWORK LAB
# =============================================================================
@app.get("/api/topologies")
def list_topologies(scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    return {"topologies": rt.repo.list_topologies(owner_id=scope.owner_id), "active_id": scope.engine.topology.id}


@app.get("/api/topologies/active")
def get_active_topology(scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    return {"topology": rt.serialize_state_for_caller(scope.caller_key)["topology"]}


@app.post("/api/topologies")
async def save_topology(
    topology: Topology,
    activate: bool = Query(default=True),
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = scope.owner_id
    if not topology.id:
        topology.id = f"topo-{uuid.uuid4().hex[:8]}"
    if not topology.defenses:
        topology.defenses = default_defenses(protected_preset=False)
    clean_topo = sanitize_baseline_topology(topology)
    saved = rt.repo.save_topology(clean_topo, owner_id=owner_id)
    if owner_id:
        rt.repo.save_user_workspace(owner_id, "network-lab", saved)
    if activate:
        async with scope.lock:
            await rt.cancel_scope_stream(scope)
            scope.engine.load_topology(saved)
            if scope.room:
                scope.room.revealed = False
                scope.room.blind_active = True
            await rt.broadcast_scope(scope)
    return {"ok": True, "topology": saved.model_dump()}


@app.put("/api/topologies/active")
async def update_active_topology(
    topology: Topology,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    """Live update from Network Lab editor preserving clean sanitized baseline."""
    rt = get_runtime()
    async with scope.lock:
        prev_topo_id = scope.engine.topology.id
        await rt.cancel_scope_stream(scope)
        if not topology.defenses:
            topology.defenses = copy.deepcopy(scope.engine.topology.defenses)
        scope.engine.update_structural_topology(topology)
        if scope.room and topology.id != prev_topo_id:
            scope.room.revealed = False
            scope.room.blind_active = True
        if scope.owner_id:
            rt.repo.save_user_workspace(scope.owner_id, "network-lab", scope.engine.initial_topology)
        await rt.broadcast_scope(scope)
        state = rt.serialize_state_for_caller(scope.caller_key)
        return {"ok": True, "topology": state["topology"], "state": state}


@app.post("/api/topologies/load/{topology_id}")
async def load_topology(topology_id: str, scope: ActiveContext = Depends(require_instructor_or_solo)) -> Dict[str, Any]:
    rt = get_runtime()
    topo = rt.repo.load_topology(topology_id)
    if not topo:
        raise HTTPException(status_code=404, detail=f"Topologia '{topology_id}' non trovata")
    async with scope.lock:
        await rt.cancel_scope_stream(scope)
        scope.engine.load_topology(topo)
        if scope.room:
            scope.room.revealed = False
            scope.room.blind_active = True
        await rt.broadcast_scope(scope)
        state = rt.serialize_state_for_caller(scope.caller_key)
        return {"ok": True, "topology": state["topology"], "state": state}


@app.post("/api/topologies/preset/{preset_name}")
async def load_preset(preset_name: str, scope: ActiveContext = Depends(require_instructor_or_solo)) -> Dict[str, Any]:
    if preset_name not in ("default", "protected"):
        raise HTTPException(status_code=400, detail="Preset valido: 'default' o 'protected'")
    rt = get_runtime()
    topo = build_sorint_msp_topology(protected_preset=(preset_name == "protected"))
    async with scope.lock:
        await rt.cancel_scope_stream(scope)
        scope.engine.load_topology(topo)
        if scope.room:
            scope.room.revealed = False
            scope.room.blind_active = True
        await rt.broadcast_scope(scope)
        state = rt.serialize_state_for_caller(scope.caller_key)
        return {"ok": True, "topology": state["topology"], "state": state}


@app.post("/api/topologies/{topology_id}/duplicate")
def duplicate_topology(
    topology_id: str,
    body: Optional[DuplicateTopologyRequest] = None,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    rt = get_runtime()
    if topology_id == scope.engine.topology.id:
        src = copy.deepcopy(scope.engine.topology)
    else:
        src = rt.repo.load_topology(topology_id)
    if not src:
        raise HTTPException(status_code=404, detail="Topologia sorgente non trovata")
    clone = copy.deepcopy(src)
    clone.id = f"topo-{uuid.uuid4().hex[:8]}"
    clone.is_preset = False
    clone.name = (body.name if body and body.name else f"Copia di {src.name}")
    saved = rt.repo.save_topology(clone, owner_id=scope.owner_id)
    return {"ok": True, "topology": saved.model_dump()}


@app.delete("/api/topologies/{topology_id}")
def delete_topology(topology_id: str, scope: ActiveContext = Depends(require_instructor_or_solo)) -> Dict[str, Any]:
    rt = get_runtime()
    if topology_id in ("sorint-msp-default", "sorint-msp-protected"):
        raise HTTPException(status_code=400, detail="I preset di riferimento SORINT non possono essere eliminati")
    deleted = rt.repo.delete_topology(topology_id, owner_id=scope.owner_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Topologia non trovata")
    return {"ok": True}


@app.post("/api/network/reachability")
def test_reachability(req: ReachabilityRequest, scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    ne = NetworkEngine(scope.engine.topology)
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
def get_defenses(scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    de = DefenseEngine(scope.engine.topology)
    mttd, mttr_factor, posture = de.compute_timing_metrics()
    return {
        "defenses": [d.model_dump() for d in scope.engine.topology.defenses],
        "mttd_hours": mttd,
        "mttr_factor": mttr_factor,
        "posture_score": posture,
    }


@app.put("/api/defenses/{defense_id}")
async def update_defense(
    defense_id: str,
    req: DefenseUpdateRequest,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        updated = None
        for topo in (scope.engine.topology, scope.engine.initial_topology):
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
        scope.engine.network_engine.refresh()
        scope.engine.defense_engine = DefenseEngine(scope.engine.topology)
        scope.engine.state_epoch += 1
        await rt.broadcast_scope(scope)
        return {"ok": True, "defense": updated.model_dump(), "defenses": [d.model_dump() for d in scope.engine.topology.defenses]}


@app.post("/api/defenses/apply-preset")
async def apply_defense_preset(
    req: DefensePresetRequest,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    rt = get_runtime()
    hardened = (req.mode == "hardened")
    async with scope.lock:
        for topo in (scope.engine.topology, scope.engine.initial_topology):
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
        scope.engine.network_engine.refresh()
        scope.engine.defense_engine = DefenseEngine(scope.engine.topology)
        scope.engine.state_epoch += 1
        await rt.broadcast_scope(scope)
        return {"ok": True, "mode": req.mode, "defenses": [d.model_dump() for d in scope.engine.topology.defenses]}


@app.post("/api/simulation/compare")
def compare_configurations(
    req: CompareConfigsRequest,
    request: Request,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_compare", limit=15, window_seconds=60)
    if req.attack_id not in ATTACK_BY_ID:
        raise HTTPException(status_code=404, detail=f"Attacco '{req.attack_id}' non trovato")
    res: ComparisonResult = scope.engine.compare_configurations(
        attack_id=req.attack_id,
        source_device_id=req.source_device_id,
        target_device_id=req.target_device_id,
        config_a_defenses=req.config_a_defenses,
        config_b_defenses=req.config_b_defenses,
    )
    payload = res.model_dump()
    scope.engine.last_comparison = payload
    return payload


# =============================================================================
# SIMULATION ENGINE CONTROLS & REPORT EXPORT
# =============================================================================
@app.get("/api/simulation/state")
def get_simulation_state(scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    return get_runtime().serialize_state_for_caller(scope.caller_key)


@app.get("/api/simulation/runs")
def get_simulation_runs(
    limit: int = 20,
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    if scope.is_blind_trainee:
        return {"runs": []}
    return {"runs": get_runtime().repo.list_simulation_runs(limit=limit, owner_id=scope.owner_id)}


@app.get("/api/simulation/report/export")
def export_simulation_report(
    format: str = Query(default="json", pattern="^(json|md)$"),
    scope: ActiveContext = Depends(get_active_scope),
):
    if scope.is_blind_trainee:
        raise HTTPException(
            status_code=403,
            detail="Export report completo bloccato in modalità Blind SOC fino al Debriefing dell'Instructor.",
        )
    report = build_incident_report_payload(scope.engine, room=scope.room)
    sim_id = report["simulation_id"]
    if format == "md":
        md = render_incident_report_markdown(report)
        return Response(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="incident-report-{sim_id}.md"',
                "Cache-Control": "no-store",
            },
        )
    return JSONResponse(
        content=report,
        headers={
            "Content-Disposition": f'attachment; filename="incident-report-{sim_id}.json"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/simulation/start-attack")
async def start_attack(
    req: StartAttackRequest,
    request: Request,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_start", limit=25, window_seconds=60)
    rt = get_runtime()
    async with scope.lock:
        await rt.cancel_scope_stream(scope)
        scope.engine.speed = req.speed
        prep = scope.engine.prepare_single_attack(
            req.attack_id, req.source_device_id, req.target_device_id, reset_first=req.reset_first
        )
        if not prep.get("ok"):
            raise HTTPException(status_code=400, detail=prep.get("error", "Errore avvio simulazione"))
        if scope.room and req.reset_first:
            scope.room.revealed = False
            scope.room.blind_active = True

        attack_name = ATTACK_BY_ID[req.attack_id].name
        expected_epoch = scope.engine.state_epoch
        if req.mode == "run":
            scope.engine.run_all()
            if not scope.room:
                rt.persist_if_completed(scope.caller_ctx, attack_name, owner_id=scope.owner_id)
            await rt.broadcast_scope(scope)
            return rt.serialize_state_for_caller(scope.caller_key)
        elif req.mode == "step":
            scope.engine.status = "paused"
            scope.engine.step()
            if not scope.room:
                rt.persist_if_completed(scope.caller_ctx, attack_name, owner_id=scope.owner_id)
            await rt.broadcast_scope(scope)
            return rt.serialize_state_for_caller(scope.caller_key)
        else:
            scope.engine.status = "running"
            await rt.broadcast_scope(scope)
            if scope.room:
                rt.room_stream_tasks[scope.room.room_code] = asyncio.create_task(
                    rt.run_room_stream_loop(scope.room, attack_name, expected_epoch)
                )
            else:
                scope.caller_ctx.stream_task = asyncio.create_task(
                    rt.run_stream_loop(scope.caller_ctx, attack_name, expected_epoch)
                )
            return rt.serialize_state_for_caller(scope.caller_key)


@app.post("/api/simulation/start-chain")
async def start_chain(
    req: StartChainRequest,
    request: Request,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_start", limit=25, window_seconds=60)
    rt = get_runtime()
    async with scope.lock:
        await rt.cancel_scope_stream(scope)
        scope.engine.speed = req.speed

        chain: Optional[AttackChain] = req.custom_chain
        if not chain and req.chain_id:
            all_chains = PREBUILT_ATTACK_CHAINS + rt.repo.list_custom_chains(owner_id=scope.owner_id)
            chain = next((c for c in all_chains if c.id == req.chain_id), None)
        if not chain:
            raise HTTPException(status_code=404, detail="Attack Chain non trovata o non fornita")

        prep = scope.engine.prepare_attack_chain(chain, reset_first=req.reset_first)
        if not prep.get("ok"):
            raise HTTPException(status_code=400, detail=prep.get("error", "Errore preparazione catena"))
        if scope.room and req.reset_first:
            scope.room.revealed = False
            scope.room.blind_active = True

        expected_epoch = scope.engine.state_epoch
        if req.mode == "run":
            scope.engine.run_all()
            if not scope.room:
                rt.persist_if_completed(scope.caller_ctx, chain.name, owner_id=scope.owner_id)
            await rt.broadcast_scope(scope)
            return rt.serialize_state_for_caller(scope.caller_key)
        elif req.mode == "step":
            scope.engine.status = "paused"
            scope.engine.step()
            if not scope.room:
                rt.persist_if_completed(scope.caller_ctx, chain.name, owner_id=scope.owner_id)
            await rt.broadcast_scope(scope)
            return rt.serialize_state_for_caller(scope.caller_key)
        else:
            scope.engine.status = "running"
            await rt.broadcast_scope(scope)
            if scope.room:
                rt.room_stream_tasks[scope.room.room_code] = asyncio.create_task(
                    rt.run_room_stream_loop(scope.room, chain.name, expected_epoch)
                )
            else:
                scope.caller_ctx.stream_task = asyncio.create_task(
                    rt.run_stream_loop(scope.caller_ctx, chain.name, expected_epoch)
                )
            return rt.serialize_state_for_caller(scope.caller_key)


@app.post("/api/simulation/step")
async def step_simulation(
    request: Request,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_step", limit=60, window_seconds=60)
    rt = get_runtime()
    async with scope.lock:
        if scope.engine.pending_steps and scope.engine.status in ("idle", "paused", "running"):
            scope.engine.status = "paused"
        scope.engine.step()
        scenario_name = (
            ATTACK_BY_ID[scope.engine.current_attack_id].name
            if scope.engine.current_attack_id in ATTACK_BY_ID
            else (scope.engine.current_scenario_name or scope.engine.current_chain_id or "Simulazione Step-by-Step")
        )
        if not scope.room:
            rt.persist_if_completed(scope.caller_ctx, scenario_name, owner_id=scope.owner_id)
        await rt.broadcast_scope(scope)
        return rt.serialize_state_for_caller(scope.caller_key)


async def _play_scope(rt: AppRuntime, scope: ActiveContext) -> Dict[str, Any]:
    async with scope.lock:
        if not scope.engine.pending_steps:
            return rt.serialize_state_for_caller(scope.caller_key)
        await rt.cancel_scope_stream(scope)
        scope.engine.status = "running"
        scenario_name = (
            ATTACK_BY_ID[scope.engine.current_attack_id].name
            if scope.engine.current_attack_id in ATTACK_BY_ID
            else (scope.engine.current_scenario_name or scope.engine.current_chain_id or "Attack Chain")
        )
        expected_epoch = scope.engine.state_epoch
        if scope.room:
            rt.room_stream_tasks[scope.room.room_code] = asyncio.create_task(
                rt.run_room_stream_loop(scope.room, scenario_name, expected_epoch)
            )
        else:
            scope.caller_ctx.stream_task = asyncio.create_task(
                rt.run_stream_loop(scope.caller_ctx, scenario_name, expected_epoch)
            )
        return rt.serialize_state_for_caller(scope.caller_key)


@app.post("/api/simulation/play")
async def play_simulation(
    request: Request,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_step", limit=60, window_seconds=60)
    return await _play_scope(get_runtime(), scope)


@app.post("/api/simulation/pause")
async def pause_simulation(scope: ActiveContext = Depends(require_instructor_or_solo)) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        await rt.cancel_scope_stream(scope)
        scope.engine.pause()
        await rt.broadcast_scope(scope)
        return rt.serialize_state_for_caller(scope.caller_key)


@app.post("/api/simulation/resume")
async def resume_simulation(
    request: Request,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "sim_step", limit=60, window_seconds=60)
    return await _play_scope(get_runtime(), scope)


@app.post("/api/simulation/stop")
async def stop_simulation(scope: ActiveContext = Depends(require_instructor_or_solo)) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        await rt.cancel_scope_stream(scope)
        scope.engine.stop()
        await rt.broadcast_scope(scope)
        return rt.serialize_state_for_caller(scope.caller_key)


@app.post("/api/simulation/reset")
async def reset_simulation(scope: ActiveContext = Depends(require_instructor_or_solo)) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        return await rt._reset_scope_locked(scope)


@app.put("/api/simulation/speed")
async def set_simulation_speed(
    req: SpeedRequest,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        scope.engine.speed = req.speed
        await rt.broadcast_scope(scope)
        return {"ok": True, "speed": scope.engine.speed}


# =============================================================================
# SOC & DEFENSE CENTER (TRIAGE, ALERT FATIGUE, COLLATERAL DAMAGE & ROLLBACK)
# =============================================================================
@app.get("/api/soc/overview")
def soc_overview(scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    topo = scope.engine.topology
    compromised = [
        d.model_dump() for d in topo.devices
        if d.status in (DeviceStatus.COMPROMISED, DeviceStatus.ENCRYPTED, DeviceStatus.DOWN, DeviceStatus.DEGRADED, DeviceStatus.ISOLATED)
    ]
    raw = {
        "alerts": [a.model_dump() for a in scope.engine.soc_engine.alerts],
        "incidents": [i.model_dump() for i in scope.engine.soc_engine.incidents],
        "system_logs": scope.engine.soc_engine.system_logs[:150],
        "affected_devices": compromised,
        "defenses": [d.model_dump() for d in topo.defenses],
        "noise_level": None if scope.is_blind_trainee else scope.engine.soc_engine.noise_level,
        "collateral_events": [c.model_dump() for c in scope.engine.soc_engine.collateral_events],
    }
    return sanitize_soc_overview_for_trainee(raw) if scope.is_blind_trainee else raw


@app.post("/api/soc/noise")
async def configure_soc_noise(
    req: NoiseConfigRequest,
    scope: ActiveContext = Depends(require_instructor_or_solo),
) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.configure_noise(req.noise_level, seed=req.seed, tick=scope.engine.tick)
        await rt.broadcast_scope(scope)
        return {**res, "state": rt.serialize_state_for_caller(scope.caller_key)}


@app.post("/api/soc/alerts/{alert_id}/triage")
async def triage_soc_alert(
    alert_id: str,
    req: AlertTriageRequest,
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.triage_alert(
            alert_id=alert_id,
            action=req.action,
            actor=scope.actor_label,
            note=req.note,
            tick=scope.engine.tick,
        )
        if not res.get("ok"):
            raise HTTPException(status_code=404, detail=res["message"])
        if scope.is_blind_trainee:
            res["alert"] = sanitize_alert_for_trainee(res["alert"])
        await rt.broadcast_scope(scope)
        return res


@app.post("/api/soc/incidents")
async def open_incident(req: OpenIncidentRequest, scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        inc = scope.engine.soc_engine.open_incident(req.title, req.alert_ids, severity=req.severity)
        inc_dict = inc.model_dump()
        if scope.is_blind_trainee:
            inc_dict["mitre_techniques"] = []
        await rt.broadcast_scope(scope)
        return {"ok": True, "incident": inc_dict}


@app.patch("/api/soc/alerts/{alert_id}")
async def update_alert(
    alert_id: str,
    req: AlertStatusRequest,
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.update_alert_status(alert_id, req.status)
        if not res.get("ok"):
            raise HTTPException(status_code=404, detail=res["message"])
        if scope.is_blind_trainee:
            res["alert"] = sanitize_alert_for_trainee(res["alert"])
        await rt.broadcast_scope(scope)
        return res


@app.patch("/api/soc/incidents/{incident_id}")
async def update_incident(
    incident_id: str,
    req: IncidentStatusRequest,
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.update_incident_status(incident_id, req.status, req.note)
        if not res.get("ok"):
            raise HTTPException(status_code=404, detail=res["message"])
        if scope.is_blind_trainee:
            res["incident"]["mitre_techniques"] = []
        await rt.broadcast_scope(scope)
        return res


@app.post("/api/soc/actions/isolate")
async def soc_isolate(req: IsolateDeviceRequest, scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.isolate_device(req.device_id, tick=scope.engine.tick, actor=scope.actor_label)
        if not res.get("ok"):
            raise HTTPException(status_code=404, detail=res["message"])
        scope.engine.network_engine.refresh()
        scope.engine._emit("soc_action", Severity.MEDIUM, res["message"], target_id=req.device_id)
        if res.get("collateral_damage"):
            scope.engine._emit("collateral_damage", Severity.HIGH, res["collateral_damage"]["summary"], target_id=req.device_id)
        await rt.broadcast_scope(scope)
        return {**res, "state": rt.serialize_state_for_caller(scope.caller_key)}


@app.post("/api/soc/unisolate")
@app.post("/api/soc/actions/unisolate")
async def soc_unisolate(req: IsolateDeviceRequest, scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.unisolate_device(req.device_id, tick=scope.engine.tick, actor=scope.actor_label)
        if not res.get("ok"):
            raise HTTPException(status_code=404, detail=res["message"])
        scope.engine.network_engine.refresh()
        scope.engine._emit("recovery", Severity.LOW, res["message"], target_id=req.device_id)
        await rt.broadcast_scope(scope)
        return {**res, "state": rt.serialize_state_for_caller(scope.caller_key)}


@app.post("/api/soc/actions/block")
async def soc_block(req: BlockTrafficRequest, scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.block_communication(
            req.firewall_id or "ngfw-01", req.src_cidr, req.dst_cidr, req.port, tick=scope.engine.tick, actor=scope.actor_label
        )
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail=res["message"])
        scope.engine.network_engine.refresh()
        scope.engine._emit("soc_action", Severity.MEDIUM, res["message"])
        if res.get("collateral_damage"):
            scope.engine._emit("collateral_damage", Severity.HIGH, res["collateral_damage"]["summary"])
        await rt.broadcast_scope(scope)
        return {**res, "state": rt.serialize_state_for_caller(scope.caller_key)}


@app.post("/api/soc/unblock-ngfw")
@app.post("/api/soc/actions/unblock")
async def soc_unblock(req: UnblockRuleRequest, scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.unblock_communication(
            rule_id=req.rule_id, firewall_id=req.firewall_id, tick=scope.engine.tick, actor=scope.actor_label
        )
        if not res.get("ok"):
            raise HTTPException(status_code=404, detail=res["message"])
        scope.engine.network_engine.refresh()
        scope.engine._emit("recovery", Severity.LOW, res["message"])
        await rt.broadcast_scope(scope)
        return {**res, "state": rt.serialize_state_for_caller(scope.caller_key)}


@app.post("/api/soc/actions/disable-account")
async def soc_disable_account(
    req: DisableAccountRequest,
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.disable_account(req.device_id, req.username, tick=scope.engine.tick, actor=scope.actor_label)
        if not res.get("ok"):
            raise HTTPException(status_code=404, detail=res["message"])
        scope.engine._emit("soc_action", Severity.LOW, res["message"], target_id=req.device_id)
        if res.get("collateral_damage"):
            scope.engine._emit("collateral_damage", Severity.HIGH, res["collateral_damage"]["summary"], target_id=req.device_id)
        await rt.broadcast_scope(scope)
        return {**res, "state": rt.serialize_state_for_caller(scope.caller_key)}


@app.post("/api/soc/enable-account")
@app.post("/api/soc/actions/enable-account")
async def soc_enable_account(
    req: DisableAccountRequest,
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.enable_account(req.device_id, req.username, tick=scope.engine.tick, actor=scope.actor_label)
        if not res.get("ok"):
            raise HTTPException(status_code=404, detail=res["message"])
        scope.engine._emit("recovery", Severity.LOW, res["message"], target_id=req.device_id)
        await rt.broadcast_scope(scope)
        return {**res, "state": rt.serialize_state_for_caller(scope.caller_key)}


@app.post("/api/soc/actions/scan")
async def soc_vuln_scan(req: VulnScanRequest, scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.run_vulnerability_scan(req.target_device_id, tick=scope.engine.tick)
        scope.engine._emit("soc_action", Severity.LOW, res["message"], target_id=req.target_device_id)
        await rt.broadcast_scope(scope)
        return {**res, "state": rt.serialize_state_for_caller(scope.caller_key)}


@app.post("/api/soc/actions/soar-contain")
async def soc_soar_contain(scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.run_soar_containment(tick=scope.engine.tick)
        scope.engine.network_engine.refresh()
        scope.engine._emit("soc_action", Severity.HIGH, res["message"])
        await rt.broadcast_scope(scope)
        return {**res, "state": rt.serialize_state_for_caller(scope.caller_key)}


@app.post("/api/soc/actions/restore")
async def soc_restore(req: RestoreDeviceRequest, scope: ActiveContext = Depends(get_active_scope)) -> Dict[str, Any]:
    rt = get_runtime()
    async with scope.lock:
        res = scope.engine.soc_engine.restore_device(req.device_id, tick=scope.engine.tick, actor=scope.actor_label)
        if not res.get("ok"):
            raise HTTPException(status_code=404, detail=res["message"])
        scope.engine.network_engine.refresh()
        scope.engine._emit("recovery", Severity.LOW, res["message"], target_id=req.device_id)
        await rt.broadcast_scope(scope)
        return {**res, "state": rt.serialize_state_for_caller(scope.caller_key)}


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
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "risk_report", limit=25, window_seconds=60)
    report = scope.engine.risk_engine.calculate_report(
        scope.engine.simulation_id,
        seed=seed,
        collateral_events=scope.engine.soc_engine.collateral_events,
    )
    return report.model_dump()


# =============================================================================
# WEBSOCKET TICKET & LIVE SIMULATION STREAM
# =============================================================================
@app.post("/api/ws/ticket")
def issue_websocket_ticket(
    request: Request,
    response: Response,
    scope: ActiveContext = Depends(get_active_scope),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "ws_ticket", limit=30, window_seconds=60)
    rt = get_runtime()
    ticket = rt.issue_ws_ticket(scope.caller_key)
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
        init_payload = rt.serialize_state_for_caller(ws_key)
        await websocket.send_json({
            "type": "simulation_state",
            "state_epoch": init_payload.get("state_epoch", 1),
            "data": init_payload,
        })
        while True:
            raw = await websocket.receive_text()
            ctx.touch()
            if raw == "ping":
                await websocket.send_json({"type": "pong"})
            elif raw == "get_state":
                cur_payload = rt.serialize_state_for_caller(ws_key)
                await websocket.send_json({
                    "type": "simulation_state",
                    "state_epoch": cur_payload.get("state_epoch", 1),
                    "data": cur_payload,
                })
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
