"""
Enterprise Cyber Range - FastAPI REST & WebSocket API
Connects the deterministic SimulationEngine, NetworkEngine, AttackCatalog,
DefenseEngine, SocEngine, RiskEngine, AcademyEngine, and Repository to the UI.
"""
from __future__ import annotations
import asyncio
import copy
import os
import sys
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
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


# --- Connection Manager & Runtime State ---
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


class AppRuntime:
    def __init__(self):
        self.repo = CyberRangeRepository()
        self.academy = AcademyEngine()
        self.ws_manager = ConnectionManager()
        self.engine = SimulationEngine(build_sorint_msp_topology(protected_preset=False))
        self.stream_task: Optional[asyncio.Task] = None
        self.current_owner_id: Optional[str] = None
        self._seed_presets()

    def _seed_presets(self) -> None:
        existing = {t["id"] for t in self.repo.list_topologies()}
        if "sorint-msp-default" not in existing:
            self.repo.save_topology(build_sorint_msp_topology(protected_preset=False))
        if "sorint-msp-protected" not in existing:
            self.repo.save_topology(build_sorint_msp_topology(protected_preset=True))

    def persist_if_completed(self, scenario_name: str, owner_id: Optional[str] = None) -> None:
        if self.engine.status == "completed":
            state = self.engine.get_state()
            eff_owner = owner_id or self.current_owner_id
            self.repo.save_simulation_run(
                sim_id=state["simulation_id"],
                topology_id=self.engine.topology.id,
                scenario_name=scenario_name,
                risk_report=state["risk_report"],
                full_state=state,
                owner_id=eff_owner,
            )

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

    async def run_stream_loop(self, scenario_name: str) -> None:
        try:
            while self.engine.status == "running" and self.engine.pending_steps:
                self.engine.step()
                await self.broadcast_state()
                if not self.engine.pending_steps or self.engine.status != "running":
                    break
                delay = max(0.2, 0.9 / max(0.25, self.engine.speed))
                await asyncio.sleep(delay)
            self.persist_if_completed(scenario_name)
            await self.broadcast_state()
        except asyncio.CancelledError:
            pass


runtime: Optional[AppRuntime] = None


def get_runtime() -> AppRuntime:
    global runtime
    if runtime is None:
        runtime = AppRuntime()
    return runtime


@asynccontextmanager
async def lifespan(app: FastAPI):
    rt = get_runtime()
    yield
    await rt.cancel_stream()


app = FastAPI(
    title="Enterprise Cyber Range API (SORINT Lab Model)",
    version="2.0.0",
    description="Interactive Infrastructure, Cyber Attack Simulation, SOC & Defense Center, Academy, and Risk Analysis API.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =============================================================================
# AUTHENTICATION & CLOUD SYNC
# =============================================================================
@app.post("/api/auth/register")
def register_user(req: RegisterRequest) -> Dict[str, Any]:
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
    rt.repo.save_user_workspace(user["id"], "dashboard", rt.engine.topology)
    return {"ok": True, "token": token, "user": user}


@app.post("/api/auth/login")
def login_user(req: LoginRequest) -> Dict[str, Any]:
    rt = get_runtime()
    user = rt.repo.authenticate_user(req.identifier, req.password)
    if not user:
        raise HTTPException(status_code=401, detail="Credenziali non valide")
    token = rt.repo.create_session(user["id"])
    ws = rt.repo.load_user_workspace(user["id"])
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
    ws = rt.repo.load_user_workspace(user["id"])
    return {
        "user": user,
        "has_workspace": ws is not None,
        "active_tab": ws["active_tab"] if ws else "dashboard",
        "active_topology_id": ws["active_topology_id"] if ws else rt.engine.topology.id,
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
    topo = req.topology or rt.engine.topology
    saved = rt.repo.save_user_workspace(user["id"], req.active_tab, topo)
    return saved


@app.post("/api/sync/restore")
async def restore_sync_state(user: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    rt = get_runtime()
    ws = rt.repo.load_user_workspace(user["id"])
    if not ws:
        return {
            "restored": False,
            "active_tab": "dashboard",
            "state": rt.engine.get_state(),
            "last_synced_at": None,
        }
    await rt.cancel_stream()
    rt.current_owner_id = user["id"]
    rt.engine.load_topology(ws["topology"])
    await rt.broadcast_state()
    return {
        "restored": True,
        "active_tab": ws["active_tab"],
        "last_synced_at": ws["updated_at"],
        "state": rt.engine.get_state(),
    }


# =============================================================================
# HEALTH & DASHBOARD
# =============================================================================
@app.get("/api/health")
def health() -> Dict[str, Any]:
    rt = get_runtime()
    return {
        "status": "ok",
        "database": "postgresql" if rt.repo._use_postgres else "sqlite",
        "active_simulation_id": rt.engine.simulation_id,
        "active_topology_id": rt.engine.topology.id,
        "attacks_count": len(ATTACK_CATALOG),
        "devices_catalog_count": len(DEVICE_CATALOG),
    }


@app.get("/api/dashboard/summary")
def dashboard_summary(user: Optional[Dict[str, Any]] = Depends(get_optional_user)) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = user["id"] if user else None
    state = rt.engine.get_state()
    topo = rt.engine.topology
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
    open_alerts = [a for a in rt.engine.soc_engine.alerts if a.status in ("open", "investigating")]
    open_incidents = [i for i in rt.engine.soc_engine.incidents if i.status not in ("recovered",)]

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
        "recent_alerts": [a.model_dump() for a in rt.engine.soc_engine.alerts[:6]],
        "recent_simulations": rt.repo.list_simulation_runs(limit=10, owner_id=owner_id),
        "risk_report": state["risk_report"],
        "simulation_status": state["status"],
        "simulation_tick": state["tick"],
    }


# =============================================================================
# CATALOGS (DEVICES, ATTACKS, ATTACK CHAINS)
# =============================================================================
@app.get("/api/catalog/devices")
def list_device_catalog() -> Dict[str, Any]:
    return {"devices": DEVICE_CATALOG, "count": len(DEVICE_CATALOG)}


@app.get("/api/catalog/attacks")
def list_attacks(
    category: Optional[str] = None,
    difficulty: Optional[str] = None,
    search: Optional[str] = None,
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
def list_chains(user: Optional[Dict[str, Any]] = Depends(get_optional_user)) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = user["id"] if user else None
    custom = rt.repo.list_custom_chains(owner_id=owner_id)
    return {
        "prebuilt": [c.model_dump() for c in PREBUILT_ATTACK_CHAINS],
        "custom": [c.model_dump() for c in custom],
        "all": [c.model_dump() for c in PREBUILT_ATTACK_CHAINS] + [c.model_dump() for c in custom],
    }


@app.post("/api/catalog/chains")
def save_custom_chain(chain: AttackChain, user: Optional[Dict[str, Any]] = Depends(get_optional_user)) -> Dict[str, Any]:
    rt = get_runtime()
    for step in chain.steps:
        if step.attack_id not in ATTACK_BY_ID:
            raise HTTPException(status_code=400, detail=f"Attacco sconosciuto nello step {step.step_order}: {step.attack_id}")
    if not chain.id:
        chain.id = f"custom-chain-{uuid.uuid4().hex[:6]}"
    saved = rt.repo.save_custom_chain(chain, owner_id=user["id"] if user else None)
    return {"ok": True, "chain": saved.model_dump()}


@app.delete("/api/catalog/chains/{chain_id}")
def delete_custom_chain(chain_id: str, user: Optional[Dict[str, Any]] = Depends(get_optional_user)) -> Dict[str, Any]:
    rt = get_runtime()
    deleted = rt.repo.delete_custom_chain(chain_id, owner_id=user["id"] if user else None)
    if not deleted:
        raise HTTPException(status_code=404, detail="Attack chain personalizzata non trovata")
    return {"ok": True}


# =============================================================================
# TOPOLOGIES & NETWORK LAB
# =============================================================================
@app.get("/api/topologies")
def list_topologies(user: Optional[Dict[str, Any]] = Depends(get_optional_user)) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = user["id"] if user else None
    return {"topologies": rt.repo.list_topologies(owner_id=owner_id), "active_id": rt.engine.topology.id}


@app.get("/api/topologies/active")
def get_active_topology() -> Dict[str, Any]:
    rt = get_runtime()
    return {"topology": rt.engine.topology.model_dump()}


@app.post("/api/topologies")
async def save_topology(
    topology: Topology,
    activate: bool = Query(default=True),
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = user["id"] if user else None
    if not topology.id:
        topology.id = f"topo-{uuid.uuid4().hex[:8]}"
    if not topology.defenses:
        topology.defenses = default_defenses(protected_preset=False)
    saved = rt.repo.save_topology(topology, owner_id=owner_id)
    if owner_id:
        rt.repo.save_user_workspace(owner_id, "network-lab", saved)
    if activate:
        await rt.cancel_stream()
        rt.current_owner_id = owner_id
        rt.engine.load_topology(saved)
        await rt.broadcast_state()
    return {"ok": True, "topology": saved.model_dump()}


@app.put("/api/topologies/active")
async def update_active_topology(
    topology: Topology,
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    """Live update from Network Lab editor without necessarily resetting simulation ID."""
    rt = get_runtime()
    await rt.cancel_stream()
    if not topology.defenses:
        topology.defenses = copy.deepcopy(rt.engine.topology.defenses)
    rt.engine.load_topology(topology)
    if user:
        rt.current_owner_id = user["id"]
        rt.repo.save_user_workspace(user["id"], "network-lab", rt.engine.topology)
    await rt.broadcast_state()
    return {"ok": True, "topology": rt.engine.topology.model_dump()}


@app.post("/api/topologies/load/{topology_id}")
async def load_topology(topology_id: str) -> Dict[str, Any]:
    rt = get_runtime()
    topo = rt.repo.load_topology(topology_id)
    if not topo:
        raise HTTPException(status_code=404, detail=f"Topologia '{topology_id}' non trovata")
    await rt.cancel_stream()
    rt.engine.load_topology(topo)
    await rt.broadcast_state()
    return {"ok": True, "topology": rt.engine.topology.model_dump(), "state": rt.engine.get_state()}


@app.post("/api/topologies/preset/{preset_name}")
async def load_preset(preset_name: str) -> Dict[str, Any]:
    rt = get_runtime()
    if preset_name not in ("default", "protected"):
        raise HTTPException(status_code=400, detail="Preset valido: 'default' o 'protected'")
    topo = build_sorint_msp_topology(protected_preset=(preset_name == "protected"))
    await rt.cancel_stream()
    rt.engine.load_topology(topo)
    await rt.broadcast_state()
    return {"ok": True, "topology": rt.engine.topology.model_dump(), "state": rt.engine.get_state()}


@app.post("/api/topologies/{topology_id}/duplicate")
def duplicate_topology(
    topology_id: str,
    body: Optional[DuplicateTopologyRequest] = None,
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    rt = get_runtime()
    if topology_id == rt.engine.topology.id:
        src = copy.deepcopy(rt.engine.topology)
    else:
        src = rt.repo.load_topology(topology_id)
    if not src:
        raise HTTPException(status_code=404, detail="Topologia sorgente non trovata")
    clone = copy.deepcopy(src)
    clone.id = f"topo-{uuid.uuid4().hex[:8]}"
    clone.is_preset = False
    clone.name = (body.name if body and body.name else f"Copia di {src.name}")
    saved = rt.repo.save_topology(clone, owner_id=user["id"] if user else None)
    return {"ok": True, "topology": saved.model_dump()}


@app.delete("/api/topologies/{topology_id}")
def delete_topology(topology_id: str, user: Optional[Dict[str, Any]] = Depends(get_optional_user)) -> Dict[str, Any]:
    rt = get_runtime()
    if topology_id in ("sorint-msp-default", "sorint-msp-protected"):
        raise HTTPException(status_code=400, detail="I preset di riferimento SORINT non possono essere eliminati")
    deleted = rt.repo.delete_topology(topology_id, owner_id=user["id"] if user else None)
    if not deleted:
        raise HTTPException(status_code=404, detail="Topologia non trovata")
    return {"ok": True}


@app.post("/api/network/reachability")
def test_reachability(req: ReachabilityRequest) -> Dict[str, Any]:
    rt = get_runtime()
    ne = NetworkEngine(rt.engine.topology)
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
def get_defenses() -> Dict[str, Any]:
    rt = get_runtime()
    de = DefenseEngine(rt.engine.topology)
    mttd, mttr_factor, posture = de.compute_timing_metrics()
    return {
        "defenses": [d.model_dump() for d in rt.engine.topology.defenses],
        "mttd_hours": mttd,
        "mttr_factor": mttr_factor,
        "posture_score": posture,
    }


@app.put("/api/defenses/{defense_id}")
async def update_defense(defense_id: str, req: DefenseUpdateRequest) -> Dict[str, Any]:
    rt = get_runtime()
    updated = None
    for topo in (rt.engine.topology, rt.engine.initial_topology):
        for df in topo.defenses:
            if df.id == defense_id:
                if req.enabled is not None:
                    df.enabled = req.enabled
                if req.level is not None:
                    df.level = req.level
                updated = df
        # Keep network_segmentation synced with tenant VLAN/FW isolation if toggled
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
    rt.engine.network_engine.refresh()
    rt.engine.defense_engine = DefenseEngine(rt.engine.topology)
    await rt.broadcast_state()
    return {"ok": True, "defense": updated.model_dump(), "defenses": [d.model_dump() for d in rt.engine.topology.defenses]}


@app.post("/api/defenses/apply-preset")
async def apply_defense_preset(req: DefensePresetRequest) -> Dict[str, Any]:
    rt = get_runtime()
    hardened = (req.mode == "hardened")
    for topo in (rt.engine.topology, rt.engine.initial_topology):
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
    rt.engine.network_engine.refresh()
    rt.engine.defense_engine = DefenseEngine(rt.engine.topology)
    await rt.broadcast_state()
    return {"ok": True, "mode": req.mode, "defenses": [d.model_dump() for d in rt.engine.topology.defenses]}


@app.post("/api/simulation/compare")
def compare_configurations(req: CompareConfigsRequest) -> Dict[str, Any]:
    rt = get_runtime()
    if req.attack_id not in ATTACK_BY_ID:
        raise HTTPException(status_code=404, detail=f"Attacco '{req.attack_id}' non trovato")
    res: ComparisonResult = rt.engine.compare_configurations(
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
def get_simulation_state() -> Dict[str, Any]:
    return get_runtime().engine.get_state()


@app.get("/api/simulation/runs")
def get_simulation_runs(
    limit: int = 20,
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    return {"runs": get_runtime().repo.list_simulation_runs(limit=limit, owner_id=user["id"] if user else None)}


@app.post("/api/simulation/start-attack")
async def start_attack(
    req: StartAttackRequest,
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = user["id"] if user else None
    rt.current_owner_id = owner_id
    await rt.cancel_stream()
    rt.engine.speed = req.speed
    prep = rt.engine.prepare_single_attack(
        req.attack_id, req.source_device_id, req.target_device_id, reset_first=req.reset_first
    )
    if not prep.get("ok"):
        raise HTTPException(status_code=400, detail=prep.get("error", "Errore avvio simulazione"))

    attack_name = ATTACK_BY_ID[req.attack_id].name
    if req.mode == "run":
        state = rt.engine.run_all()
        rt.persist_if_completed(attack_name, owner_id=owner_id)
        await rt.broadcast_state()
        return state
    elif req.mode == "step":
        rt.engine.status = "paused"
        state = rt.engine.step()
        rt.persist_if_completed(attack_name, owner_id=owner_id)
        await rt.broadcast_state()
        return state
    else:
        rt.engine.status = "running"
        await rt.broadcast_state()
        rt.stream_task = asyncio.create_task(rt.run_stream_loop(attack_name))
        return rt.engine.get_state()


@app.post("/api/simulation/start-chain")
async def start_chain(
    req: StartChainRequest,
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    rt = get_runtime()
    owner_id = user["id"] if user else None
    rt.current_owner_id = owner_id
    await rt.cancel_stream()
    rt.engine.speed = req.speed

    chain: Optional[AttackChain] = req.custom_chain
    if not chain and req.chain_id:
        all_chains = PREBUILT_ATTACK_CHAINS + rt.repo.list_custom_chains(owner_id=owner_id)
        chain = next((c for c in all_chains if c.id == req.chain_id), None)
    if not chain:
        raise HTTPException(status_code=404, detail="Attack Chain non trovata o non fornita")

    prep = rt.engine.prepare_attack_chain(chain, reset_first=req.reset_first)
    if not prep.get("ok"):
        raise HTTPException(status_code=400, detail=prep.get("error", "Errore preparazione catena"))

    if req.mode == "run":
        state = rt.engine.run_all()
        rt.persist_if_completed(chain.name, owner_id=owner_id)
        await rt.broadcast_state()
        return state
    elif req.mode == "step":
        rt.engine.status = "paused"
        state = rt.engine.step()
        rt.persist_if_completed(chain.name, owner_id=owner_id)
        await rt.broadcast_state()
        return state
    else:
        rt.engine.status = "running"
        await rt.broadcast_state()
        rt.stream_task = asyncio.create_task(rt.run_stream_loop(chain.name))
        return rt.engine.get_state()


@app.post("/api/simulation/step")
async def step_simulation(user: Optional[Dict[str, Any]] = Depends(get_optional_user)) -> Dict[str, Any]:
    rt = get_runtime()
    if rt.engine.pending_steps and rt.engine.status in ("idle", "paused", "running"):
        rt.engine.status = "paused"
    state = rt.engine.step()
    scenario_name = (
        ATTACK_BY_ID[rt.engine.current_attack_id].name
        if rt.engine.current_attack_id in ATTACK_BY_ID
        else (rt.engine.current_chain_id or "Simulazione Step-by-Step")
    )
    rt.persist_if_completed(scenario_name, owner_id=user["id"] if user else None)
    await rt.broadcast_state()
    return state


@app.post("/api/simulation/play")
async def play_simulation() -> Dict[str, Any]:
    rt = get_runtime()
    if not rt.engine.pending_steps:
        return rt.engine.get_state()
    rt.engine.status = "running"
    scenario_name = (
        ATTACK_BY_ID[rt.engine.current_attack_id].name
        if rt.engine.current_attack_id in ATTACK_BY_ID
        else (rt.engine.current_chain_id or "Attack Chain")
    )
    await rt.cancel_stream()
    rt.stream_task = asyncio.create_task(rt.run_stream_loop(scenario_name))
    return rt.engine.get_state()


@app.post("/api/simulation/pause")
async def pause_simulation() -> Dict[str, Any]:
    rt = get_runtime()
    await rt.cancel_stream()
    state = rt.engine.pause()
    await rt.broadcast_state()
    return state


@app.post("/api/simulation/resume")
async def resume_simulation() -> Dict[str, Any]:
    return await play_simulation()


@app.post("/api/simulation/stop")
async def stop_simulation() -> Dict[str, Any]:
    rt = get_runtime()
    await rt.cancel_stream()
    state = rt.engine.stop()
    await rt.broadcast_state()
    return state


@app.post("/api/simulation/reset")
async def reset_simulation() -> Dict[str, Any]:
    rt = get_runtime()
    await rt.cancel_stream()
    rt.engine.reset()
    state = rt.engine.get_state()
    await rt.broadcast_state()
    return state


@app.put("/api/simulation/speed")
async def set_simulation_speed(req: SpeedRequest) -> Dict[str, Any]:
    rt = get_runtime()
    rt.engine.speed = req.speed
    await rt.broadcast_state()
    return {"ok": True, "speed": rt.engine.speed}


# =============================================================================
# SOC & DEFENSE CENTER
# =============================================================================
@app.get("/api/soc/overview")
def soc_overview() -> Dict[str, Any]:
    rt = get_runtime()
    topo = rt.engine.topology
    compromised = [
        d.model_dump() for d in topo.devices
        if d.status in (DeviceStatus.COMPROMISED, DeviceStatus.ENCRYPTED, DeviceStatus.DOWN, DeviceStatus.DEGRADED, DeviceStatus.ISOLATED)
    ]
    return {
        "alerts": [a.model_dump() for a in rt.engine.soc_engine.alerts],
        "incidents": [i.model_dump() for i in rt.engine.soc_engine.incidents],
        "system_logs": rt.engine.soc_engine.system_logs[:150],
        "affected_devices": compromised,
        "defenses": [d.model_dump() for d in topo.defenses],
    }


@app.post("/api/soc/incidents")
async def open_incident(req: OpenIncidentRequest) -> Dict[str, Any]:
    rt = get_runtime()
    inc = rt.engine.soc_engine.open_incident(req.title, req.alert_ids, severity=req.severity)
    await rt.broadcast_state()
    return {"ok": True, "incident": inc.model_dump()}


@app.patch("/api/soc/alerts/{alert_id}")
async def update_alert(alert_id: str, req: AlertStatusRequest) -> Dict[str, Any]:
    rt = get_runtime()
    res = rt.engine.soc_engine.update_alert_status(alert_id, req.status)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res["message"])
    await rt.broadcast_state()
    return res


@app.patch("/api/soc/incidents/{incident_id}")
async def update_incident(incident_id: str, req: IncidentStatusRequest) -> Dict[str, Any]:
    rt = get_runtime()
    res = rt.engine.soc_engine.update_incident_status(incident_id, req.status, req.note)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res["message"])
    await rt.broadcast_state()
    return res


@app.post("/api/soc/actions/isolate")
async def soc_isolate(req: IsolateDeviceRequest) -> Dict[str, Any]:
    rt = get_runtime()
    res = rt.engine.soc_engine.isolate_device(req.device_id, tick=rt.engine.tick)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res["message"])
    rt.engine.network_engine.refresh()
    rt.engine._emit("soc_action", Severity.MEDIUM, res["message"], target_id=req.device_id)
    await rt.broadcast_state()
    return res


@app.post("/api/soc/actions/block")
async def soc_block(req: BlockTrafficRequest) -> Dict[str, Any]:
    rt = get_runtime()
    res = rt.engine.soc_engine.block_communication(
        req.firewall_id or "ngfw-01", req.src_cidr, req.dst_cidr, req.port, tick=rt.engine.tick
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res["message"])
    rt.engine.network_engine.refresh()
    rt.engine._emit("soc_action", Severity.MEDIUM, res["message"])
    await rt.broadcast_state()
    return res


@app.post("/api/soc/actions/disable-account")
async def soc_disable_account(req: DisableAccountRequest) -> Dict[str, Any]:
    rt = get_runtime()
    res = rt.engine.soc_engine.disable_account(req.device_id, req.username, tick=rt.engine.tick)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res["message"])
    rt.engine._emit("soc_action", Severity.LOW, res["message"], target_id=req.device_id)
    await rt.broadcast_state()
    return res


@app.post("/api/soc/actions/scan")
async def soc_vuln_scan(req: VulnScanRequest) -> Dict[str, Any]:
    rt = get_runtime()
    res = rt.engine.soc_engine.run_vulnerability_scan(req.target_device_id, tick=rt.engine.tick)
    rt.engine._emit("soc_action", Severity.LOW, res["message"], target_id=req.target_device_id)
    await rt.broadcast_state()
    return res


@app.post("/api/soc/actions/soar-contain")
async def soc_soar_contain() -> Dict[str, Any]:
    rt = get_runtime()
    res = rt.engine.soc_engine.run_soar_containment(tick=rt.engine.tick)
    rt.engine.network_engine.refresh()
    rt.engine._emit("soc_action", Severity.HIGH, res["message"])
    await rt.broadcast_state()
    return res


@app.post("/api/soc/actions/restore")
async def soc_restore(req: RestoreDeviceRequest) -> Dict[str, Any]:
    rt = get_runtime()
    res = rt.engine.soc_engine.restore_device(req.device_id, tick=rt.engine.tick)
    if not res.get("ok"):
        raise HTTPException(status_code=404, detail=res["message"])
    rt.engine.network_engine.refresh()
    rt.engine._emit("recovery", Severity.LOW, res["message"], target_id=req.device_id)
    await rt.broadcast_state()
    return res


# =============================================================================
# CYBERSECURITY ACADEMY & QUIZZES
# =============================================================================
@app.get("/api/academy/modules")
def academy_modules() -> Dict[str, Any]:
    mods = get_runtime().academy.get_modules()
    return {"modules": mods, "count": len(mods)}


@app.get("/api/academy/drill")
def academy_drill() -> Dict[str, Any]:
    return get_runtime().academy.get_drill()


@app.get("/api/academy/quiz")
def academy_quiz(level: Optional[str] = None, module_id: Optional[str] = None) -> Dict[str, Any]:
    qs = get_runtime().academy.get_quiz_questions(level=level, module_id=module_id)
    return {"questions": qs, "count": len(qs)}


@app.post("/api/academy/quiz/submit")
def submit_quiz(
    req: QuizSubmitRequest,
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    rt = get_runtime()
    graded = rt.academy.grade_quiz(req.answers, level=req.level)
    eff_uid = user["id"] if user else req.user_id
    saved = rt.repo.save_quiz_result(eff_uid, graded)
    return saved


@app.get("/api/academy/quiz/progress")
def quiz_progress(
    user_id: str = "analyst-default",
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    eff_uid = user["id"] if user else user_id
    return {"history": get_runtime().repo.get_quiz_progress(user_id=eff_uid)}


# =============================================================================
# RISK & IMPACT ANALYSIS
# =============================================================================
@app.get("/api/risk/report")
def get_risk_report(seed: int = 42) -> Dict[str, Any]:
    rt = get_runtime()
    report = rt.engine.risk_engine.calculate_report(rt.engine.simulation_id, seed=seed)
    return report.model_dump()


# =============================================================================
# WEBSOCKET LIVE SIMULATION STREAM
# =============================================================================
@app.websocket("/ws/simulation/{sim_id}")
async def simulation_websocket(websocket: WebSocket, sim_id: str):
    rt = get_runtime()
    await rt.ws_manager.connect(websocket)
    try:
        await websocket.send_json({"type": "simulation_state", "data": rt.engine.get_state()})
        while True:
            raw = await websocket.receive_text()
            if raw == "ping":
                await websocket.send_json({"type": "pong"})
            elif raw == "get_state":
                await websocket.send_json({"type": "simulation_state", "data": rt.engine.get_state()})
    except WebSocketDisconnect:
        rt.ws_manager.disconnect(websocket)
    except Exception:
        rt.ws_manager.disconnect(websocket)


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
