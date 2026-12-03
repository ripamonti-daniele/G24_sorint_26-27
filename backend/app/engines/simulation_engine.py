"""
Central Deterministic State-Machine Simulation Engine
Coordinates NetworkEngine, AttackCatalog, DefenseEngine, SocEngine, and RiskEngine.
Supports:
- Single attacks & multi-stage Attack Chains
- Step-by-step execution, Play/Pause/Resume/Stop/Reset, Speed control
- Strict prerequisite, reachability, VLAN, firewall, and defense enforcement (zero random propagation)
- Deep initial-state snapshot & instant rollback
- Config A vs Config B comparative simulation
"""
from __future__ import annotations
import copy
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import uuid

from app.engines.attack_catalog import ATTACK_BY_ID
from app.engines.defense_engine import DefenseEngine, default_defenses
from app.engines.network_engine import NetworkEngine
from app.engines.risk_engine import RiskEngine
from app.engines.soc_engine import SocEngine
from app.models.schemas import (
    AttackChain,
    AttackDefinition,
    ComparisonResult,
    Device,
    DeviceStatus,
    Severity,
    SimulationEvent,
    Topology,
)


def sanitize_baseline_topology(
    topology: Topology,
    reactivate_link_ids: Optional[set[str]] = None,
) -> Topology:
    """
    Returns an immutable-style deep copy of a topology stripped of all runtime
    attack/containment artifacts (non-healthy device states, compromised credentials,
    SOC NGFW Priority 1 rules, disabled accounts, and isolation-deactivated links).
    Preserves intentional structural lab configurations (devices, IPs, VLANs, manual ACLs, defenses).
    """
    clean = copy.deepcopy(topology)
    for dev in clean.devices:
        dev.firewall_rules = [
            r for r in dev.firewall_rules
            if not (r.id.startswith("SOC-BLK-") or (r.priority == 1 and "soc" in (r.description or "").lower()))
        ]
        for usr in dev.users:
            usr.disabled = False
            usr.compromised = False
        was_mutated = (
            dev.status != DeviceStatus.HEALTHY
            or dev.compromised_via is not None
            or dev.availability < 100.0
            or dev.latency_ms > 50.0
        )
        dev.compromised_via = None
        if was_mutated:
            dev.status = DeviceStatus.HEALTHY
            dev.availability = 100.0
            dev.latency_ms = 5.0
            dev.cpu_load = 18.0
    if reactivate_link_ids:
        for lk in clean.links:
            if lk.id in reactivate_link_ids:
                lk.active = True
    return clean


class SimulationEngine:
    def __init__(self, topology: Topology):
        self.simulation_id: str = f"SIM-{uuid.uuid4().hex[:8].upper()}"
        self.state_epoch: int = 1
        self.initial_topology: Topology = sanitize_baseline_topology(topology)
        self.topology: Topology = copy.deepcopy(self.initial_topology)
        self.network_engine = NetworkEngine(self.topology)
        self.defense_engine = DefenseEngine(self.topology)
        self.soc_engine = SocEngine(self.topology)
        self.risk_engine = RiskEngine(self.topology)

        self.status: str = "idle"  # idle | running | paused | completed | stopped
        self.tick: int = 0
        self.speed: float = 1.0
        self.events: List[SimulationEvent] = []
        self.pending_steps: List[Dict[str, Any]] = []
        self.current_attack_id: Optional[str] = None
        self.current_chain_id: Optional[str] = None
        self.current_scenario_name: Optional[str] = None
        self.last_comparison: Optional[Dict[str, Any]] = None
        self.compromised_credentials: set[str] = set()
        self.failed_chain_targets: set[str] = set()
        self.active_edges: List[Dict[str, str]] = []

    def load_topology(self, topology: Topology) -> None:
        self.initial_topology = sanitize_baseline_topology(topology)
        self.reset()

    def update_structural_topology(self, topology: Topology) -> None:
        """
        Applies structural Network Lab changes to initial_topology while stripping
        any leaked runtime attack/SOC artifacts, preserving clean rollback invariants.
        """
        isolated_links = {
            lid
            for snap in self.soc_engine._isolated_snapshots.values()
            for lid in snap.get("deactivated_links", [])
        }
        clean_base = sanitize_baseline_topology(topology, reactivate_link_ids=isolated_links)
        same_id = (topology.id == self.topology.id)
        has_runtime_activity = bool(
            self.events
            or self.soc_engine.alerts
            or self.soc_engine.collateral_events
            or self.status != "idle"
            or any(d.status != DeviceStatus.HEALTHY for d in self.topology.devices)
        )
        if not same_id or not has_runtime_activity:
            self.load_topology(clean_base)
            return

        self.initial_topology = clean_base
        self.topology = copy.deepcopy(topology)
        self.network_engine = NetworkEngine(self.topology)
        self.defense_engine = DefenseEngine(self.topology)
        self.soc_engine.topology = self.topology
        self.risk_engine = RiskEngine(self.topology)
        self.state_epoch += 1

    def reset(self) -> None:
        self.state_epoch += 1
        self.topology = copy.deepcopy(self.initial_topology)
        self.network_engine = NetworkEngine(self.topology)
        self.network_engine.refresh()
        self.defense_engine = DefenseEngine(self.topology)
        self.soc_engine.reset(self.topology)
        self.risk_engine = RiskEngine(self.topology)
        self.status = "idle"
        self.tick = 0
        self.events = []
        self.pending_steps = []
        self.current_attack_id = None
        self.current_chain_id = None
        self.current_scenario_name = None
        self.last_comparison = None
        self.compromised_credentials = set()
        self.failed_chain_targets = set()
        self.active_edges = []

    def _emit(
        self,
        event_type: str,
        severity: Severity,
        message: str,
        source_id: Optional[str] = None,
        target_id: Optional[str] = None,
        attack_id: Optional[str] = None,
        mitre_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> SimulationEvent:
        ev = SimulationEvent(
            id=f"EV-{len(self.events)+1:04d}",
            tick=self.tick,
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=event_type,
            severity=severity,
            source_device_id=source_id,
            target_device_id=target_id,
            attack_id=attack_id,
            mitre_id=mitre_id,
            message=message,
            details=details or {},
        )
        self.events.append(ev)
        return ev

    def _device(self, device_id: Optional[str]) -> Optional[Device]:
        if not device_id:
            return None
        return next((d for d in self.topology.devices if d.id == device_id), None)

    def prepare_single_attack(
        self,
        attack_id: str,
        source_device_id: str,
        target_device_id: str,
        reset_first: bool = True,
    ) -> Dict[str, Any]:
        if attack_id not in ATTACK_BY_ID:
            return {"ok": False, "error": f"Attacco '{attack_id}' non trovato nel catalogo"}
        if reset_first:
            self.reset()
        else:
            self.state_epoch += 1
            self.failed_chain_targets = set()
        self.current_chain_id = None
        self.current_attack_id = attack_id
        self.current_scenario_name = ATTACK_BY_ID[attack_id].name
        self.status = "running"
        self.pending_steps = [
            {
                "kind": "single",
                "attack_id": attack_id,
                "source_id": source_device_id,
                "target_id": target_device_id,
                "phase_index": 0,
            },
            {
                "kind": "execute_impact",
                "attack_id": attack_id,
                "source_id": source_device_id,
                "target_id": target_device_id,
            },
            {
                "kind": "propagate",
                "attack_id": attack_id,
                "source_id": source_device_id,
                "target_id": target_device_id,
            },
        ]
        return {"ok": True, "simulation_id": self.simulation_id, "steps_queued": len(self.pending_steps)}

    def prepare_attack_chain(self, chain: AttackChain, reset_first: bool = True) -> Dict[str, Any]:
        if reset_first:
            self.reset()
        else:
            self.state_epoch += 1
            self.failed_chain_targets = set()
        self.current_attack_id = None
        self.current_chain_id = chain.id
        self.current_scenario_name = chain.name
        self.status = "running"
        self.pending_steps = []
        for step in sorted(chain.steps, key=lambda s: s.step_order):
            src = step.source_device_id or "internet"
            dst = step.target_device_id or "web-dmz"
            self.pending_steps.append(
                {
                    "kind": "chain_step",
                    "step_order": step.step_order,
                    "objective": step.objective,
                    "attack_id": step.attack_id,
                    "source_id": src,
                    "target_id": dst,
                }
            )
        return {"ok": True, "simulation_id": self.simulation_id, "chain_id": chain.id, "steps_queued": len(self.pending_steps)}

    def _check_prerequisites(self, attack: AttackDefinition, src: Device, dst: Device) -> tuple[bool, str, List[str]]:
        """Validates topology reachability, target compatibility, AD presence, ports, and isolation."""
        if src.status == DeviceStatus.ISOLATED:
            return False, f"Sorgente {src.name} è isolata dal SOC: impossibile proseguire l'attacco.", []
        if dst.status == DeviceStatus.ISOLATED:
            return False, f"Destinazione {dst.name} è isolata dal SOC: attacco bloccato.", []

        # Validate AD prerequisite
        if attack.requires_ad:
            has_dc = any(d.device_type == "domain_controller" for d in self.topology.devices)
            if not has_dc:
                return False, f"Prerequisito mancante: {attack.name} richiede un Domain Controller Active Directory nella topologia.", []

        # Validate target compatibility (flexible for custom labs while blocking nonsense like DDoS on offline printer or AD on Linux IoT)
        if dst.device_type == "internet":
            return False, "Impossibile eseguire un attacco con bersaglio il nodo esterno Internet.", []
        if attack.requires_ad and dst.device_type not in ("domain_controller", "windows_server", "file_server", "desktop_pc", "workstation", "database_server", "app_server", "backup_server", "rmm_bastion"):
            return False, f"{dst.name} ({dst.device_type}) non è un bersaglio Active Directory valido.", []

        # Validate network reachability if source != target
        path: List[str] = [src.id]
        if attack.requires_network_path and src.id != dst.id:
            ports_to_try = attack.required_ports if attack.required_ports else [None]
            reachable_res = None
            last_fail = None
            for p in ports_to_try:
                res = self.network_engine.check_reachability(
                    src.id,
                    dst.id,
                    port=p,
                    protocol=attack.required_protocol,
                    require_same_l2=attack.requires_same_l2,
                )
                if res.reachable:
                    reachable_res = res
                    break
                last_fail = res
            if not reachable_res:
                reason = last_fail.reason if last_fail else "Destinazione irraggiungibile"
                return False, f"Raggiungibilità negata ({src.name} -> {dst.name}): {reason}", []
            path = reachable_res.path

        # Check if all accounts on target are disabled for credential attacks
        if attack.id in ("password_spraying", "brute_force") and dst.users:
            if all(u.disabled for u in dst.users):
                return False, f"Tutti gli account su {dst.name} sono disabilitati dal SOC.", path

        return True, f"Prerequisiti verificati ({len(path)-1} hop di rete).", path

    def _apply_attack_impact(self, attack: AttackDefinition, src: Device, dst: Device, path: List[str]) -> bool:
        """Executes deterministic impact on target, evaluates defenses, and emits SOC alerts."""
        self.defense_engine = DefenseEngine(self.topology)
        blocked, blocking_controls, detectors, explanation = self.defense_engine.evaluate_attack_against_target(attack, dst)

        # Record visual path
        for i in range(len(path) - 1):
            self.active_edges.append({"source": path[i], "target": path[i + 1], "blocked": str(blocked).lower()})

        # Emit SOC Alert automatically if any sensor is active
        if detectors:
            primary_tool = detectors[0]
            sev = Severity.MEDIUM if blocked else (Severity.CRITICAL if attack.base_impact_score >= 85 else Severity.HIGH)
            self.soc_engine.emit_alert(
                tick=self.tick,
                source_tool=primary_tool,
                severity=sev,
                title=f"{'BLOCCATO' if blocked else 'RILEVATO'}: {attack.name} su {dst.name}",
                description=explanation,
                device_id=dst.id,
                source_ip=src.ip,
                target_ip=dst.ip,
                mitre_id=attack.mitre_techniques[0] if attack.mitre_techniques else None,
                iocs=attack.iocs[:2],
                is_false_positive=False,
                is_detection=True,
                evidence_hints={
                    "category": attack.category,
                    "source_vlan": src.vlan_id,
                    "target_vlan": dst.vlan_id,
                    "ports": attack.required_ports,
                    "blocked": blocked,
                    "summary": f"Attività anomala da {src.ip or src.id} verso {dst.ip or dst.id} rilevata da {primary_tool}.",
                },
            )

        if blocked:
            self._emit(
                "blocked",
                Severity.MEDIUM,
                explanation,
                source_id=src.id,
                target_id=dst.id,
                attack_id=attack.id,
                mitre_id=attack.mitre_techniques[0] if attack.mitre_techniques else None,
                details={"blocking_controls": blocking_controls, "detectors": detectors, "path": path},
            )
            return False

        # Attack succeeded -> mutate target state coherently with attack impact_type
        dst.compromised_via = attack.id
        if attack.impact_type == "availability":
            # DDoS / Flood degrades availability & spikes latency/CPU
            has_fw_or_lb = any(self.topology.devices[i].device_type in ("waf", "load_balancer") for i in range(len(self.topology.devices)) if self.topology.devices[i].id in path)
            if has_fw_or_lb and any(d.id == "firewall" and d.enabled for d in self.topology.defenses) and attack.id != "ddos_volumetric":
                dst.status = DeviceStatus.DEGRADED
                dst.availability = 42.0
                dst.latency_ms = 850.0
                dst.cpu_load = 94.0
            else:
                dst.status = DeviceStatus.DOWN
                dst.availability = 0.0
                dst.latency_ms = 9999.0
                dst.cpu_load = 100.0
        elif attack.impact_type == "encrypt":
            dst.status = DeviceStatus.ENCRYPTED
            dst.availability = 0.0
            dst.cpu_load = 98.0
        elif attack.impact_type == "infra_down":
            dst.status = DeviceStatus.DOWN
            dst.availability = 0.0
        elif attack.impact_type == "identity":
            dst.status = DeviceStatus.COMPROMISED
            for u in dst.users:
                if not u.disabled:
                    u.compromised = True
                    self.compromised_credentials.add(u.username)
        else:
            dst.status = DeviceStatus.COMPROMISED
            dst.cpu_load = min(100.0, dst.cpu_load + 35.0)

        self._emit(
            "compromised",
            Severity.CRITICAL if attack.base_impact_score >= 85 else Severity.HIGH,
            f"IMPATTO CONFERMATO: {attack.name} su {dst.name} ({dst.ip or dst.id}) -> stato {dst.status.value.upper()} (Disponibilità: {dst.availability}%).",
            source_id=src.id,
            target_id=dst.id,
            attack_id=attack.id,
            mitre_id=attack.mitre_techniques[0] if attack.mitre_techniques else None,
            details={"status": dst.status.value, "availability": dst.availability, "latency_ms": dst.latency_ms, "path": path},
        )
        return True

    def _propagate(self, attack: AttackDefinition, origin: Device) -> None:
        """
        Deterministic post-compromise propagation strictly governed by NetworkEngine,
        VLANs, Firewall Rules, Segmentation, Defenses, and Device Dependencies.
        """
        if origin.status in (DeviceStatus.HEALTHY, DeviceStatus.ISOLATED):
            return

        # 1. Hypervisor / Storage / Dependency cascade (Virtualization & Web->DB)
        if attack.propagation_mode == "service_cascade" or origin.device_type == "hypervisor":
            for dev in self.topology.devices:
                if dev.id == origin.id or dev.status == DeviceStatus.ISOLATED:
                    continue
                if dev.hosted_on == origin.id or origin.id in dev.depends_on:
                    dev.status = DeviceStatus.DOWN if origin.status in (DeviceStatus.DOWN, DeviceStatus.ENCRYPTED) else DeviceStatus.EXPOSED
                    dev.availability = 0.0 if dev.status == DeviceStatus.DOWN else 60.0
                    dev.compromised_via = f"cascade:{attack.id}"
                    self._emit(
                        "service_impact",
                        Severity.CRITICAL,
                        f"Impatto a cascata: {dev.name} dipendente da {origin.name} è ora {dev.status.value.upper()}.",
                        source_id=origin.id,
                        target_id=dev.id,
                        attack_id=attack.id,
                    )

        # 2. Lateral SMB / Worm / Ransomware propagation across reachable devices
        if attack.propagation_mode in ("lateral_smb", "worm"):
            ports = attack.required_ports or [445, 3389, 22]
            visited = {origin.id}
            queue = [origin]
            # Limit hops realistically if EDR is enabled at basic level
            max_infected = 2 if any(d.id == "edr" and d.enabled for d in self.topology.defenses) else 15
            infected_count = 0

            while queue and infected_count < max_infected:
                curr = queue.pop(0)
                if curr.status == DeviceStatus.ISOLATED:
                    continue
                reachable = self.network_engine.get_reachable_targets(
                    curr.id,
                    ports=ports,
                    protocol=attack.required_protocol,
                    target_categories={"endpoint", "server", "storage_backup", "virtualization_cloud"},
                )
                for neighbor, reach_res in reachable:
                    if neighbor.id in visited or neighbor.status in (DeviceStatus.COMPROMISED, DeviceStatus.ENCRYPTED, DeviceStatus.ISOLATED):
                        continue
                    visited.add(neighbor.id)
                    # Immutable backup vault resists ransomware encryption
                    if neighbor.device_type == "immutable_backup" or neighbor.protections.immutable_backup:
                        self._emit(
                            "blocked",
                            Severity.LOW,
                            f"Propagazione verso {neighbor.name} fallita: protezione Immutable Backup (WORM) attiva.",
                            source_id=curr.id,
                            target_id=neighbor.id,
                            attack_id=attack.id,
                        )
                        continue
                    # Evaluate defenses on neighbor
                    blocked, controls, detectors, expl = self.defense_engine.evaluate_attack_against_target(attack, neighbor)
                    if blocked:
                        self._emit(
                            "blocked",
                            Severity.MEDIUM,
                            f"Propagazione bloccata verso {neighbor.name}: {', '.join(controls)}.",
                            source_id=curr.id,
                            target_id=neighbor.id,
                            attack_id=attack.id,
                        )
                        continue

                    neighbor.status = DeviceStatus.ENCRYPTED if attack.impact_type == "encrypt" else DeviceStatus.COMPROMISED
                    neighbor.availability = 0.0 if attack.impact_type == "encrypt" else 75.0
                    neighbor.compromised_via = f"propagation:{attack.id}"
                    infected_count += 1
                    for i in range(len(reach_res.path) - 1):
                        self.active_edges.append({"source": reach_res.path[i], "target": reach_res.path[i + 1], "blocked": "false"})
                    self._emit(
                        "propagation",
                        Severity.CRITICAL,
                        f"Propagazione laterale ({attack.name}): {curr.name} -> {neighbor.name} ({neighbor.ip or neighbor.id}, VLAN {neighbor.vlan_id}) [{reach_res.hops} hop].",
                        source_id=curr.id,
                        target_id=neighbor.id,
                        attack_id=attack.id,
                        mitre_id="T1021",
                    )
                    if detectors:
                        self.soc_engine.emit_alert(
                            tick=self.tick,
                            source_tool=detectors[0],
                            severity=Severity.CRITICAL,
                            title=f"Movimento Laterale: {curr.name} -> {neighbor.name}",
                            description=f"Propagazione {attack.name} rilevata verso VLAN {neighbor.vlan_id}.",
                            device_id=neighbor.id,
                            source_ip=curr.ip,
                            target_ip=neighbor.ip,
                            mitre_id="T1021",
                            is_false_positive=False,
                            is_detection=True,
                            evidence_hints={
                                "source_vlan": curr.vlan_id,
                                "target_vlan": neighbor.vlan_id,
                                "hops": reach_res.hops,
                                "summary": f"Connessione est-ovest sospetta verso {neighbor.name} ({neighbor.ip}).",
                            },
                        )
                    queue.append(neighbor)

        # 3. Supply chain propagation to dependent CI/CD & K8s/App targets
        elif attack.propagation_mode == "supply_chain":
            for dev in self.topology.devices:
                if dev.id == origin.id or dev.status != DeviceStatus.HEALTHY:
                    continue
                if origin.id in dev.depends_on or dev.device_type in ("container_registry", "kubernetes_cluster", "app_server", "web_server"):
                    res = self.network_engine.check_reachability(origin.id, dev.id, port=443, protocol="TCP")
                    if res.reachable:
                        blocked, controls, _, _ = self.defense_engine.evaluate_attack_against_target(attack, dev)
                        if not blocked:
                            dev.status = DeviceStatus.COMPROMISED
                            dev.compromised_via = f"supply_chain:{attack.id}"
                            self._emit(
                                "propagation",
                                Severity.CRITICAL,
                                f"Supply Chain Cascade: artefatto compromesso distribuito da {origin.name} a {dev.name}.",
                                source_id=origin.id,
                                target_id=dev.id,
                                attack_id=attack.id,
                                mitre_id="T1195.002",
                            )

        # 4. DDoS impact on downstream services depending on flooded perimeter/web node
        elif attack.propagation_mode == "ddos_flood":
            for dev in self.topology.devices:
                if dev.id == origin.id:
                    continue
                if origin.id in dev.depends_on:
                    dev.status = DeviceStatus.DEGRADED
                    dev.availability = 30.0
                    dev.latency_ms = 1200.0
                    self._emit(
                        "service_impact",
                        Severity.HIGH,
                        f"Degrado downstream: {dev.name} irraggiungibile/rallentato per saturazione di {origin.name}.",
                        source_id=origin.id,
                        target_id=dev.id,
                        attack_id=attack.id,
                    )

    def step(self) -> Dict[str, Any]:
        """Executes exactly one deterministic simulation step (tick)."""
        if self.status in ("stopped", "completed") or not self.pending_steps:
            self.status = "completed"
            return self.get_state()

        self.tick += 1
        if self.soc_engine.noise_level != "off":
            self.soc_engine.generate_noise_alerts(tick=self.tick)
        item = self.pending_steps.pop(0)
        kind = item["kind"]
        attack = ATTACK_BY_ID.get(item["attack_id"])
        src = self._device(item["source_id"])
        dst = self._device(item["target_id"])

        if not attack or not src or not dst:
            self._emit("blocked", Severity.LOW, "Step saltato: dispositivo o attacco non valido.")
            if not self.pending_steps:
                self.status = "completed"
            return self.get_state()

        if kind == "single":
            self._emit(
                "attack_start",
                Severity.MEDIUM,
                f"Avvio simulazione '{attack.name}' ({attack.category}) da {src.name} verso {dst.name}.",
                source_id=src.id,
                target_id=dst.id,
                attack_id=attack.id,
                mitre_id=attack.mitre_techniques[0] if attack.mitre_techniques else None,
            )
            ok, reason, path = self._check_prerequisites(attack, src, dst)
            self._emit(
                "reachability" if ok else "blocked",
                Severity.LOW if ok else Severity.MEDIUM,
                reason,
                source_id=src.id,
                target_id=dst.id,
                attack_id=attack.id,
                details={"path": path},
            )
            if not ok:
                # Prerequisite / reachability failed -> abort remaining steps for this attack
                self.pending_steps = []
                self.status = "completed"
                return self.get_state()
            # Pass verified path to next step
            for s in self.pending_steps:
                s["verified_path"] = path

        elif kind == "execute_impact":
            path = item.get("verified_path", [src.id, dst.id])
            succeeded = self._apply_attack_impact(attack, src, dst, path)
            if not succeeded:
                # Blocked by defenses -> cancel propagation step
                self.pending_steps = [s for s in self.pending_steps if s["kind"] != "propagate"]

        elif kind == "propagate":
            self._propagate(attack, dst)

        elif kind == "chain_step":
            step_num = item["step_order"]
            obj = item.get("objective", attack.name)
            self._emit(
                "phase",
                Severity.MEDIUM,
                f"[Attack Chain Fase {step_num}] {obj} ({attack.name}: {src.name} -> {dst.name})",
                source_id=src.id,
                target_id=dst.id,
                attack_id=attack.id,
                mitre_id=attack.mitre_techniques[0] if attack.mitre_techniques else None,
            )
            if src.id in self.failed_chain_targets and src.status == DeviceStatus.HEALTHY:
                self._emit(
                    "blocked",
                    Severity.MEDIUM,
                    f"Fase {step_num} fallita: il nodo pivot {src.name} non è stato compromesso nelle fasi precedenti.",
                    source_id=src.id,
                    target_id=dst.id,
                    attack_id=attack.id,
                )
                if dst.status == DeviceStatus.HEALTHY:
                    self.failed_chain_targets.add(dst.id)
            else:
                ok, reason, path = self._check_prerequisites(attack, src, dst)
                if not ok:
                    self._emit(
                        "blocked",
                        Severity.MEDIUM,
                        f"Fase {step_num} fallita: {reason}",
                        source_id=src.id,
                        target_id=dst.id,
                        attack_id=attack.id,
                    )
                    if dst.status == DeviceStatus.HEALTHY:
                        self.failed_chain_targets.add(dst.id)
                else:
                    succeeded = self._apply_attack_impact(attack, src, dst, path)
                    if succeeded:
                        self.failed_chain_targets.discard(dst.id)
                        self._propagate(attack, dst)
                    elif dst.status == DeviceStatus.HEALTHY:
                        self.failed_chain_targets.add(dst.id)

        if not self.pending_steps:
            self.status = "completed"
            report = self.risk_engine.calculate_report(
                self.simulation_id,
                collateral_events=self.soc_engine.collateral_events,
            )
            self._emit(
                "summary",
                Severity.HIGH if report.compromised_devices > 0 else Severity.LOW,
                f"Simulazione completata: {report.compromised_devices} compromessi, {report.unavailable_services}/{report.total_services} servizi indisponibili, costo stimato {report.estimated_cost_eur:,.0f} €.".replace(",", "."),
                details={"estimated_cost_eur": report.estimated_cost_eur, "compromised_devices": report.compromised_devices},
            )

        return self.get_state()

    def run_all(self) -> Dict[str, Any]:
        self.status = "running"
        while self.pending_steps and self.status == "running":
            self.step()
        return self.get_state()

    def pause(self) -> Dict[str, Any]:
        if self.status == "running":
            self.status = "paused"
        return self.get_state()

    def resume(self) -> Dict[str, Any]:
        if self.status == "paused":
            self.status = "running"
        return self.get_state()

    def stop(self) -> Dict[str, Any]:
        self.status = "stopped"
        self.pending_steps = []
        return self.get_state()

    def compare_configurations(
        self,
        attack_id: str,
        source_device_id: str,
        target_device_id: str,
        config_a_defenses: Optional[List[str]] = None,
        config_b_defenses: Optional[List[str]] = None,
    ) -> ComparisonResult:
        """
        Runs the exact same attack against Configuration A (Unprotected/Minimal)
        and Configuration B (Protected/Hardened) on cloned topologies and computes deltas.
        """
        cfg_a_ids = set(config_a_defenses if config_a_defenses is not None else ["firewall"])
        cfg_b_ids = set(config_b_defenses if config_b_defenses is not None else [
            "firewall", "ids", "ips", "edr", "siem", "mfa", "network_segmentation",
            "zero_trust", "waf", "dns_security", "nac", "pam", "immutable_backup",
            "vuln_management", "patch_management", "access_control"
        ])

        def _run_variant(enabled_ids: set[str], hardened_devices: bool, label: str):
            topo = copy.deepcopy(self.initial_topology)
            topo.defenses = default_defenses(protected_preset=hardened_devices)
            seg_on = "network_segmentation" in enabled_ids
            for df in topo.defenses:
                df.enabled = df.id in enabled_ids
                df.level = 3 if (df.enabled and hardened_devices) else (2 if df.enabled else 1)
            for v in topo.vlans:
                if v.vlan_id in (100, 200):
                    v.isolated = seg_on and hardened_devices
            for dev in topo.devices:
                dev.protections.edr = "edr" in enabled_ids and hardened_devices
                dev.protections.mfa = "mfa" in enabled_ids and hardened_devices
                dev.protections.pam_enforced = "pam" in enabled_ids and hardened_devices
                dev.protections.waf_enabled = "waf" in enabled_ids and hardened_devices
                dev.protections.ips_enabled = "ips" in enabled_ids and hardened_devices
                dev.protections.dns_security = "dns_security" in enabled_ids and hardened_devices
                dev.protections.zero_trust_agent = "zero_trust" in enabled_ids and hardened_devices
                dev.protections.immutable_backup = ("immutable_backup" in enabled_ids and hardened_devices) or dev.device_type == "immutable_backup"
                dev.protections.patched = "patch_management" in enabled_ids and hardened_devices
                for rule in dev.firewall_rules:
                    if rule.id in ("FW-06", "FW-07"):
                        rule.action = "deny" if seg_on else "allow"
            eng = SimulationEngine(topo)
            eng.prepare_single_attack(attack_id, source_device_id, target_device_id, reset_first=False)
            eng.run_all()
            return eng.risk_engine.calculate_report(f"CMP-{label}")

        rep_a = _run_variant(cfg_a_ids, hardened_devices=False, label="A")
        rep_b = _run_variant(cfg_b_ids, hardened_devices=True, label="B")

        return ComparisonResult(
            attack_id=attack_id,
            config_a_name="Configurazione A (Senza Segmentazione / EDR / PAM / Backup Immutabili)",
            config_b_name="Configurazione B (Hardened: Segmentation + EDR + MFA + PAM + Immutable Backup)",
            config_a_report=rep_a,
            config_b_report=rep_b,
            devices_saved=max(0, rep_a.compromised_devices - rep_b.compromised_devices),
            cost_saved_eur=round(max(0.0, rep_a.estimated_cost_eur - rep_b.estimated_cost_eur), 2),
            mttd_improvement_hours=round(max(0.0, rep_a.mttd_hours - rep_b.mttd_hours), 2),
            mttr_improvement_hours=round(max(0.0, rep_a.mttr_hours - rep_b.mttr_hours), 2),
        )

    def get_state(self) -> Dict[str, Any]:
        risk = self.risk_engine.calculate_report(
            self.simulation_id,
            collateral_events=self.soc_engine.collateral_events,
        )
        return {
            "simulation_id": self.simulation_id,
            "state_epoch": self.state_epoch,
            "status": self.status,
            "tick": self.tick,
            "speed": self.speed,
            "pending_steps": len(self.pending_steps),
            "current_attack_id": self.current_attack_id,
            "current_chain_id": self.current_chain_id,
            "noise_level": self.soc_engine.noise_level,
            "topology": self.topology.model_dump(),
            "events": [e.model_dump() for e in self.events],
            "alerts": [a.model_dump() for a in self.soc_engine.alerts],
            "incidents": [i.model_dump() for i in self.soc_engine.incidents],
            "system_logs": self.soc_engine.system_logs[:100],
            "triage_log": self.soc_engine.triage_log[:100],
            "active_edges": self.active_edges,
            "risk_report": risk.model_dump(),
        }
