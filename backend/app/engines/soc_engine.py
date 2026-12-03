"""
SOC & Defense Center Engine
Ingests live telemetry from SimulationEngine, generates SIEM/EDR/IDS/IPS/WAF/NDR alerts,
correlates Incidents, and executes active Analyst Containment & Recovery Actions
that directly modify the live infrastructure and simulation evolution.
"""
from __future__ import annotations
from datetime import datetime, timezone
import ipaddress
import random
from typing import Any, Dict, List, Optional, Tuple
import uuid
from app.models.schemas import (
    CollateralEvent,
    Device,
    DeviceStatus,
    FirewallRule,
    Severity,
    SocAlert,
    SocIncident,
    Topology,
)


_BENIGN_NOISE_TEMPLATES: List[Dict[str, Any]] = [
    {
        "tool": "VulnScanner",
        "severity": Severity.MEDIUM,
        "title": "Scansione porte automatizzata su perimetro DMZ",
        "description": "Rilevata scansione TCP multi-porta verso nodo web in DMZ da segmento SOC (VLAN 60).",
        "prefer_device": "web-dmz",
        "source_ip": "10.60.0.10",
        "iocs": ["openvas-worker", "TCP SYN sweep"],
        "hints": {"process": "openvas-scanner", "source_vlan": 60, "target_vlan": 50, "ticket": "CHG-2026-4410", "summary": "Finestra di scansione Vulnerability Management autorizzata (lun-ven 06:00)."},
    },
    {
        "tool": "EDR",
        "severity": Severity.HIGH,
        "title": "Esecuzione script PowerShell con parametri offuscati",
        "description": "PowerShell lanciato da Task Scheduler con flag -NoProfile su server applicativo Tenant Alpha.",
        "prefer_device": "ta-app",
        "source_ip": "172.16.100.20",
        "iocs": ["powershell.exe", "CleanLogs.ps1"],
        "hints": {"user": "SYSTEM", "process": "powershell.exe -NoProfile -File C:\\Ops\\CleanLogs.ps1", "signer": "SORINT Internal Ops CA", "ticket": "SCHED-RMM-109", "summary": "Script di rotazione log firmato da CA interna ed eseguito dall'agente RMM pianificato."},
    },
    {
        "tool": "NDR",
        "severity": Severity.MEDIUM,
        "title": "Trasferimento SMB/Backup ad alto volume verso VLAN 70",
        "description": "Flusso persistente 1.8 Gbps verso Backup Server su porta 9419 fuori orario lavorativo.",
        "prefer_device": "srv-backup",
        "source_ip": "10.30.0.30",
        "iocs": ["TCP/9419", "VeeamAgent.exe"],
        "hints": {"protocol": "TCP/9419", "source_vlan": 30, "target_vlan": 70, "window": "Backup Window", "summary": "Job incrementale Veeam pianificato dal File Server aziendale."},
    },
    {
        "tool": "SIEM",
        "severity": Severity.MEDIUM,
        "title": "Accesso VPN SSL da subnet geografica non abituale",
        "description": "Autenticazione riuscita su VPN Gateway per utente tecnico da indirizzo esterno roaming.",
        "prefer_device": "vpn-gw",
        "source_ip": "185.220.101.44",
        "iocs": ["l.bianchi_dev", "VPN-SSL-OK"],
        "hints": {"user": "l.bianchi_dev", "mfa_status": "PASSED (Hardware FIDO2)", "device_posture": "Compliant", "summary": "Trasferta aziendale approvata con MFA hardware FIDO2 completata."},
    },
    {
        "tool": "WAF",
        "severity": Severity.MEDIUM,
        "title": "Firma WAF CRS-942100 attivata su parametro query JSON",
        "description": "Richiesta HTTP con stringa 'SELECT' nel payload verso Web Portal DMZ.",
        "prefer_device": "web-dmz",
        "source_ip": "10.20.0.25",
        "iocs": ["CRS-942100", "/api/v2/health"],
        "hints": {"source_host": "laptop-dev (VLAN 20)", "uri": "/api/v2/health?filter=select_status", "http_status": 200, "summary": "Test end-to-end automatizzato lanciato dal laptop DevOps interno."},
    },
    {
        "tool": "SIEM",
        "severity": Severity.LOW,
        "title": "Sessione amministrativa WinRM/RDP da Management VLAN",
        "description": "Connessione privilegiata da Workstation PAW verso RMM Bastion Server.",
        "prefer_device": "srv-rmm",
        "source_ip": "10.10.0.15",
        "iocs": ["adm_sorint_ops", "PAM-JIT-8821"],
        "hints": {"user": "adm_sorint_ops", "source_vlan": 10, "pam_session": "PAM-JIT-8821", "summary": "Sessione Just-In-Time approvata con registrazione video attiva nel vault PAM."},
    },
    {
        "tool": "EDR",
        "severity": Severity.MEDIUM,
        "title": "Modifica binari di sistema in C:\\Program Files\\SORINT-Agent",
        "description": "Scrittura multipla di DLL firmate su endpoint Corporate Finance.",
        "prefer_device": "pc-corp-01",
        "source_ip": "10.10.0.50",
        "iocs": ["rmm-updater.exe", "EV-Signed"],
        "hints": {"process": "rmm-updater.exe", "sha256_verified": True, "publisher": "SORINT MSP Tooling", "summary": "Aggiornamento automatico agent RMM v4.8 distribuito da srv-rmm."},
    },
    {
        "tool": "IDS",
        "severity": Severity.LOW,
        "title": "Burst di query DNS interne oltre soglia 400 req/s",
        "description": "Volume elevato di richieste DNS UDP/53 da Server Farm verso DNS Enterprise.",
        "prefer_device": "srv-dns",
        "source_ip": "10.30.0.20",
        "iocs": ["UDP/53", "service-discovery"],
        "hints": {"qps": 420, "nxdomain_ratio": "0.1%", "domain": "*.internal.sorint.local", "summary": "Service discovery microservizi JVM senza query verso domini DGA esterni."},
    },
    {
        "tool": "Firewall",
        "severity": Severity.LOW,
        "title": "Traffico burst gRPC/HTTPS tra GitLab CI Runner e Container Registry",
        "description": "Picco di connessioni TLS porta 443 all'interno della VLAN 30 Server Farm.",
        "prefer_device": "k8s-reg",
        "source_ip": "10.30.0.60",
        "iocs": ["Cosign-Signed", "TCP/443"],
        "hints": {"pipeline_id": "GL-PIPE-3921", "tls_mtls": True, "vlan": 30, "summary": "Push immagine container firmata da pipeline CI/CD autorizzata."},
    },
    {
        "tool": "SIEM",
        "severity": Severity.HIGH,
        "title": "Evento AD 4724: verifica/rotazione credenziali servizio su Domain Controller",
        "description": "Operazione di reset attributo credenziali rilevata su DC-01 (VLAN 40).",
        "prefer_device": "dc-01",
        "source_ip": "10.10.0.15",
        "iocs": ["EventID:4724", "IAM-ROT-19"],
        "hints": {"actor": "adm_sorint_ops", "source_vlan": 10, "pam_ticket": "IAM-ROT-19", "summary": "Rotazione periodica programmata secondo policy PAM Tier-0."},
    },
    {
        "tool": "NDR",
        "severity": Severity.LOW,
        "title": "Saturazione banda temporanea iSCSI su Storage Array SAN",
        "description": "Utilizzo >80% del link fibra 10G tra Hypervisor Cluster e SAN.",
        "prefer_device": "san-01",
        "source_ip": "10.10.0.20",
        "iocs": ["TCP/3260", "vMotion-Snapshot"],
        "hints": {"protocol": "iSCSI/3260", "vlan": 10, "bandwidth_mbps": 4200, "summary": "Snapshot storage programmato durante manutenzione cluster ESXi."},
    },
    {
        "tool": "IPS",
        "severity": Severity.LOW,
        "title": "Sequenza pacchetti ICMP/Traceroute verso Core Switch L3",
        "description": "Rilevato probing ICMP continuo originato dalla console EDR in VLAN 60.",
        "prefer_device": "sw-l3-core",
        "source_ip": "10.60.0.11",
        "iocs": ["ICMP-Probe", "NOC-Health"],
        "hints": {"source_vlan": 60, "tool": "SOC Latency Probe", "summary": "Telemetria health-check automatica da rete SOC."},
    },
    {
        "tool": "WAF",
        "severity": Severity.LOW,
        "title": "Raffiche GET /healthz su WAF perimetrale",
        "description": "Frequenza >60 req/min su endpoint diagnostico DMZ da IP di monitoraggio.",
        "prefer_device": "waf-01",
        "source_ip": "198.51.100.12",
        "iocs": ["UptimeMonitor/2.4", "HTTP/200"],
        "hints": {"user_agent": "UptimeMonitor/2.4", "uri": "/healthz", "summary": "Sonda esterna sintetica approvata per verifica SLA portale."},
    },
    {
        "tool": "EDR",
        "severity": Severity.MEDIUM,
        "title": "Accesso intensivo file WAL e compressione zstd su Core Database",
        "description": "Picco CPU/Disk I/O su Core PostgreSQL durante esecuzione pg_basebackup.",
        "prefer_device": "srv-db",
        "source_ip": "10.40.0.20",
        "iocs": ["pg_basebackup", "zstd"],
        "hints": {"user": "postgres", "process": "pg_basebackup --checkpoint=fast", "vlan": 40, "summary": "Checkpoint backup programmato verso repository cifrato."},
    },
]


class SocEngine:
    def __init__(self, topology: Topology):
        self.topology = topology
        self.noise_level: str = "off"
        self.noise_seed: Optional[int] = None
        self._noise_rng = random.Random(42)
        self._noise_seq: int = 0
        self.alerts: List[SocAlert] = []
        self.incidents: List[SocIncident] = []
        self.system_logs: List[Dict] = []
        self.collateral_events: List[CollateralEvent] = []
        self.triage_log: List[Dict[str, Any]] = []
        self._isolated_snapshots: Dict[str, Dict[str, Any]] = {}
        self._blocked_rule_snapshots: Dict[str, Dict[str, Any]] = {}
        self._disabled_account_snapshots: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._collateral_device_snapshots: Dict[str, Dict[str, Any]] = {}

    def reset(self, topology: Topology) -> None:
        self.topology = topology
        self.alerts = []
        self.incidents = []
        self.system_logs = []
        self.collateral_events = []
        self.triage_log = []
        self._isolated_snapshots = {}
        self._blocked_rule_snapshots = {}
        self._disabled_account_snapshots = {}
        self._collateral_device_snapshots = {}
        self._noise_seq = 0
        self._noise_rng = random.Random(self.noise_seed if self.noise_seed is not None else 42)

    def _device(self, device_id: Optional[str]) -> Optional[Device]:
        if not device_id:
            return None
        return next((d for d in self.topology.devices if d.id == device_id), None)

    def configure_noise(self, noise_level: str, seed: Optional[int] = None, tick: int = 0) -> Dict[str, Any]:
        self.noise_level = noise_level
        self.noise_seed = seed
        self._noise_rng = random.Random(seed if seed is not None else 42)
        initial_counts = {"off": 0, "low": 2, "medium": 4, "high": 7}
        cnt = initial_counts.get(noise_level, 0)
        generated = self.generate_noise_alerts(tick=tick, count=cnt) if cnt > 0 else []
        return {
            "ok": True,
            "noise_level": self.noise_level,
            "seed": self.noise_seed,
            "generated_count": len(generated),
        }

    def generate_noise_alerts(self, tick: int = 0, count: Optional[int] = None) -> List[SocAlert]:
        if self.noise_level == "off":
            return []
        if count is None:
            if self.noise_level == "low":
                count = 1 if (tick % 2 == 1) else 0
            elif self.noise_level == "medium":
                count = 1
            else:
                count = 2
        if count <= 0:
            return []

        created: List[SocAlert] = []
        non_ext = [d for d in self.topology.devices if d.device_type != "internet"]
        for _ in range(count):
            idx = self._noise_rng.randrange(len(_BENIGN_NOISE_TEMPLATES))
            tpl = _BENIGN_NOISE_TEMPLATES[idx]
            dev = self._device(tpl["prefer_device"])
            if not dev and non_ext:
                dev = self._noise_rng.choice(non_ext)
            hints = dict(tpl["hints"])
            if dev:
                hints.setdefault("target_device", dev.name)
                hints.setdefault("target_vlan", dev.vlan_id)
            self._noise_seq += 1
            al = self.emit_alert(
                tick=tick,
                source_tool=tpl["tool"],
                severity=tpl["severity"],
                title=tpl["title"],
                description=tpl["description"],
                device_id=dev.id if dev else None,
                source_ip=tpl["source_ip"],
                target_ip=dev.ip if dev else None,
                mitre_id=None,
                iocs=list(tpl["iocs"]),
                is_false_positive=True,
                is_detection=True,
                evidence_hints=hints,
            )
            created.append(al)
        return created

    def emit_alert(
        self,
        tick: int,
        source_tool: str,
        severity: Severity,
        title: str,
        description: str,
        device_id: Optional[str] = None,
        source_ip: Optional[str] = None,
        target_ip: Optional[str] = None,
        mitre_id: Optional[str] = None,
        iocs: Optional[List[str]] = None,
        is_false_positive: bool = False,
        is_detection: bool = True,
        evidence_hints: Optional[Dict[str, Any]] = None,
        triage_status: str = "open",
    ) -> SocAlert:
        alert = SocAlert(
            id=f"ALT-{len(self.alerts)+1:04d}",
            tick=tick,
            timestamp=datetime.now(timezone.utc).isoformat(),
            source_tool=source_tool,
            severity=severity,
            title=title,
            description=description,
            device_id=device_id,
            source_ip=source_ip,
            target_ip=target_ip,
            mitre_id=mitre_id,
            iocs=iocs or [],
            status="open",
            triage_status=triage_status,
            is_false_positive=is_false_positive,
            is_detection=is_detection,
            evidence_hints=evidence_hints or {},
        )
        self.alerts.insert(0, alert)
        self.system_logs.insert(
            0,
            {
                "timestamp": alert.timestamp,
                "tick": tick,
                "tool": source_tool,
                "severity": severity.value,
                "src_ip": source_ip or "-",
                "dst_ip": target_ip or "-",
                "msg": f"[{alert.id}] {title} — {description}",
                "alert_id": alert.id,
            },
        )
        return alert

    def triage_alert(
        self,
        alert_id: str,
        action: str,
        actor: str = "SOC Analyst",
        note: Optional[str] = None,
        tick: int = 0,
    ) -> Dict[str, Any]:
        alert = next((a for a in self.alerts if a.id == alert_id), None)
        if not alert:
            return {"ok": False, "message": f"Alert {alert_id} non trovato"}
        alert.triage_status = action
        alert.triaged_by = actor
        if note is not None:
            alert.triage_note = note
        if action == "investigating":
            if alert.status == "open":
                alert.status = "investigating"
        elif action == "dismissed_fp":
            alert.status = "false_positive"
        elif action == "escalated_tp":
            if alert.status in ("open", "false_positive"):
                alert.status = "investigating"
        self.triage_log.append(
            {
                "tick": tick,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "action": f"triage:{action}",
                "target_id": alert.id,
                "device_id": alert.device_id,
                "was_fp": bool(alert.is_false_positive),
                "note": note,
            }
        )
        return {"ok": True, "alert": alert.model_dump()}

    def _collect_collateral_dependents(self, target_id: str) -> List[Device]:
        target = self._device(target_id)
        if not target:
            return []
        seen = {target_id}
        queue = [target_id]
        dependents: List[Device] = []

        # Shared identity/DNS/Bastion or core transit devices also serve tenant workloads
        implicit_map: Dict[str, List[str]] = {}
        if target.device_type in ("domain_controller", "dns_server", "rmm_bastion") or target_id in ("dc-01", "srv-dns", "srv-rmm"):
            implicit_map[target_id] = ["ta-app", "tb-db", "srv-app", "srv-file", "ws-admin", "pc-corp-01"]
        elif target.device_type in ("ngfw", "firewall", "switch_l3") or target_id in ("ngfw-01", "sw-l3-core", "sw-l3-dc"):
            implicit_map[target_id] = ["ta-web", "ta-app", "tb-db", "web-dmz", "srv-app", "srv-db", "srv-file"]

        while queue:
            curr = queue.pop(0)
            extra_ids = set(implicit_map.get(curr, []))
            for dev in self.topology.devices:
                if dev.id in seen or dev.device_type == "internet":
                    continue
                if dev.hosted_on == curr or curr in dev.depends_on or dev.id in extra_ids:
                    seen.add(dev.id)
                    dependents.append(dev)
                    queue.append(dev.id)
        return dependents

    def _apply_collateral_impact(
        self,
        cause_id: str,
        action_type: str,
        target_id: str,
        target_name: str,
        was_healthy: bool,
        candidate_deps: List[Device],
        tick: int,
        explicit_tenants: Optional[List[str]] = None,
    ) -> Optional[CollateralEvent]:
        healthy_deps = [
            d for d in candidate_deps
            if d.status in (DeviceStatus.HEALTHY, DeviceStatus.EXPOSED, DeviceStatus.DEGRADED)
            and not d.compromised_via
        ]
        if not was_healthy and not healthy_deps:
            return None

        affected_ids: List[str] = []
        tenants_set = set(explicit_tenants or [])
        tgt = self._device(target_id)
        if tgt and tgt.tenant_id != "external":
            tenants_set.add(tgt.tenant_id)
        for svc in self.topology.business_services:
            if target_id in svc.required_devices:
                tenants_set.add(svc.tenant_id)

        for dep in healthy_deps:
            snap = self._collateral_device_snapshots.get(dep.id)
            if snap is None:
                self._collateral_device_snapshots[dep.id] = {
                    "status": dep.status,
                    "availability": dep.availability,
                    "latency_ms": dep.latency_ms,
                    "cpu_load": dep.cpu_load,
                    "causes": {cause_id},
                }
            else:
                snap["causes"].add(cause_id)
            dep.status = DeviceStatus.DEGRADED
            dep.availability = min(dep.availability, 45.0)
            dep.latency_ms = max(dep.latency_ms, 650.0)
            affected_ids.append(dep.id)
            if dep.tenant_id != "external":
                tenants_set.add(dep.tenant_id)
            for svc in self.topology.business_services:
                if dep.id in svc.required_devices:
                    tenants_set.add(svc.tenant_id)

        if not was_healthy and not affected_ids:
            return None

        tenants_list = sorted(t for t in tenants_set if t and t != "external")
        if was_healthy:
            summary = (
                f"DANNO COLLATERALE: azione '{action_type}' su nodo/risorsa SANA {target_name} "
                f"ha degradato {len(affected_ids)} dipendenze (Tenant impattati: {', '.join(tenants_list) or 'nessuno'})."
            )
        else:
            summary = (
                f"Impatto collaterale dipendenze durante contenimento di {target_name}: "
                f"{len(affected_ids)} servizi/nodi sani degradati ({', '.join(tenants_list) or 'core'})."
            )

        ev = CollateralEvent(
            id=f"COL-{len(self.collateral_events)+1:04d}",
            tick=tick,
            timestamp=datetime.now(timezone.utc).isoformat(),
            action_type=action_type,
            target_id=target_id,
            target_name=target_name,
            was_healthy=was_healthy,
            affected_device_ids=affected_ids,
            affected_tenants=tenants_list,
            summary=summary,
            reverted=False,
        )
        self.collateral_events.insert(0, ev)
        self.emit_alert(
            tick=tick,
            source_tool="SOAR",
            severity=Severity.HIGH if was_healthy else Severity.MEDIUM,
            title=f"Impatto Collaterale su {target_name}",
            description=summary,
            device_id=target_id if tgt else None,
            is_false_positive=False,
            is_detection=False,
            evidence_hints={"collateral": True, "affected_tenants": tenants_list, "affected_count": len(affected_ids)},
        )
        return ev

    def _revert_collateral_for_cause(self, cause_id: str) -> None:
        for ev in self.collateral_events:
            target_cause = (
                f"isolate:{ev.target_id}" if ev.action_type == "isolate_host"
                else (f"block:{ev.target_id}" if ev.action_type == "block_ngfw" else f"disable:{ev.target_id}")
            )
            if target_cause == cause_id:
                ev.reverted = True

        to_restore: List[str] = []
        for dep_id, snap in list(self._collateral_device_snapshots.items()):
            causes = snap["causes"]
            if cause_id in causes:
                causes.discard(cause_id)
            if not causes:
                to_restore.append(dep_id)

        for dep_id in to_restore:
            snap = self._collateral_device_snapshots.pop(dep_id)
            dep = self._device(dep_id)
            if dep and not dep.compromised_via and dep.status != DeviceStatus.ISOLATED:
                dep.status = snap["status"]
                dep.availability = snap["availability"]
                dep.latency_ms = snap["latency_ms"]
                dep.cpu_load = snap["cpu_load"]

    def open_incident(self, title: str, alert_ids: List[str], severity: Severity = Severity.HIGH) -> SocIncident:
        affected = []
        mitres = []
        for a in self.alerts:
            if a.id in alert_ids:
                if a.device_id and a.device_id not in affected:
                    affected.append(a.device_id)
                if a.mitre_id and a.mitre_id not in mitres:
                    mitres.append(a.mitre_id)
                a.status = "investigating"
                if a.triage_status == "open":
                    a.triage_status = "escalated_tp"

        inc = SocIncident(
            id=f"INC-{len(self.incidents)+1:04d}",
            title=title,
            severity=severity,
            status="investigating",
            created_at=datetime.now(timezone.utc).isoformat(),
            affected_devices=affected,
            alert_ids=alert_ids,
            actions_taken=["Incidente aperto dall'analista SOC"],
            mitre_techniques=mitres,
        )
        for a in self.alerts:
            if a.id in alert_ids:
                a.incident_id = inc.id
        self.incidents.insert(0, inc)
        return inc

    def isolate_device(self, device_id: str, tick: int = 0, actor: str = "SOC Analyst") -> Dict:
        dev = self._device(device_id)
        if not dev:
            return {"ok": False, "message": f"Dispositivo {device_id} non trovato"}

        col_snap = self._collateral_device_snapshots.get(device_id)
        if col_snap is not None and not dev.compromised_via:
            was_healthy = col_snap["status"] in (DeviceStatus.HEALTHY, DeviceStatus.EXPOSED)
            orig_status = col_snap["status"]
            orig_avail = col_snap["availability"]
            orig_lat = col_snap["latency_ms"]
            orig_cpu = col_snap["cpu_load"]
        else:
            was_healthy = (dev.status in (DeviceStatus.HEALTHY, DeviceStatus.EXPOSED)) and (not dev.compromised_via)
            orig_status = dev.status
            orig_avail = dev.availability
            orig_lat = dev.latency_ms
            orig_cpu = dev.cpu_load

        if device_id not in self._isolated_snapshots:
            deactivated_links: List[str] = []
            for link in self.topology.links:
                if (link.source == device_id or link.target == device_id) and link.active:
                    link.active = False
                    deactivated_links.append(link.id)
            self._isolated_snapshots[device_id] = {
                "status": orig_status,
                "availability": orig_avail,
                "latency_ms": orig_lat,
                "cpu_load": orig_cpu,
                "was_healthy": was_healthy,
                "deactivated_links": deactivated_links,
            }
        else:
            for link in self.topology.links:
                if link.source == device_id or link.target == device_id:
                    link.active = False

        dev.status = DeviceStatus.ISOLATED
        dev.availability = 0.0
        for al in self.alerts:
            if al.device_id == device_id and al.is_detection and not al.is_false_positive:
                if al.status == "open":
                    al.status = "contained"
                if al.triage_status in ("open", "investigating"):
                    al.triage_status = "contained"

        deps = self._collect_collateral_dependents(device_id)
        col_ev = self._apply_collateral_impact(
            cause_id=f"isolate:{device_id}",
            action_type="isolate_host",
            target_id=device_id,
            target_name=dev.name,
            was_healthy=was_healthy,
            candidate_deps=deps,
            tick=tick,
        )

        msg = f"SOC EDR/NAC Action: {dev.name} ({dev.ip or dev.id}) ISOLATO dalla rete. Tutte le connessioni attive recise."
        self.emit_alert(
            tick,
            "EDR",
            Severity.MEDIUM,
            f"Endpoint isolato: {dev.name}",
            msg,
            device_id=device_id,
            target_ip=dev.ip,
            is_false_positive=False,
            is_detection=False,
        )
        for inc in self.incidents:
            if device_id in inc.affected_devices:
                inc.status = "contained"
                inc.actions_taken.append(msg)
        self.triage_log.append(
            {
                "tick": tick,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "action": "isolate_host",
                "target_id": device_id,
                "device_id": device_id,
                "was_healthy": was_healthy,
                "collateral_event_id": col_ev.id if col_ev else None,
            }
        )
        return {
            "ok": True,
            "device_id": device_id,
            "status": dev.status.value,
            "message": msg,
            "collateral_damage": col_ev.model_dump() if col_ev else None,
        }

    def unisolate_device(self, device_id: str, tick: int = 0, actor: str = "SOC Analyst") -> Dict:
        dev = self._device(device_id)
        if not dev:
            return {"ok": False, "message": f"Dispositivo {device_id} non trovato"}
        if dev.status != DeviceStatus.ISOLATED and device_id not in self._isolated_snapshots:
            return {"ok": False, "message": f"{dev.name} non è attualmente isolato"}

        snap = self._isolated_snapshots.pop(device_id, None)
        dev_links = set(snap.get("deactivated_links", [])) if snap else set()
        isolated_others = {d.id for d in self.topology.devices if d.id != device_id and d.status == DeviceStatus.ISOLATED}
        for link in self.topology.links:
            if link.source == device_id or link.target == device_id:
                peer = link.target if link.source == device_id else link.source
                if (not dev_links or link.id in dev_links) and peer not in isolated_others:
                    link.active = True

        if snap:
            dev.status = snap["status"]
            dev.availability = snap["availability"]
            dev.latency_ms = snap["latency_ms"]
            dev.cpu_load = snap["cpu_load"]
        else:
            dev.status = DeviceStatus.HEALTHY
            dev.availability = 100.0
            dev.latency_ms = 5.0

        self._revert_collateral_for_cause(f"isolate:{device_id}")
        msg = f"SOC Rollback: rimosso isolamento di {dev.name} ({dev.ip or dev.id}); link riattivati e dipendenze collaterali ripristinate."
        self.emit_alert(
            tick,
            "SOAR",
            Severity.LOW,
            f"Isolamento rimosso: {dev.name}",
            msg,
            device_id=device_id,
            target_ip=dev.ip,
            is_false_positive=False,
            is_detection=False,
        )
        self.triage_log.append(
            {
                "tick": tick,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "action": "unisolate_host",
                "target_id": device_id,
                "device_id": device_id,
            }
        )
        return {"ok": True, "device_id": device_id, "status": dev.status.value, "message": msg}

    @staticmethod
    def _normalize_cidr(cidr: str) -> str:
        val = (cidr or "").strip()
        if not val or val.upper() in ("ANY", "*"):
            return "0.0.0.0/0"
        return val if "/" in val else f"{val}/32"

    @staticmethod
    def _ip_matches_cidr(ip_str: Optional[str], cidr_str: str) -> bool:
        if not ip_str or cidr_str in ("0.0.0.0/0", "ANY", "*"):
            return False
        try:
            return ipaddress.ip_address(ip_str.split("/")[0]) in ipaddress.ip_network(cidr_str, strict=False)
        except ValueError:
            return False

    def block_communication(
        self,
        firewall_id: str,
        src_cidr: str,
        dst_cidr: str = "0.0.0.0/0",
        port: str = "ANY",
        tick: int = 0,
        actor: str = "SOC Analyst",
    ) -> Dict:
        fw = self._device(firewall_id)
        if not fw:
            fw = next((d for d in self.topology.devices if d.device_type in ("ngfw", "firewall")), None)
        if not fw:
            return {"ok": False, "message": "Nessun firewall disponibile nella topologia"}

        norm_src = self._normalize_cidr(src_cidr)
        norm_dst = self._normalize_cidr(dst_cidr)
        rule = FirewallRule(
            id=f"SOC-BLK-{uuid.uuid4().hex[:4].upper()}",
            priority=1,
            action="deny",
            src_cidr=norm_src,
            dst_cidr=norm_dst,
            protocol="ANY",
            port=port or "ANY",
            enabled=True,
            description="Regola di blocco emergenza SOC",
        )
        fw.firewall_rules.insert(0, rule)
        self._blocked_rule_snapshots[rule.id] = {"firewall_id": fw.id, "rule": rule.model_dump()}

        # Detect if rule accidentally blocks healthy core or tenant servers/subnets
        impacted_healthy: List[Device] = []
        src_is_any = norm_src == "0.0.0.0/0"
        src_is_internal_cidr = norm_src.startswith(("10.", "172.16.", "192.168."))
        dst_is_broad = norm_dst in ("0.0.0.0/0", "10.0.0.0/8", "172.16.0.0/16") or norm_dst.endswith("/24")
        for dev in self.topology.devices:
            if dev.device_type in ("internet", "ngfw", "firewall"):
                continue
            if dev.status in (DeviceStatus.HEALTHY, DeviceStatus.EXPOSED) and not dev.compromised_via:
                src_hit = self._ip_matches_cidr(dev.ip, norm_src)
                dst_hit = self._ip_matches_cidr(dev.ip, norm_dst)
                broad_internal_block = (norm_src in ("10.0.0.0/8", "172.16.0.0/16") or norm_dst in ("10.0.0.0/8", "172.16.0.0/16"))
                # Blocking a single external attacker IP targeting DMZ does not disrupt normal internal ops,
                # whereas blocking 0.0.0.0/0 or internal servers/subnets causes collateral downtime.
                dst_disrupted = dst_hit and (src_is_any or src_is_internal_cidr or dst_is_broad)
                if (src_hit or dst_disrupted or broad_internal_block) and dev.category.value in ("server", "virtualization_cloud", "storage_backup", "network"):
                    impacted_healthy.append(dev)

        col_ev = None
        if impacted_healthy:
            col_ev = self._apply_collateral_impact(
                cause_id=f"block:{rule.id}",
                action_type="block_ngfw",
                target_id=rule.id,
                target_name=f"NGFW Rule {rule.id} ({norm_src} -> {norm_dst}:{rule.port})",
                was_healthy=True,
                candidate_deps=impacted_healthy,
                tick=tick,
            )

        msg = f"SOC Firewall Action: aggiunta regola DENY {rule.id} su {fw.name} ({rule.src_cidr} -> {rule.dst_cidr} porta {rule.port})."
        self.emit_alert(
            tick,
            "Firewall",
            Severity.MEDIUM,
            f"Blocco traffico su {fw.name}",
            msg,
            device_id=fw.id,
            source_ip=rule.src_cidr,
            target_ip=rule.dst_cidr,
            is_false_positive=False,
            is_detection=False,
        )
        self.triage_log.append(
            {
                "tick": tick,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "action": "block_ngfw",
                "target_id": rule.id,
                "firewall_id": fw.id,
                "collateral_event_id": col_ev.id if col_ev else None,
            }
        )
        return {
            "ok": True,
            "rule": rule.model_dump(),
            "message": msg,
            "collateral_damage": col_ev.model_dump() if col_ev else None,
        }

    def unblock_communication(
        self,
        rule_id: str,
        firewall_id: Optional[str] = None,
        tick: int = 0,
        actor: str = "SOC Analyst",
    ) -> Dict:
        removed_fw: Optional[Device] = None
        candidates = (
            [self._device(firewall_id)] if firewall_id else [d for d in self.topology.devices if d.device_type in ("ngfw", "firewall")]
        )
        for fw in candidates:
            if not fw:
                continue
            before = len(fw.firewall_rules)
            fw.firewall_rules = [r for r in fw.firewall_rules if r.id != rule_id]
            if len(fw.firewall_rules) < before:
                removed_fw = fw
                break
        if not removed_fw:
            return {"ok": False, "message": f"Regola NGFW '{rule_id}' non trovata"}

        self._blocked_rule_snapshots.pop(rule_id, None)
        self._revert_collateral_for_cause(f"block:{rule_id}")
        msg = f"SOC Firewall Rollback: rimossa regola {rule_id} da {removed_fw.name}; traffico legittimo ripristinato."
        self.emit_alert(
            tick,
            "Firewall",
            Severity.LOW,
            f"Regola NGFW rimossa: {rule_id}",
            msg,
            device_id=removed_fw.id,
            is_false_positive=False,
            is_detection=False,
        )
        self.triage_log.append(
            {
                "tick": tick,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "action": "unblock_ngfw",
                "target_id": rule_id,
            }
        )
        return {"ok": True, "rule_id": rule_id, "message": msg}

    def update_alert_status(self, alert_id: str, status: str) -> Dict:
        alert = next((a for a in self.alerts if a.id == alert_id), None)
        if not alert:
            return {"ok": False, "message": f"Alert {alert_id} non trovato"}
        alert.status = status
        if status == "false_positive":
            alert.triage_status = "dismissed_fp"
        elif status == "investigating" and alert.triage_status == "open":
            alert.triage_status = "investigating"
        elif status == "contained":
            alert.triage_status = "contained"
        return {"ok": True, "alert": alert.model_dump()}

    def update_incident_status(self, incident_id: str, status: str, note: Optional[str] = None) -> Dict:
        inc = next((i for i in self.incidents if i.id == incident_id), None)
        if not inc:
            return {"ok": False, "message": f"Incidente {incident_id} non trovato"}
        inc.status = status
        if note:
            inc.actions_taken.append(note)
        return {"ok": True, "incident": inc.model_dump()}

    def disable_account(self, device_id: str, username: str, tick: int = 0, actor: str = "SOC Analyst") -> Dict:
        dev = self._device(device_id)
        if not dev:
            return {"ok": False, "message": "Dispositivo non trovato"}
        user = next((u for u in dev.users if u.username == username), None)
        if not user:
            return {"ok": False, "message": f"Utente {username} non trovato su {dev.name}"}

        was_healthy = (not user.compromised) and (not dev.compromised_via)
        self._disabled_account_snapshots[(device_id, username)] = {
            "was_disabled": user.disabled,
            "was_healthy": was_healthy,
        }
        user.disabled = True

        col_ev = None
        if was_healthy and (user.privileged or user.role in ("domain_admin", "service_account", "cloud_admin", "local_admin")):
            deps = self._collect_collateral_dependents(device_id)
            col_ev = self._apply_collateral_impact(
                cause_id=f"disable:{device_id}:{username}",
                action_type="disable_account",
                target_id=f"{device_id}:{username}",
                target_name=f"Account {username}@{dev.name}",
                was_healthy=True,
                candidate_deps=deps,
                tick=tick,
            )

        msg = f"SOC IAM Action: account '{username}' disabilitato su {dev.name}; revocate sessioni attive."
        self.emit_alert(
            tick,
            "SIEM",
            Severity.LOW,
            f"Account disabilitato: {username}",
            msg,
            device_id=device_id,
            is_false_positive=False,
            is_detection=False,
        )
        self.triage_log.append(
            {
                "tick": tick,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "action": "disable_account",
                "target_id": f"{device_id}:{username}",
                "device_id": device_id,
                "was_healthy": was_healthy,
                "collateral_event_id": col_ev.id if col_ev else None,
            }
        )
        return {
            "ok": True,
            "message": msg,
            "collateral_damage": col_ev.model_dump() if col_ev else None,
        }

    def enable_account(self, device_id: str, username: str, tick: int = 0, actor: str = "SOC Analyst") -> Dict:
        dev = self._device(device_id)
        if not dev:
            return {"ok": False, "message": "Dispositivo non trovato"}
        user = next((u for u in dev.users if u.username == username), None)
        if not user:
            return {"ok": False, "message": f"Utente {username} non trovato su {dev.name}"}
        user.disabled = False
        self._disabled_account_snapshots.pop((device_id, username), None)
        self._revert_collateral_for_cause(f"disable:{device_id}:{username}")
        msg = f"SOC IAM Rollback: account '{username}' riabilitato su {dev.name}; servizi dipendenti ripristinati."
        self.emit_alert(
            tick,
            "SIEM",
            Severity.LOW,
            f"Account riabilitato: {username}",
            msg,
            device_id=device_id,
            is_false_positive=False,
            is_detection=False,
        )
        self.triage_log.append(
            {
                "tick": tick,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "action": "enable_account",
                "target_id": f"{device_id}:{username}",
                "device_id": device_id,
            }
        )
        return {"ok": True, "device_id": device_id, "username": username, "message": msg}

    def run_vulnerability_scan(self, target_device_id: Optional[str] = None, tick: int = 0) -> Dict:
        targets = [self._device(target_device_id)] if target_device_id else self.topology.devices
        findings = []
        for dev in targets:
            if not dev:
                continue
            for v in dev.vulnerabilities:
                if not v.patched:
                    findings.append({"device_id": dev.id, "device_name": dev.name, "vuln_id": v.id, "cve": v.cve, "name": v.name, "severity": v.severity.value})
            for s in dev.services:
                if s.vulnerable:
                    findings.append({"device_id": dev.id, "device_name": dev.name, "vuln_id": f"SVC-{s.port}", "cve": s.cve, "name": f"Servizio esposto vulnerabile: {s.name}:{s.port}", "severity": "high"})
        msg = f"Vulnerability Scanner: rilevati {len(findings)} finding attivi su {len(targets)} nodi scansionati."
        self.emit_alert(
            tick,
            "VulnScanner",
            Severity.MEDIUM if findings else Severity.LOW,
            "Scansione vulnerabilità completata",
            msg,
            device_id=target_device_id,
            is_false_positive=False,
            is_detection=False,
        )
        return {"ok": True, "findings": findings, "count": len(findings), "message": msg}

    def run_soar_containment(self, tick: int = 0) -> Dict:
        isolated = []
        for dev in self.topology.devices:
            if dev.status in (DeviceStatus.COMPROMISED, DeviceStatus.ENCRYPTED):
                self.isolate_device(dev.id, tick=tick, actor="SOAR Playbook")
                isolated.append(dev.id)
        for alert in self.alerts:
            if alert.status == "open" and not alert.is_false_positive:
                alert.status = "contained"
                alert.triage_status = "contained"
        msg = f"SOAR Playbook eseguito: isolati automaticamente {len(isolated)} dispositivi compromessi."
        self.emit_alert(
            tick,
            "SOAR",
            Severity.HIGH if isolated else Severity.LOW,
            "SOAR Automated Containment",
            msg,
            is_false_positive=False,
            is_detection=False,
        )
        return {"ok": True, "isolated_devices": isolated, "message": msg}

    def restore_device(self, device_id: str, tick: int = 0, actor: str = "SOC Analyst") -> Dict:
        dev = self._device(device_id)
        if not dev:
            return {"ok": False, "message": "Dispositivo non trovato"}
        has_immutable = dev.protections.immutable_backup or any(d.id == "immutable_backup" and d.enabled for d in self.topology.defenses)
        self._isolated_snapshots.pop(device_id, None)
        dev.status = DeviceStatus.HEALTHY
        dev.availability = 100.0
        dev.latency_ms = 5.0
        dev.cpu_load = 18.0
        dev.compromised_via = None
        isolated_others = {d.id for d in self.topology.devices if d.id != device_id and d.status == DeviceStatus.ISOLATED}
        for link in self.topology.links:
            if link.source == device_id or link.target == device_id:
                peer = link.target if link.source == device_id else link.source
                if peer not in isolated_others:
                    link.active = True
        self._revert_collateral_for_cause(f"isolate:{device_id}")
        source_str = "Immutable Backup Vault (WORM)" if has_immutable else "Backup Standard / Rebuild"
        msg = f"SOC Recovery: {dev.name} ripristinato con successo da {source_str} e ricollegato alla rete."
        self.emit_alert(
            tick,
            "SOAR",
            Severity.LOW,
            f"Sistema ripristinato: {dev.name}",
            msg,
            device_id=device_id,
            target_ip=dev.ip,
            is_false_positive=False,
            is_detection=False,
        )
        self.triage_log.append(
            {
                "tick": tick,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "action": "restore_device",
                "target_id": device_id,
                "device_id": device_id,
            }
        )
        return {"ok": True, "device_id": device_id, "restored_from": source_str, "message": msg}
