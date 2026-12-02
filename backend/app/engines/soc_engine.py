"""
SOC & Defense Center Engine
Ingests live telemetry from SimulationEngine, generates SIEM/EDR/IDS/IPS/WAF/NDR alerts,
correlates Incidents, and executes active Analyst Containment & Recovery Actions
that directly modify the live infrastructure and simulation evolution.
"""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Dict, List, Optional
import uuid
from app.models.schemas import (
    DeviceStatus,
    FirewallRule,
    Severity,
    SocAlert,
    SocIncident,
    Topology,
)


class SocEngine:
    def __init__(self, topology: Topology):
        self.topology = topology
        self.alerts: List[SocAlert] = []
        self.incidents: List[SocIncident] = []
        self.system_logs: List[Dict] = []

    def reset(self, topology: Topology) -> None:
        self.topology = topology
        self.alerts = []
        self.incidents = []
        self.system_logs = []

    def _device(self, device_id: Optional[str]):
        if not device_id:
            return None
        return next((d for d in self.topology.devices if d.id == device_id), None)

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
            },
        )
        return alert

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

    def isolate_device(self, device_id: str, tick: int = 0) -> Dict:
        dev = self._device(device_id)
        if not dev:
            return {"ok": False, "message": f"Dispositivo {device_id} non trovato"}
        dev.status = DeviceStatus.ISOLATED
        for link in self.topology.links:
            if link.source == device_id or link.target == device_id:
                link.active = False
        msg = f"SOC EDR/NAC Action: {dev.name} ({dev.ip or dev.id}) ISOLATO dalla rete. Tutte le connessioni attive recise."
        self.emit_alert(tick, "EDR", Severity.MEDIUM, f"Endpoint isolato: {dev.name}", msg, device_id=device_id, target_ip=dev.ip)
        for inc in self.incidents:
            if device_id in inc.affected_devices:
                inc.status = "contained"
                inc.actions_taken.append(msg)
        return {"ok": True, "device_id": device_id, "status": dev.status.value, "message": msg}

    @staticmethod
    def _normalize_cidr(cidr: str) -> str:
        val = (cidr or "").strip()
        if not val or val.upper() in ("ANY", "*"):
            return "0.0.0.0/0"
        return val if "/" in val else f"{val}/32"

    def block_communication(self, firewall_id: str, src_cidr: str, dst_cidr: str = "0.0.0.0/0", port: str = "ANY", tick: int = 0) -> Dict:
        fw = self._device(firewall_id)
        if not fw:
            # Fallback to first NGFW/Firewall
            fw = next((d for d in self.topology.devices if d.device_type in ("ngfw", "firewall")), None)
        if not fw:
            return {"ok": False, "message": "Nessun firewall disponibile nella topologia"}

        rule = FirewallRule(
            id=f"SOC-BLK-{uuid.uuid4().hex[:4].upper()}",
            priority=1,  # Highest priority
            action="deny",
            src_cidr=self._normalize_cidr(src_cidr),
            dst_cidr=self._normalize_cidr(dst_cidr),
            protocol="ANY",
            port=port or "ANY",
            enabled=True,
            description="Regola di blocco emergenza SOC",
        )
        fw.firewall_rules.insert(0, rule)
        msg = f"SOC Firewall Action: aggiunta regola DENY {rule.id} su {fw.name} ({rule.src_cidr} -> {rule.dst_cidr} porta {rule.port})."
        self.emit_alert(tick, "Firewall", Severity.MEDIUM, f"Blocco traffico su {fw.name}", msg, device_id=fw.id, source_ip=rule.src_cidr, target_ip=rule.dst_cidr)
        return {"ok": True, "rule": rule.model_dump(), "message": msg}

    def update_alert_status(self, alert_id: str, status: str) -> Dict:
        alert = next((a for a in self.alerts if a.id == alert_id), None)
        if not alert:
            return {"ok": False, "message": f"Alert {alert_id} non trovato"}
        alert.status = status
        return {"ok": True, "alert": alert.model_dump()}

    def update_incident_status(self, incident_id: str, status: str, note: Optional[str] = None) -> Dict:
        inc = next((i for i in self.incidents if i.id == incident_id), None)
        if not inc:
            return {"ok": False, "message": f"Incidente {incident_id} non trovato"}
        inc.status = status
        if note:
            inc.actions_taken.append(note)
        return {"ok": True, "incident": inc.model_dump()}

    def disable_account(self, device_id: str, username: str, tick: int = 0) -> Dict:
        dev = self._device(device_id)
        if not dev:
            return {"ok": False, "message": "Dispositivo non trovato"}
        user = next((u for u in dev.users if u.username == username), None)
        if not user:
            return {"ok": False, "message": f"Utente {username} non trovato su {dev.name}"}
        user.disabled = True
        msg = f"SOC IAM Action: account '{username}' disabilitato su {dev.name}; revocate sessioni attive."
        self.emit_alert(tick, "SIEM", Severity.LOW, f"Account disabilitato: {username}", msg, device_id=device_id)
        return {"ok": True, "message": msg}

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
        self.emit_alert(tick, "VulnScanner", Severity.MEDIUM if findings else Severity.LOW, "Scansione vulnerabilità completata", msg, device_id=target_device_id)
        return {"ok": True, "findings": findings, "count": len(findings), "message": msg}

    def run_soar_containment(self, tick: int = 0) -> Dict:
        isolated = []
        for dev in self.topology.devices:
            if dev.status in (DeviceStatus.COMPROMISED, DeviceStatus.ENCRYPTED):
                self.isolate_device(dev.id, tick=tick)
                isolated.append(dev.id)
        for alert in self.alerts:
            if alert.status == "open":
                alert.status = "contained"
        msg = f"SOAR Playbook eseguito: isolati automaticamente {len(isolated)} dispositivi compromessi."
        self.emit_alert(tick, "SOAR", Severity.HIGH if isolated else Severity.LOW, "SOAR Automated Containment", msg)
        return {"ok": True, "isolated_devices": isolated, "message": msg}

    def restore_device(self, device_id: str, tick: int = 0) -> Dict:
        dev = self._device(device_id)
        if not dev:
            return {"ok": False, "message": "Dispositivo non trovato"}
        has_immutable = dev.protections.immutable_backup or any(d.id == "immutable_backup" and d.enabled for d in self.topology.defenses)
        dev.status = DeviceStatus.HEALTHY
        dev.availability = 100.0
        dev.latency_ms = 5.0
        dev.cpu_load = 18.0
        dev.compromised_via = None
        for link in self.topology.links:
            if link.source == device_id or link.target == device_id:
                link.active = True
        source_str = "Immutable Backup Vault (WORM)" if has_immutable else "Backup Standard / Rebuild"
        msg = f"SOC Recovery: {dev.name} ripristinato con successo da {source_str} e ricollegato alla rete."
        self.emit_alert(tick, "SOAR", Severity.LOW, f"Sistema ripristinato: {dev.name}", msg, device_id=device_id, target_ip=dev.ip)
        return {"ok": True, "device_id": device_id, "restored_from": source_str, "message": msg}
