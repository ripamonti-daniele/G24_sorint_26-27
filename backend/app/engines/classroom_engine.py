"""
Classroom & Blind SOC Engine (v3.0)
Manages Instructor/Trainee rooms, server-side anti-spoiler sanitization,
operational SOC Debrief Scorecard, and Incident Report rendering.
"""
from __future__ import annotations
import asyncio
import copy
from datetime import datetime, timezone
import json
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

from app.engines.simulation_engine import SimulationEngine, sanitize_baseline_topology
from app.models.schemas import (
    ClassroomScorecard,
    DeviceStatus,
    Severity,
    Topology,
)

_SAFE_CODE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


class ClassroomRoom:
    def __init__(
        self,
        room_code: str,
        instructor_session_key: str,
        instructor_name: str,
        topology: Topology,
        noise_level: str = "off",
        noise_seed: Optional[int] = None,
    ):
        self.room_code = room_code
        self.instructor_session_key = instructor_session_key
        self.instructor_name = instructor_name or "Instructor"
        self.instructor_key = secrets.token_urlsafe(24)
        self.blind_active: bool = True
        self.revealed: bool = False
        self.created_at: str = datetime.now(timezone.utc).isoformat()
        self.last_accessed: float = time.monotonic()
        self.lock: asyncio.Lock = asyncio.Lock()
        self.trainees: Dict[str, Dict[str, str]] = {}  # session_key -> {"display_name", "joined_at"}

        self.engine = SimulationEngine(sanitize_baseline_topology(topology))
        self.engine.soc_engine.noise_level = noise_level
        self.engine.soc_engine.noise_seed = noise_seed
        self.engine.soc_engine.reset(self.engine.topology)

    def reset_round(self) -> None:
        """Resets engine state and restores Blind SOC mode for a clean new classroom round."""
        self.engine.reset()
        self.revealed = False
        self.blind_active = True
        self.touch()

    def touch(self) -> None:
        self.last_accessed = time.monotonic()


def compute_scorecard(engine: SimulationEngine) -> ClassroomScorecard:
    """Computes an objective SOC operational scorecard for Debriefing and Report Export."""
    alerts = engine.soc_engine.alerts
    col_events = engine.soc_engine.collateral_events
    triage_log = engine.soc_engine.triage_log
    risk = engine.risk_engine.calculate_report(engine.simulation_id, collateral_events=col_events)

    det_alerts = [a for a in alerts if a.is_detection]
    tp_alerts = [a for a in det_alerts if not a.is_false_positive]
    fp_alerts = [a for a in det_alerts if a.is_false_positive]

    tp_handled = len([
        a for a in tp_alerts
        if a.triage_status in ("escalated_tp", "contained") or a.status in ("investigating", "contained", "resolved")
    ])
    fp_dismissed = len([
        a for a in fp_alerts
        if a.triage_status == "dismissed_fp" or a.status == "false_positive"
    ])
    fp_contained_err = len([
        a for a in fp_alerts
        if a.triage_status in ("escalated_tp", "contained")
    ])
    tp_missed = len([
        a for a in tp_alerts
        if a.triage_status == "dismissed_fp" or a.status == "false_positive"
    ])

    comp_isolated = len([
        e for e in triage_log
        if e.get("action") == "isolate_host" and not e.get("was_healthy")
    ])
    healthy_col = [c for c in col_events if c.was_healthy]
    unreverted_col = [c for c in healthy_col if not c.reverted]
    reverted_col = [c for c in healthy_col if c.reverted]
    uncontained_comp = len([
        d for d in engine.topology.devices
        if d.status in (DeviceStatus.COMPROMISED, DeviceStatus.ENCRYPTED)
    ])
    sla_breaches = sum(1 for st in risk.tenant_sla_status.values() if not st.get("sla_ok", True))

    score = 75.0
    score += min(15.0, fp_dismissed * 4.0)
    score += min(15.0, tp_handled * 5.0)
    score += min(10.0, comp_isolated * 5.0)
    score -= tp_missed * 15.0
    score -= fp_contained_err * 8.0
    score -= len(unreverted_col) * 18.0
    score -= len(reverted_col) * 6.0
    score -= uncontained_comp * 6.0
    score -= sla_breaches * 4.0
    score = round(max(0.0, min(100.0, score)), 1)

    if score >= 85.0:
        grade = "Eccellente"
    elif score >= 70.0:
        grade = "Buono"
    elif score >= 50.0:
        grade = "Sufficiente"
    else:
        grade = "Critico"

    first_tp_tick = min((a.tick for a in tp_alerts), default=None)
    action_ticks = [e["tick"] for e in triage_log if isinstance(e.get("tick"), int)]
    first_soc_tick = min(action_ticks, default=None)
    last_soc_tick = max(action_ticks, default=None)

    mttd_ticks = (
        float(max(0, first_soc_tick - first_tp_tick))
        if (first_tp_tick is not None and first_soc_tick is not None)
        else None
    )
    mttr_ticks = (
        float(max(0, last_soc_tick - first_soc_tick))
        if (first_soc_tick is not None and last_soc_tick is not None)
        else None
    )

    highlights: List[str] = []
    if engine.current_scenario_name:
        highlights.append(f"Scenario eseguito: {engine.current_scenario_name}")
    highlights.append(f"Veri Positivi gestiti: {tp_handled}/{len(tp_alerts)}; Falsi Positivi archiviati: {fp_dismissed}/{len(fp_alerts)}")
    if tp_missed:
        highlights.append(f"Attenzione: {tp_missed} alert di attacco reale archiviati per errore come falsi positivi")
    if healthy_col:
        highlights.append(
            f"Azioni con danno collaterale su risorse sane: {len(healthy_col)} ({len(reverted_col)} revocate, {len(unreverted_col)} ancora attive)"
        )
    if risk.compromised_devices == 0 and len(unreverted_col) == 0:
        summary = "Contenimento efficace con impatto minimo sui servizi aziendali e sugli SLA dei tenant."
    else:
        summary = (
            f"Punteggio {score}/100 ({grade}): {risk.compromised_devices} nodi compromessi residui, "
            f"{len(healthy_col)} azioni collaterali, costo stimato {risk.estimated_cost_eur:,.0f} €.".replace(",", ".")
        )

    return ClassroomScorecard(
        score=score,
        grade=grade,
        mttd_ticks=mttd_ticks,
        mttr_ticks=mttr_ticks,
        mttd_hours=risk.mttd_hours,
        mttr_hours=risk.mttr_hours,
        true_positives_total=len(tp_alerts),
        false_positives_total=len(fp_alerts),
        tp_escalated_or_contained=tp_handled,
        fp_dismissed_correctly=fp_dismissed,
        fp_contained_erroneously=fp_contained_err,
        tp_dismissed_missed=tp_missed,
        compromised_isolated_count=comp_isolated,
        healthy_isolated_collateral_count=len(healthy_col),
        collateral_downtime_cost_eur=risk.collateral_downtime_cost_eur,
        tenant_sla_summary=risk.tenant_sla_status,
        summary=summary,
        timeline_highlights=highlights,
    )


def sanitize_alert_for_trainee(alert_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Removes false-positive ground truth, attack IDs, and attack titles for Blind SOC trainees."""
    clean = copy.deepcopy(alert_dict)
    was_fp = bool(clean.get("is_false_positive"))
    is_det = bool(clean.get("is_detection", True))
    clean.pop("is_false_positive", None)
    clean.pop("is_detection", None)
    clean["mitre_id"] = None

    if is_det and not was_fp:
        tool = clean.get("source_tool") or "SIEM"
        dst = clean.get("target_ip") or clean.get("device_id") or "nodo infrastrutturale"
        hints = clean.get("evidence_hints") or {}
        clean["title"] = f"Allerta comportamentale {tool} su {dst}"
        clean["description"] = hints.get("summary") or (
            f"Telemetria {tool} rileva attività anomala o traffico non conforme verso {dst}; verificare evidenze e correlazione."
        )
        clean["iocs"] = [i for i in (clean.get("iocs") or []) if "attack" not in str(i).lower()]
    return clean


def sanitize_state_for_trainee(raw_state: Dict[str, Any]) -> Dict[str, Any]:
    """Deep-sanitizes a SimulationEngine state payload so trainees never receive spoilers before reveal."""
    s = copy.deepcopy(raw_state)
    s["current_attack_id"] = None
    s["current_chain_id"] = None
    s["pending_steps"] = 0
    s["noise_level"] = None

    dev_name_map: Dict[str, str] = {}
    for dev in s.get("topology", {}).get("devices", []):
        dev_name_map[dev["id"]] = dev["name"]
        dev["compromised_via"] = None
        if dev.get("status") in ("compromised", "encrypted"):
            dev["status"] = "degraded" if float(dev.get("availability", 0.0)) > 0.0 else "down"

    sanitized_alerts: List[Dict[str, Any]] = []
    sanitized_alert_by_id: Dict[str, Dict[str, Any]] = {}
    for al in s.get("alerts", []):
        sal = sanitize_alert_for_trainee(al)
        sanitized_alerts.append(sal)
        sanitized_alert_by_id[sal["id"]] = sal
    s["alerts"] = sanitized_alerts

    clean_logs: List[Dict[str, Any]] = []
    for lg in s.get("system_logs", []):
        entry = dict(lg)
        al_id = entry.get("alert_id")
        if al_id and al_id in sanitized_alert_by_id:
            sal = sanitized_alert_by_id[al_id]
            entry["msg"] = f"[{al_id}] {sal['title']} — {sal['description']}"
        else:
            entry["msg"] = "Evento telemetrico registrato dal SOC."
        clean_logs.append(entry)
    s["system_logs"] = clean_logs

    for inc in s.get("incidents", []):
        inc["mitre_techniques"] = []

    clean_events: List[Dict[str, Any]] = []
    for ev in s.get("events", []):
        ev_type = ev.get("event_type")
        if ev_type in ("soc_action", "recovery", "collateral_damage"):
            ce = dict(ev)
            ce["attack_id"] = None
            ce["mitre_id"] = None
            clean_events.append(ce)
        elif ev_type == "service_impact":
            tgt_id = ev.get("target_device_id") or ""
            tgt_name = dev_name_map.get(tgt_id, tgt_id or "servizio")
            clean_events.append({
                "id": ev["id"],
                "tick": ev["tick"],
                "timestamp": ev["timestamp"],
                "event_type": "service_impact",
                "severity": ev["severity"],
                "source_device_id": None,
                "target_device_id": ev.get("target_device_id"),
                "attack_id": None,
                "mitre_id": None,
                "message": f"Degrado operativo osservato su {tgt_name}: verificare dipendenze e stato servizi.",
                "details": {},
            })
    s["events"] = clean_events

    clean_triage: List[Dict[str, Any]] = []
    for t in s.get("triage_log", []):
        te = dict(t)
        te.pop("was_fp", None)
        clean_triage.append(te)
    s["triage_log"] = clean_triage

    # Do not spoil exact compromised vs encrypted classification in active edges/labels
    s["active_edges"] = []
    return s


def sanitize_soc_overview_for_trainee(overview: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(overview)
    sanitized_alerts = [sanitize_alert_for_trainee(a) for a in out.get("alerts", [])]
    by_id = {a["id"]: a for a in sanitized_alerts}
    out["alerts"] = sanitized_alerts
    for dev in out.get("affected_devices", []):
        dev["compromised_via"] = None
        if dev.get("status") in ("compromised", "encrypted"):
            dev["status"] = "degraded" if float(dev.get("availability", 0.0)) > 0.0 else "down"
    for inc in out.get("incidents", []):
        inc["mitre_techniques"] = []
    clean_logs = []
    for lg in out.get("system_logs", []):
        entry = dict(lg)
        al_id = entry.get("alert_id")
        if al_id and al_id in by_id:
            sal = by_id[al_id]
            entry["msg"] = f"[{al_id}] {sal['title']} — {sal['description']}"
        else:
            entry["msg"] = "Evento telemetrico SOC."
        clean_logs.append(entry)
    out["system_logs"] = clean_logs
    return out


class ClassroomManager:
    MAX_CLASSROOMS = 30
    ROOM_TTL_SECONDS = 6 * 3600
    MAX_TRAINEES_PER_ROOM = 50

    def __init__(self) -> None:
        self.rooms: Dict[str, ClassroomRoom] = {}
        self.membership: Dict[str, Tuple[str, str]] = {}  # session_key -> (room_code, role)

    def _cleanup_expired(self) -> None:
        now = time.monotonic()
        expired_codes = [
            code for code, r in self.rooms.items()
            if (now - r.last_accessed) > self.ROOM_TTL_SECONDS
        ]
        for code in expired_codes:
            self._remove_room(code)

    def _remove_room(self, room_code: str) -> None:
        room = self.rooms.pop(room_code, None)
        if not room:
            return
        to_del = [k for k, (rc, _) in self.membership.items() if rc == room_code]
        for k in to_del:
            self.membership.pop(k, None)

    def _generate_code(self) -> str:
        for _ in range(20):
            code = "SRN-" + "".join(secrets.choice(_SAFE_CODE_CHARS) for _ in range(4))
            if code not in self.rooms:
                return code
        return "SRN-" + secrets.token_hex(3).upper()

    def create_room(
        self,
        caller_key: str,
        topology: Topology,
        noise_level: str = "off",
        noise_seed: Optional[int] = None,
        display_name: str = "Instructor",
        min_epoch: int = 0,
    ) -> ClassroomRoom:
        self._cleanup_expired()
        # Clean up any prior room membership cleanly
        if caller_key in self.membership:
            self.leave_room(caller_key)

        if len(self.rooms) >= self.MAX_CLASSROOMS:
            oldest = min(self.rooms.keys(), key=lambda c: self.rooms[c].last_accessed)
            self._remove_room(oldest)

        code = self._generate_code()
        room = ClassroomRoom(
            room_code=code,
            instructor_session_key=caller_key,
            instructor_name=display_name or "Instructor",
            topology=topology,
            noise_level=noise_level,
            noise_seed=noise_seed,
        )
        room.engine.state_epoch = max(room.engine.state_epoch, min_epoch + 1)
        self.rooms[code] = room
        self.membership[caller_key] = (code, "instructor")
        return room

    def join_room(self, caller_key: str, room_code: str, display_name: str = "Trainee") -> Tuple[ClassroomRoom, str]:
        self._cleanup_expired()
        code = room_code.strip().upper()
        room = self.rooms.get(code)
        if not room:
            raise KeyError(f"Stanza Blind SOC '{code}' non trovata")

        if caller_key == room.instructor_session_key:
            room.touch()
            return room, "instructor"

        if caller_key in self.membership and self.membership[caller_key][0] != code:
            self.leave_room(caller_key)

        if caller_key not in room.trainees and len(room.trainees) >= self.MAX_TRAINEES_PER_ROOM:
            raise ValueError("La stanza ha raggiunto il numero massimo di partecipanti")

        room.trainees[caller_key] = {
            "display_name": (display_name or "SOC Analyst").strip()[:48] or "SOC Analyst",
            "joined_at": datetime.now(timezone.utc).isoformat(),
        }
        self.membership[caller_key] = (code, "trainee")
        room.touch()
        return room, "trainee"

    def leave_room(self, caller_key: str) -> Optional[str]:
        info = self.membership.pop(caller_key, None)
        if not info:
            return None
        code, role = info
        room = self.rooms.get(code)
        if not room:
            return code
        if role == "instructor":
            self._remove_room(code)
        else:
            room.trainees.pop(caller_key, None)
            room.touch()
        return code

    def get_caller_room(self, caller_key: str) -> Tuple[Optional[ClassroomRoom], str]:
        self._cleanup_expired()
        info = self.membership.get(caller_key)
        if not info:
            return None, "solo"
        code, role = info
        room = self.rooms.get(code)
        if not room:
            self.membership.pop(caller_key, None)
            return None, "solo"
        room.touch()
        return room, role


def build_incident_report_payload(
    engine: SimulationEngine,
    room: Optional[ClassroomRoom] = None,
) -> Dict[str, Any]:
    col_events = engine.soc_engine.collateral_events
    risk = engine.risk_engine.calculate_report(engine.simulation_id, collateral_events=col_events)
    scorecard = compute_scorecard(engine)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform_version": "3.0.0",
        "simulation_id": engine.simulation_id,
        "scenario_name": engine.current_scenario_name or engine.current_attack_id or engine.current_chain_id or "Analisi Manuale / Baseline",
        "classroom": (
            {
                "room_code": room.room_code,
                "instructor": room.instructor_name,
                "trainees_count": len(room.trainees),
                "revealed": room.revealed,
            }
            if room
            else None
        ),
        "topology": {
            "id": engine.topology.id,
            "name": engine.topology.name,
            "devices_count": len([d for d in engine.topology.devices if d.device_type != "internet"]),
            "vlans_count": len(engine.topology.vlans),
            "enabled_defenses": [d.name for d in engine.topology.defenses if d.enabled],
        },
        "risk_report": risk.model_dump(),
        "scorecard": scorecard.model_dump(),
        "timeline": [e.model_dump() for e in engine.events],
        "triage_actions": engine.soc_engine.triage_log,
        "last_comparison": engine.last_comparison,
    }


def render_incident_report_markdown(report: Dict[str, Any]) -> str:
    risk = report["risk_report"]
    sc = report["scorecard"]
    topo = report["topology"]
    cls = report.get("classroom")

    lines: List[str] = [
        "# Enterprise Cyber Range v3.0 — Incident & Debriefing Report",
        "",
        f"- **Generato il**: `{report['generated_at']}`",
        f"- **Simulation ID**: `{report['simulation_id']}`",
        f"- **Scenario**: {report['scenario_name']}",
        f"- **Topologia**: {topo['name']} (`{topo['id']}` — {topo['devices_count']} dispositivi, {topo['vlans_count']} VLAN)",
        f"- **Difese Attive ({len(topo['enabled_defenses'])})**: {', '.join(topo['enabled_defenses']) or 'Nessuna'}",
    ]
    if cls:
        lines.append(
            f"- **Stanza Blind SOC**: `{cls['room_code']}` (Instructor: {cls['instructor']}, Partecipanti: {cls['trainees_count']}, Debrief: {'Rivelato' if cls['revealed'] else 'Attivo'})"
        )

    lines.extend([
        "",
        "## Valutazione Operativa SOC (Scorecard)",
        f"- **Punteggio Complessivo**: **{sc['score']} / 100 ({sc['grade']})**",
        f"- **MTTD / MTTR Stimati**: {sc['mttd_hours']}h / {sc['mttr_hours']}h"
        + (f" (Tick rilevamento: {sc['mttd_ticks']}, Tick ripristino: {sc['mttr_ticks']})" if sc.get("mttd_ticks") is not None else ""),
        f"- **Triage True Positive**: {sc['tp_escalated_or_contained']} / {sc['true_positives_total']} gestiti ({sc['tp_dismissed_missed']} scartati per errore)",
        f"- **Triage False Positive**: {sc['fp_dismissed_correctly']} / {sc['false_positives_total']} archiviati ({sc['fp_contained_erroneously']} escalati per errore)",
        f"- **Azioni con Danno Collaterale su Risorse Sane**: {sc['healthy_isolated_collateral_count']}",
        "",
        "## Impatto Business, Danni Collaterali & SLA Tenant",
        f"- **Dispositivi Compromessi**: {risk['compromised_devices']}",
        f"- **Servizi Indisponibili**: {risk['unavailable_services']} / {risk['total_services']}",
        f"- **Costo Totale Stimato**: {risk['estimated_cost_eur']:,.2f} €",
        f"- **Costo Downtime da Contenimento Collaterale**: {risk['collateral_downtime_cost_eur']:,.2f} €",
        "",
        "### Stato SLA per Tenant",
        "| Tenant | SLA OK | Disponibilità Media | Servizi Down | Degradati | Impatto Collaterale |",
        "|---|---|---|---|---|---|",
    ])
    for tid, st in risk.get("tenant_sla_status", {}).items():
        lines.append(
            f"| `{tid}` | {'SI' if st.get('sla_ok') else 'NO (VIOLATO)'} | {st.get('availability_pct')}% | "
            f"{st.get('unavailable_services')} | {st.get('degraded_services')} | {'Sì' if st.get('collateral_affected') else 'No'} |"
        )

    col_evs = risk.get("collateral_events", [])
    if col_evs:
        lines.extend(["", "## Eventi Collaterali di Contenimento"])
        for c in col_evs:
            status_tag = "REVOCATO" if c.get("reverted") else "ATTIVO"
            lines.append(f"- **[T+{c['tick']}][{status_tag}]** {c['summary']}")

    if report.get("timeline"):
        lines.extend(["", "## Timeline Eventi Chiave"])
        for ev in report["timeline"][:40]:
            lines.append(f"- `[T+{ev['tick']}]` **{ev['event_type']}** ({ev['severity']}): {ev['message']}")

    if report.get("last_comparison"):
        cmp = report["last_comparison"]
        lines.extend([
            "",
            "## Confronto Difese (Config A vs Config B)",
            f"- **Attacco Testato**: `{cmp.get('attack_id')}`",
            f"- **Dispositivi Salvati**: {cmp.get('devices_saved')}",
            f"- **Risparmio Stimato**: {cmp.get('cost_saved_eur', 0):,.2f} €",
        ])

    return "\n".join(lines) + "\n"
