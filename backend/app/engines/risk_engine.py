"""
Risk & Business Impact Analysis Engine
Combines deterministic simulation-derived impact calculation (compromised hosts,
dependency-cascaded service outages, RTO breaches, MTTD/MTTR, financial cost)
with a 1,000-iteration Monte Carlo cost distribution inspired by Five Nodes.
"""
from __future__ import annotations
import random
from typing import Any, Dict, List, Optional
from app.engines.defense_engine import DefenseEngine
from app.models.schemas import (
    CollateralEvent,
    DeviceStatus,
    MonteCarloSummary,
    RiskAnalysisReport,
    ServiceImpactRow,
    Topology,
)


IMPACTED_STATUSES = {
    DeviceStatus.COMPROMISED,
    DeviceStatus.ENCRYPTED,
    DeviceStatus.DOWN,
    DeviceStatus.ISOLATED,
}


class RiskEngine:
    def __init__(self, topology: Topology):
        self.topology = topology

    def calculate_report(
        self,
        simulation_id: str = "live",
        seed: int = 42,
        collateral_events: Optional[List[CollateralEvent]] = None,
    ) -> RiskAnalysisReport:
        defense_engine = DefenseEngine(self.topology)
        mttd, mttr_factor, posture_score = defense_engine.compute_timing_metrics()
        dev_map = {d.id: d for d in self.topology.devices}
        col_events = list(collateral_events or [])
        active_col = [ev for ev in col_events if not ev.reverted]
        active_col_targets = {ev.target_id for ev in active_col}
        active_col_deps = {did for ev in active_col for did in ev.affected_device_ids}
        active_col_tenants = {t for ev in active_col for t in ev.affected_tenants}

        compromised = [d for d in self.topology.devices if d.status in (DeviceStatus.COMPROMISED, DeviceStatus.ENCRYPTED)]
        degraded_or_down = [d for d in self.topology.devices if d.status in (DeviceStatus.DEGRADED, DeviceStatus.DOWN, DeviceStatus.ISOLATED)]
        impacted_all = [d for d in self.topology.devices if d.status in IMPACTED_STATUSES or d.status == DeviceStatus.DEGRADED]
        impacted_servers = [d for d in impacted_all if d.category.value in ("server", "virtualization_cloud", "storage_backup")]

        affected_records = sum(d.data_records for d in compromised)

        # Check if backup infrastructure was compromised AND immutable backup is not active
        imm_active = any(df.id == "immutable_backup" and df.enabled for df in self.topology.defenses)
        backup_compromised = any(
            d.device_type in ("backup_server", "backup_repository", "nas") and d.status in (DeviceStatus.COMPROMISED, DeviceStatus.ENCRYPTED, DeviceStatus.DOWN)
            for d in self.topology.devices
        )
        backup_penalty = 2.5 if (backup_compromised and not imm_active) else 1.0

        memo: Dict[str, float] = {}

        def recovery_time(dev_id: str, visited: set | None = None) -> float:
            if dev_id in memo:
                return memo[dev_id]
            visited = visited or set()
            if dev_id in visited or dev_id not in dev_map:
                return 0.0
            visited = visited | {dev_id}
            d = dev_map[dev_id]
            if d.status == DeviceStatus.HEALTHY:
                return 0.0
            base = d.recovery_hours * mttr_factor
            if d.status == DeviceStatus.ENCRYPTED:
                base *= 1.4 * backup_penalty
            elif d.status == DeviceStatus.DEGRADED:
                base *= 0.45
            dep_max = 0.0
            for dep_id in d.depends_on:
                if dep_id in dev_map and dev_map[dep_id].status != DeviceStatus.HEALTHY:
                    dep_max = max(dep_max, recovery_time(dep_id, visited))
            if d.hosted_on and d.hosted_on in dev_map and dev_map[d.hosted_on].status != DeviceStatus.HEALTHY:
                dep_max = max(dep_max, recovery_time(d.hosted_on, visited))
            memo[dev_id] = round(base + dep_max, 2)
            return memo[dev_id]

        service_rows: List[ServiceImpactRow] = []
        total_cost = 0.0
        collateral_cost = 0.0
        max_outage = 0.0
        unavailable_count = 0

        for svc in self.topology.business_services:
            hit_devs = [
                did for did in svc.required_devices
                if did in dev_map and dev_map[did].status != DeviceStatus.HEALTHY
            ]
            if not hit_devs:
                service_rows.append(
                    ServiceImpactRow(
                        service_id=svc.id,
                        service_name=svc.name,
                        tenant_id=svc.tenant_id,
                        status="operational",
                        downtime_hours=0.0,
                        rto_hours=svc.rto_hours,
                        rto_breached=False,
                        estimated_cost_eur=0.0,
                        impacted_dependencies=[],
                        impact_source="healthy",
                    )
                )
                continue

            only_degraded = all(dev_map[did].status == DeviceStatus.DEGRADED for did in hit_devs)
            svc_status = "degraded" if only_degraded else "unavailable"
            if svc_status == "unavailable":
                unavailable_count += 1

            rec_hours = max(recovery_time(did) for did in hit_devs)
            downtime = round(mttd + rec_hours, 2)
            cost_mult = 0.35 if only_degraded else 1.0
            svc_cost = round(downtime * svc.hourly_cost_eur * cost_mult, 2)

            has_attack_cause = any(bool(dev_map[did].compromised_via) for did in hit_devs)
            has_col_cause = any(
                (did in active_col_deps or (did in active_col_targets and not dev_map[did].compromised_via))
                for did in hit_devs
            )
            if has_attack_cause and has_col_cause:
                impact_src = "mixed"
            elif has_col_cause:
                impact_src = "collateral"
            else:
                impact_src = "attack"

            total_cost += svc_cost
            if impact_src == "collateral":
                collateral_cost += svc_cost
            elif impact_src == "mixed":
                collateral_cost += round(svc_cost * 0.5, 2)
            max_outage = max(max_outage, downtime)

            service_rows.append(
                ServiceImpactRow(
                    service_id=svc.id,
                    service_name=svc.name,
                    tenant_id=svc.tenant_id,
                    status=svc_status,
                    downtime_hours=downtime,
                    rto_hours=svc.rto_hours,
                    rto_breached=downtime > svc.rto_hours,
                    estimated_cost_eur=svc_cost,
                    impacted_dependencies=[dev_map[did].name for did in hit_devs],
                    impact_source=impact_src,
                )
            )

        # Active collateral SLA penalty for erroneous containment on healthy infra/accounts
        active_healthy_col = [ev for ev in active_col if ev.was_healthy]
        if active_healthy_col and collateral_cost == 0.0:
            collateral_cost += round(len(active_healthy_col) * 4500.0, 2)
            total_cost += collateral_cost

        ir_overhead = len(compromised) * 1800.0 + (affected_records * 0.04 if affected_records > 0 else 0.0)
        total_cost = round(total_cost + ir_overhead, 2)
        collateral_cost = round(collateral_cost, 2)
        mttr = round(max(0.0, max_outage - mttd), 2) if max_outage > 0 else 0.0

        # Per-tenant SLA status map
        tenant_sla_status: Dict[str, Dict[str, Any]] = {}
        for tenant_id in self.topology.tenants:
            t_devs = [d for d in self.topology.devices if d.tenant_id == tenant_id and d.device_type != "internet"]
            t_svcs = [s for s in service_rows if s.tenant_id == tenant_id]
            avg_avail = round(sum(d.availability for d in t_devs) / len(t_devs), 1) if t_devs else 100.0
            unavail_svcs = len([s for s in t_svcs if s.status == "unavailable"])
            degraded_svcs = len([s for s in t_svcs if s.status == "degraded"])
            rto_breached = any(s.rto_breached for s in t_svcs)
            col_hit = tenant_id in active_col_tenants or any(s.impact_source in ("collateral", "mixed") for s in t_svcs)
            sla_ok = (unavail_svcs == 0 and degraded_svcs == 0 and avg_avail >= 99.0 and not col_hit)
            tenant_sla_status[tenant_id] = {
                "sla_ok": sla_ok,
                "availability_pct": avg_avail,
                "unavailable_services": unavail_svcs,
                "degraded_services": degraded_svcs,
                "rto_breached": rto_breached,
                "collateral_affected": col_hit,
            }

        total_non_ext = max(1, len([d for d in self.topology.devices if d.device_type != "internet"]))
        survival_ratio = (total_non_ext - len(compromised)) / total_non_ext
        defense_effectiveness = round(min(100.0, max(0.0, (survival_ratio * 65.0) + (posture_score * 0.35))), 1)

        if total_cost == 0 and len(compromised) == 0:
            impact_level = "Minimo / Contenuto"
        elif total_cost < 25000 and unavailable_count <= 1:
            impact_level = "Moderato"
        elif total_cost < 120000 and unavailable_count <= 3:
            impact_level = "Alto"
        else:
            impact_level = "Critico"

        monte_carlo = self._run_monte_carlo(total_cost, max_outage, service_rows, seed=seed)

        return RiskAnalysisReport(
            simulation_id=simulation_id,
            compromised_devices=len(compromised),
            degraded_or_down_devices=len(degraded_or_down),
            impacted_servers=len(impacted_servers),
            unavailable_services=unavailable_count,
            total_services=len(self.topology.business_services),
            affected_data_records=affected_records,
            mttd_hours=mttd,
            mttr_hours=mttr,
            outage_duration_hours=round(max_outage, 2),
            estimated_cost_eur=total_cost,
            collateral_downtime_cost_eur=collateral_cost,
            collateral_events=col_events,
            tenant_sla_status=tenant_sla_status,
            defense_effectiveness_pct=defense_effectiveness,
            business_impact_level=impact_level,
            service_rows=service_rows,
            monte_carlo=monte_carlo,
        )

    def _run_monte_carlo(
        self,
        base_cost: float,
        base_outage: float,
        service_rows: List[ServiceImpactRow],
        iterations: int = 1000,
        seed: int = 42,
    ) -> MonteCarloSummary:
        rng = random.Random(seed)
        if base_cost <= 0:
            return MonteCarloSummary(
                iterations=iterations,
                mean_cost_eur=0.0,
                p90_cost_eur=0.0,
                max_cost_eur=0.0,
                rto_breach_probability_pct=0.0,
                histogram_bins=[{"range": "0 €", "count": iterations}],
            )

        samples: List[float] = []
        breaches = 0
        impacted_svcs = [s for s in service_rows if s.status != "operational"]
        for _ in range(iterations):
            detect_var = rng.uniform(0.65, 1.45)
            rec_var = rng.uniform(0.70, 1.55)
            sample_cost = base_cost * (0.3 * detect_var + 0.7 * rec_var)
            samples.append(sample_cost)
            if any((s.downtime_hours * rec_var) > s.rto_hours for s in impacted_svcs):
                breaches += 1

        samples.sort()
        mean_val = round(sum(samples) / iterations, 2)
        p90_val = round(samples[int(iterations * 0.90)], 2)
        max_val = round(samples[-1], 2)
        min_val = round(samples[0], 2)

        num_bins = 10
        span = max(1.0, max_val - min_val)
        bins = [0] * num_bins
        for v in samples:
            idx = min(num_bins - 1, int(((v - min_val) / span) * num_bins))
            bins[idx] += 1

        histogram = []
        for i, c in enumerate(bins):
            lo = round(min_val + (span / num_bins) * i)
            hi = round(min_val + (span / num_bins) * (i + 1))
            histogram.append({"range": f"{lo:,}–{hi:,} €".replace(",", "."), "count": c})

        return MonteCarloSummary(
            iterations=iterations,
            mean_cost_eur=mean_val,
            p90_cost_eur=p90_val,
            max_cost_eur=max_val,
            rto_breach_probability_pct=round((breaches / iterations) * 100.0, 1),
            histogram_bins=histogram,
        )
