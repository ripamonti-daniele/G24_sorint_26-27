"""
Enterprise Defense Engine (16 Configurable Security Controls)
Evaluates prevention, detection, MTTD/MTTR improvements, and Config A vs Config B deltas.
"""
from __future__ import annotations
from typing import Dict, List, Tuple
from app.models.schemas import AttackDefinition, DefenseControl, Device, Topology


def default_defenses(protected_preset: bool = False) -> List[DefenseControl]:
    """Return all 16 mandatory enterprise defense controls."""
    lvl = 3 if protected_preset else 2
    base_lvl = 3 if protected_preset else 1
    return [
        DefenseControl(id="firewall", name="Enterprise Firewall / NGFW", category="Perimeter", enabled=True, level=2 if protected_preset else 1, description="Filtraggio stateful L3/L4/L7 su perimetro e tra zone di rete.", mitigates_categories=["Network Attacks", "Server & Web Application"], mttd_reduction_pct=5, mttr_reduction_pct=0, monthly_cost_eur=1800),
        DefenseControl(id="ids", name="Intrusion Detection System (IDS)", category="Detection", enabled=True, level=2 if protected_preset else 1, description="Rilevamento passivo di firme di attacco e anomalie di rete.", mitigates_categories=["Network Attacks", "Malware"], mttd_reduction_pct=20, mttr_reduction_pct=5, monthly_cost_eur=900),
        DefenseControl(id="ips", name="Intrusion Prevention System (IPS)", category="Perimeter", enabled=protected_preset, level=lvl, description="Blocco inline di exploit CVE, flood DDoS e traffico malevolo.", mitigates_categories=["Network Attacks", "Server & Web Application", "Malware"], mttd_reduction_pct=15, mttr_reduction_pct=5, monthly_cost_eur=1600),
        DefenseControl(id="edr", name="Endpoint Detection & Response (EDR)", category="Endpoint", enabled=protected_preset, level=lvl, description="Protezione comportamentale su endpoint e server contro malware, ransomware e dump LSASS.", mitigates_categories=["Malware", "Active Directory & Identity"], mttd_reduction_pct=35, mttr_reduction_pct=20, monthly_cost_eur=2400),
        DefenseControl(id="siem", name="SIEM & Log Correlation", category="SOC", enabled=True, level=2 if protected_preset else base_lvl, description="Correlazione centralizzata di eventi AD, firewall, EDR, cloud e Kubernetes.", mitigates_categories=["Active Directory & Identity", "Cloud & Container", "Malware"], mttd_reduction_pct=25, mttr_reduction_pct=15, monthly_cost_eur=3200),
        DefenseControl(id="mfa", name="Multi-Factor Authentication (MFA)", category="Identity", enabled=protected_preset, level=lvl, description="Autenticazione forte resistente a phishing su VPN, AD, Cloud e console critiche.", mitigates_categories=["Active Directory & Identity", "Cloud & Container", "Server & Web Application"], mttd_reduction_pct=5, mttr_reduction_pct=0, monthly_cost_eur=1100),
        DefenseControl(id="network_segmentation", name="Network Segmentation (VLAN / ACL)", category="Network", enabled=protected_preset, level=lvl, description="Isolamento rigoroso inter-VLAN e multi-tenant che limita il movimento laterale.", mitigates_categories=["Malware", "Network Attacks", "Virtualization & Infrastructure", "Cloud & Container"], mttd_reduction_pct=10, mttr_reduction_pct=15, monthly_cost_eur=1500),
        DefenseControl(id="zero_trust", name="Zero Trust Architecture (ZTNA / Microseg)", category="Architecture", enabled=protected_preset, level=lvl, description="Verifica continua di identità e dispositivo, nessun trust implicito nella LAN.", mitigates_categories=["Malware", "Active Directory & Identity", "Cloud & Container"], mttd_reduction_pct=15, mttr_reduction_pct=10, monthly_cost_eur=3500),
        DefenseControl(id="waf", name="Web Application Firewall (WAF)", category="Application", enabled=protected_preset, level=lvl, description="Protegge web app e API da SQLi, RCE, SSRF, XSS e HTTP Flood L7.", mitigates_categories=["Server & Web Application", "Network Attacks"], mttd_reduction_pct=10, mttr_reduction_pct=5, monthly_cost_eur=1400),
        DefenseControl(id="dns_security", name="DNS Security (DNSSEC & Protective DNS)", category="Network", enabled=protected_preset, level=lvl, description="Blocca DNS tunneling, domini C2/DGA, cache poisoning e amplificazione.", mitigates_categories=["Network Attacks", "Malware"], mttd_reduction_pct=10, mttr_reduction_pct=5, monthly_cost_eur=800),
        DefenseControl(id="nac", name="Network Access Control (802.1X NAC)", category="Network", enabled=protected_preset, level=lvl, description="Impedisce connessioni non autorizzate L2, Rogue AP, ARP/DHCP spoofing e VLAN hopping.", mitigates_categories=["Network Attacks"], mttd_reduction_pct=10, mttr_reduction_pct=5, monthly_cost_eur=1200),
        DefenseControl(id="pam", name="Privileged Access Management (PAM)", category="Identity", enabled=protected_preset, level=lvl, description="Accesso Just-in-Time, Tiering AD, vault credenziali e isolamento bastion RMM/Hypervisor.", mitigates_categories=["Active Directory & Identity", "Virtualization & Infrastructure", "Cloud & Container"], mttd_reduction_pct=15, mttr_reduction_pct=10, monthly_cost_eur=2600),
        DefenseControl(id="immutable_backup", name="Immutable Backup (WORM Object Lock)", category="Resilience", enabled=protected_preset, level=lvl, description="Copie di sicurezza immutabili non cancellabili né cifrabili da ransomware o insider.", mitigates_categories=["Malware", "Virtualization & Infrastructure"], mttd_reduction_pct=0, mttr_reduction_pct=45, monthly_cost_eur=1900),
        DefenseControl(id="vuln_management", name="Vulnerability Management (Continuous Scan)", category="Governance", enabled=protected_preset, level=lvl, description="Scansione continua e prioritizzazione CVE su server, container e cloud.", mitigates_categories=["Server & Web Application", "Cloud & Container"], mttd_reduction_pct=10, mttr_reduction_pct=10, monthly_cost_eur=1300),
        DefenseControl(id="patch_management", name="Automated Patch Management", category="Governance", enabled=protected_preset, level=lvl, description="Aggiornamento tempestivo di OS, servizi esposti e hypervisor contro exploit noti.", mitigates_categories=["Server & Web Application", "Malware", "Virtualization & Infrastructure"], mttd_reduction_pct=0, mttr_reduction_pct=10, monthly_cost_eur=1100),
        DefenseControl(id="access_control", name="Strict Access Control (RBAC / Least Privilege)", category="Governance", enabled=protected_preset, level=lvl, description="Controllo rigoroso RBAC su AD, Kubernetes, Cloud IAM e pipeline CI/CD.", mitigates_categories=["Cloud & Container", "Active Directory & Identity", "Server & Web Application"], mttd_reduction_pct=5, mttr_reduction_pct=5, monthly_cost_eur=900),
    ]


class DefenseEngine:
    def __init__(self, topology: Topology):
        self.topology = topology

    def active_defense_map(self) -> Dict[str, DefenseControl]:
        return {d.id: d for d in self.topology.defenses if d.enabled}

    def evaluate_attack_against_target(
        self,
        attack: AttackDefinition,
        target: Device,
    ) -> Tuple[bool, List[str], List[str], str]:
        """
        Deterministically evaluates whether enabled defenses & target protections
        block the attack, and which tools detect it.
        Returns: (blocked: bool, blocking_controls: list[str], detecting_tools: list[str], explanation: str)
        """
        active = self.active_defense_map()
        blocking: List[str] = []
        detecting: List[str] = []

        # Determine active detection sensors
        if "siem" in active:
            detecting.append("SIEM")
        if "ids" in active or target.protections.ids_enabled:
            detecting.append("IDS")
        if "ips" in active or target.protections.ips_enabled:
            detecting.append("IPS")
        if "edr" in active or target.protections.edr:
            detecting.append("EDR")
        if "waf" in active or target.protections.waf_enabled:
            detecting.append("WAF")
        if "firewall" in active:
            detecting.append("Firewall")
        if "vuln_management" in active:
            detecting.append("VulnScanner")
        if "network_segmentation" in active or "siem" in active:
            detecting.append("NDR")

        # Intersect with attack's relevant detection sources (keep at least SIEM/Firewall if active)
        matched_detectors = [t for t in detecting if t in attack.detection_sources]
        if not matched_detectors and detecting:
            matched_detectors = [detecting[0]]

        # Deterministic blocking logic based on real control + device protection alignment
        # 1. Immutable Backup specifically blocks backup destruction / backup encryption
        if attack.id in ("backup_malware", "backup_infra_compromise"):
            if target.device_type == "immutable_backup" or target.protections.immutable_backup or "immutable_backup" in active:
                if target.device_type in ("immutable_backup", "backup_repository", "backup_server"):
                    blocking.append("Immutable Backup (WORM)")

        # 2. EDR blocks Malware / Ransomware / Fileless / Credential Dumping on endpoints & servers
        if "edr" in attack.blocked_by_defenses:
            edr_ctrl = active.get("edr")
            if target.protections.edr or (edr_ctrl and edr_ctrl.level >= 2):
                # Advanced/Esperto attacks require Enterprise EDR (level>=2) or combined control
                if attack.difficulty in ("Base", "Intermedio") or (edr_ctrl and edr_ctrl.level >= 2):
                    blocking.append("EDR")

        # 3. WAF blocks Web Application attacks & App DDoS
        if "waf" in attack.blocked_by_defenses:
            waf_ctrl = active.get("waf")
            if target.protections.waf_enabled or waf_ctrl:
                if attack.category == "Server & Web Application" or attack.id == "ddos_app":
                    blocking.append("WAF")

        # 4. MFA blocks credential/identity spraying, VPN takeover, OAuth/SSO abuse & privileged access
        if "mfa" in attack.blocked_by_defenses:
            if "mfa" in active or target.protections.mfa:
                blocking.append("MFA")

        # 5. PAM blocks Tier-0 AD, Hypervisor, BMC, Storage, and Backup Admin abuse
        if "pam" in attack.blocked_by_defenses:
            pam_ctrl = active.get("pam")
            if target.protections.pam_enforced or (pam_ctrl and pam_ctrl.level >= 2):
                blocking.append("PAM")

        # 6. NAC blocks Layer-2 physical/network spoofing
        if "nac" in attack.blocked_by_defenses and "nac" in active:
            blocking.append("NAC 802.1X")

        # 7. DNS Security blocks DNS tunneling/spoofing/amplification & dependency C2
        if "dns_security" in attack.blocked_by_defenses and ("dns_security" in active or target.protections.dns_security):
            blocking.append("DNS Security")

        # 8. IPS blocks inline network floods & known CVE exploits
        if "ips" in attack.blocked_by_defenses and ("ips" in active or target.protections.ips_enabled):
            if attack.id in ("ddos_volumetric", "ddos_app", "syn_flood", "udp_flood", "dns_amplification", "worm", "vuln_service_exploit", "brute_force", "ip_spoofing", "rce", "polymorphic_malware", "mitm", "llmnr_poisoning", "vlan_hopping", "dns_spoofing"):
                blocking.append("IPS Inline")

        # 9. Patch Management blocks CVE-based & unpatched exploits (if target is also patched)
        if "patch_management" in attack.blocked_by_defenses and "patch_management" in active:
            unpatched_vulns = [v for v in target.vulnerabilities if not v.patched]
            if target.protections.patched or not unpatched_vulns:
                blocking.append("Patch Management")

        # 10. Zero Trust + Access Control block cloud/container/cross-tenant escalation
        if "zero_trust" in attack.blocked_by_defenses and ("zero_trust" in active or target.protections.zero_trust_agent):
            blocking.append("Zero Trust")
        if "access_control" in attack.blocked_by_defenses and "access_control" in active:
            blocking.append("Access Control (RBAC)")

        # 11. Strict Enterprise Firewall (Level 3) enforces anti-spoofing, BGP/NTP filtering & egress lock
        fw_ctrl = active.get("firewall")
        if "firewall" in attack.blocked_by_defenses and fw_ctrl and fw_ctrl.level >= 3:
            if attack.id in ("ip_spoofing", "bgp_hijacking", "ntp_manipulation", "dependency_confusion"):
                blocking.append("Firewall Strict Policy")

        blocked = len(blocking) > 0
        if blocked:
            explanation = f"Attacco '{attack.name}' su {target.name} bloccato da: {', '.join(blocking)}."
        else:
            missing = [d for d in attack.blocked_by_defenses if d not in active]
            explanation = (
                f"Attacco '{attack.name}' riuscito su {target.name}: difese efficaci mancanti o insufficienti "
                f"({', '.join(missing[:3]) if missing else 'configurazione esposta'})."
            )
        return blocked, blocking, matched_detectors, explanation

    def compute_timing_metrics(self) -> Tuple[float, float, float]:
        """
        Compute deterministic MTTD (hours), MTTR multiplier, and overall Defense Posture Score (0-100).
        """
        active = self.active_defense_map()
        mttd = 12.0  # baseline without SIEM/EDR/IDS
        mttd_red = min(0.92, sum(d.mttd_reduction_pct for d in active.values()) / 100.0)
        mttd = max(0.25, round(mttd * (1.0 - mttd_red), 2))

        mttr_red = min(0.70, sum(d.mttr_reduction_pct for d in active.values()) / 100.0)
        mttr_factor = round(1.0 - mttr_red, 2)

        total_possible = max(1, len(self.topology.defenses) * 3)
        current_pts = sum(d.level for d in active.values())
        posture_score = round((current_pts / total_possible) * 100.0, 1)
        return mttd, mttr_factor, posture_score
