"""
Enterprise Cyber Range - Core Domain Models (Pydantic v2)
Defines devices, network interfaces, routing, firewall rules, VLANs,
defenses, attacks, attack chains, simulation states, SOC alerts/incidents,
risk metrics, and cybersecurity academy modules/quizzes.
"""
from __future__ import annotations
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class DeviceCategory(str, Enum):
    NETWORK = "network"
    ENDPOINT = "endpoint"
    SERVER = "server"
    VIRTUALIZATION_CLOUD = "virtualization_cloud"
    STORAGE_BACKUP = "storage_backup"
    EXTERNAL = "external"


class DeviceStatus(str, Enum):
    HEALTHY = "healthy"
    EXPOSED = "exposed"
    DEGRADED = "degraded"
    COMPROMISED = "compromised"
    ENCRYPTED = "encrypted"
    DOWN = "down"
    ISOLATED = "isolated"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FirewallRule(BaseModel):
    id: str
    priority: int = 100
    action: str = Field(default="allow", pattern="^(allow|deny)$")
    src_cidr: str = "0.0.0.0/0"
    dst_cidr: str = "0.0.0.0/0"
    protocol: str = "ANY"  # TCP, UDP, ICMP, ANY
    port: str = "ANY"      # e.g. "443", "80,443", "ANY"
    src_tenant: Optional[str] = None
    dst_tenant: Optional[str] = None
    enabled: bool = True
    description: str = ""


class RouteEntry(BaseModel):
    destination: str  # CIDR e.g. "10.30.0.0/24" or "0.0.0.0/0"
    next_hop: str     # IP or device_id
    interface: str = "eth0"
    metric: int = 10


class NetworkInterface(BaseModel):
    name: str = "eth0"
    ip: Optional[str] = None
    subnet_mask: str = "255.255.255.0"
    cidr: Optional[str] = None  # e.g. "10.20.0.10/24"
    vlan_id: int = 1
    mode: str = "access"  # access | trunk
    allowed_vlans: List[int] = Field(default_factory=lambda: [1])
    mac: str = "00:50:56:00:00:01"
    up: bool = True


class ServiceEntry(BaseModel):
    name: str
    port: int
    protocol: str = "TCP"
    version: str = "1.0"
    running: bool = True
    vulnerable: bool = False
    cve: Optional[str] = None


class UserAccount(BaseModel):
    username: str
    role: str = "standard"  # standard | local_admin | domain_admin | service_account | cloud_admin
    mfa_enabled: bool = False
    privileged: bool = False
    password_strength: str = "medium"  # weak | medium | strong
    disabled: bool = False
    compromised: bool = False
    kerberoastable: bool = False
    asrep_roastable: bool = False


class Vulnerability(BaseModel):
    id: str
    name: str
    cve: Optional[str] = None
    severity: Severity = Severity.HIGH
    service: Optional[str] = None
    port: Optional[int] = None
    patched: bool = False
    description: str = ""


class DeviceProtections(BaseModel):
    edr: bool = False
    antivirus: bool = False
    patched: bool = True
    mfa: bool = False
    firewall_enabled: bool = True
    ids_enabled: bool = False
    ips_enabled: bool = False
    waf_enabled: bool = False
    backup_enabled: bool = False
    immutable_backup: bool = False
    pam_enforced: bool = False
    zero_trust_agent: bool = False
    nac_compliant: bool = True
    dns_security: bool = False


class Device(BaseModel):
    id: str
    name: str
    device_type: str
    category: DeviceCategory
    zone: str = "Corporate LAN"
    tenant_id: str = "sorint-core"
    os: str = "Linux"
    ip: Optional[str] = None
    subnet: str = "10.20.0.0/24"
    gateway: Optional[str] = None
    dns_server: Optional[str] = None
    dhcp_enabled: bool = False
    vlan_id: int = 20
    interfaces: List[NetworkInterface] = Field(default_factory=list)
    routes: List[RouteEntry] = Field(default_factory=list)
    firewall_rules: List[FirewallRule] = Field(default_factory=list)
    allowed_vlans: List[int] = Field(default_factory=lambda: [10, 20, 30, 40, 50, 60, 70, 80])
    services: List[ServiceEntry] = Field(default_factory=list)
    users: List[UserAccount] = Field(default_factory=list)
    vulnerabilities: List[Vulnerability] = Field(default_factory=list)
    protections: DeviceProtections = Field(default_factory=DeviceProtections)
    hosted_on: Optional[str] = None        # Hypervisor / K8s node parent ID
    depends_on: List[str] = Field(default_factory=list)
    data_records: int = 0
    recovery_hours: float = 4.0
    availability: float = 100.0            # 0-100%
    latency_ms: float = 5.0
    cpu_load: float = 18.0
    status: DeviceStatus = DeviceStatus.HEALTHY
    compromised_via: Optional[str] = None
    x: float = 100.0
    y: float = 100.0


class NetworkLink(BaseModel):
    id: str
    source: str
    target: str
    link_type: str = "ethernet"  # ethernet | trunk | fiber | vpn | wan | cloud | wireless
    bandwidth_mbps: int = 1000
    vlan_ids: List[int] = Field(default_factory=list)
    active: bool = True
    encrypted: bool = True


class VlanConfig(BaseModel):
    vlan_id: int
    name: str
    subnet: str
    gateway: str
    zone: str
    tenant_id: str = "sorint-core"
    isolated: bool = False


class BusinessService(BaseModel):
    id: str
    name: str
    tenant_id: str = "sorint-core"
    required_devices: List[str] = Field(default_factory=list)
    hourly_cost_eur: float = 1200.0
    rto_hours: float = 8.0
    criticality: Severity = Severity.HIGH


class DefenseControl(BaseModel):
    id: str
    name: str
    category: str
    enabled: bool = False
    level: int = Field(default=1, ge=1, le=3)  # 1=Basic, 2=Standard, 3=Enterprise
    description: str = ""
    mitigates_categories: List[str] = Field(default_factory=list)
    mttd_reduction_pct: float = 0.0
    mttr_reduction_pct: float = 0.0
    monthly_cost_eur: float = 500.0


class Topology(BaseModel):
    id: str
    name: str
    description: str = ""
    is_preset: bool = False
    tenants: List[str] = Field(default_factory=lambda: ["sorint-core"])
    vlans: List[VlanConfig] = Field(default_factory=list)
    devices: List[Device] = Field(default_factory=list)
    links: List[NetworkLink] = Field(default_factory=list)
    business_services: List[BusinessService] = Field(default_factory=list)
    defenses: List[DefenseControl] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ReachabilityResult(BaseModel):
    reachable: bool
    source_id: str
    target_id: str
    port: Optional[int] = None
    protocol: str = "TCP"
    path: List[str] = Field(default_factory=list)
    hops: int = 0
    blocked_by: Optional[str] = None
    reason: str = ""
    crossed_tenants: bool = False
    crossed_vlans: List[int] = Field(default_factory=list)


class AttackPhase(BaseModel):
    step: int
    name: str
    tactic: str
    mitre_id: str
    description: str


class AttackDefinition(BaseModel):
    id: str
    name: str
    category: str
    difficulty: str  # Base | Intermedio | Avanzato | Esperto
    description: str
    target_types: List[str]
    entry_point_types: List[str]
    prerequisites: List[str]
    required_conditions: List[str]
    required_ports: List[int] = Field(default_factory=list)
    required_protocol: str = "TCP"
    requires_network_path: bool = True
    requires_same_l2: bool = False
    requires_vuln_keyword: Optional[str] = None
    requires_ad: bool = False
    phases: List[AttackPhase]
    propagation_mode: str = "none"  # none | lateral_smb | worm | credential_pivot | service_cascade | cross_tenant | supply_chain | ddos_flood
    impact_type: str = "compromise"  # compromise | encrypt | availability | exfiltration | identity | persistence | infra_down
    base_impact_score: int = 70
    iocs: List[str]
    mitre_techniques: List[str]
    countermeasures: List[str]
    detection_sources: List[str]
    blocked_by_defenses: List[str]


class AttackChainStep(BaseModel):
    step_order: int
    attack_id: str
    source_device_id: Optional[str] = None
    target_device_id: Optional[str] = None
    objective: str = ""


class AttackChain(BaseModel):
    id: str
    name: str
    description: str
    difficulty: str = "Avanzato"
    steps: List[AttackChainStep]


class SimulationEvent(BaseModel):
    id: str
    tick: int
    timestamp: str
    event_type: str  # attack_start | phase | reachability | blocked | compromised | propagation | service_impact | soc_alert | soc_action | recovery | summary
    severity: Severity
    source_device_id: Optional[str] = None
    target_device_id: Optional[str] = None
    attack_id: Optional[str] = None
    mitre_id: Optional[str] = None
    message: str
    details: Dict[str, Any] = Field(default_factory=dict)


class SocAlert(BaseModel):
    id: str
    tick: int
    timestamp: str
    source_tool: str  # SIEM | EDR | IDS | IPS | Firewall | WAF | NDR | VulnScanner | SOAR
    severity: Severity
    title: str
    description: str
    device_id: Optional[str] = None
    source_ip: Optional[str] = None
    target_ip: Optional[str] = None
    mitre_id: Optional[str] = None
    iocs: List[str] = Field(default_factory=list)
    status: str = "open"  # open | investigating | contained | resolved | false_positive
    triage_status: str = "open"  # open | investigating | dismissed_fp | escalated_tp | contained
    is_false_positive: Optional[bool] = False
    is_detection: bool = True
    evidence_hints: Dict[str, Any] = Field(default_factory=dict)
    triaged_by: Optional[str] = None
    triage_note: Optional[str] = None
    incident_id: Optional[str] = None


class CollateralEvent(BaseModel):
    id: str
    tick: int
    timestamp: str
    action_type: str  # isolate_host | block_ngfw | disable_account
    target_id: str
    target_name: str
    was_healthy: bool
    affected_device_ids: List[str] = Field(default_factory=list)
    affected_tenants: List[str] = Field(default_factory=list)
    summary: str
    reverted: bool = False


class ClassroomScorecard(BaseModel):
    score: float
    grade: str
    mttd_ticks: Optional[float] = None
    mttr_ticks: Optional[float] = None
    mttd_hours: float = 0.0
    mttr_hours: float = 0.0
    true_positives_total: int = 0
    false_positives_total: int = 0
    tp_escalated_or_contained: int = 0
    fp_dismissed_correctly: int = 0
    fp_contained_erroneously: int = 0
    tp_dismissed_missed: int = 0
    compromised_isolated_count: int = 0
    healthy_isolated_collateral_count: int = 0
    collateral_downtime_cost_eur: float = 0.0
    tenant_sla_summary: Dict[str, Any] = Field(default_factory=dict)
    summary: str = ""
    timeline_highlights: List[str] = Field(default_factory=list)


class SocIncident(BaseModel):
    id: str
    title: str
    severity: Severity
    status: str = "open"  # open | investigating | contained | eradicated | recovered
    created_at: str
    affected_devices: List[str] = Field(default_factory=list)
    alert_ids: List[str] = Field(default_factory=list)
    actions_taken: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)


class ServiceImpactRow(BaseModel):
    service_id: str
    service_name: str
    tenant_id: str
    status: str  # operational | degraded | unavailable
    downtime_hours: float
    rto_hours: float
    rto_breached: bool
    estimated_cost_eur: float
    impacted_dependencies: List[str]
    impact_source: str = "healthy"  # healthy | attack | collateral | mixed


class MonteCarloSummary(BaseModel):
    iterations: int
    mean_cost_eur: float
    p90_cost_eur: float
    max_cost_eur: float
    rto_breach_probability_pct: float
    histogram_bins: List[Dict[str, Any]]


class RiskAnalysisReport(BaseModel):
    simulation_id: str
    compromised_devices: int
    degraded_or_down_devices: int
    impacted_servers: int
    unavailable_services: int
    total_services: int
    affected_data_records: int
    mttd_hours: float
    mttr_hours: float
    outage_duration_hours: float
    estimated_cost_eur: float
    collateral_downtime_cost_eur: float = 0.0
    collateral_events: List[CollateralEvent] = Field(default_factory=list)
    tenant_sla_status: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    defense_effectiveness_pct: float
    business_impact_level: str
    service_rows: List[ServiceImpactRow]
    monte_carlo: MonteCarloSummary


class ComparisonResult(BaseModel):
    attack_id: str
    config_a_name: str
    config_b_name: str
    config_a_report: RiskAnalysisReport
    config_b_report: RiskAnalysisReport
    devices_saved: int
    cost_saved_eur: float
    mttd_improvement_hours: float
    mttr_improvement_hours: float
