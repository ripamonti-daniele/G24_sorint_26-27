export type DeviceCategory =
  | 'network'
  | 'endpoint'
  | 'server'
  | 'virtualization_cloud'
  | 'storage_backup'
  | 'external';

export type DeviceStatus =
  | 'healthy'
  | 'exposed'
  | 'degraded'
  | 'compromised'
  | 'encrypted'
  | 'down'
  | 'isolated';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export interface FirewallRule {
  id: string;
  priority: number;
  action: 'allow' | 'deny';
  src_cidr: string;
  dst_cidr: string;
  protocol: string;
  port: string;
  src_tenant?: string | null;
  dst_tenant?: string | null;
  enabled: boolean;
  description: string;
}

export interface RouteEntry {
  destination: string;
  next_hop: string;
  interface: string;
  metric: number;
}

export interface NetworkInterface {
  name: string;
  ip?: string | null;
  subnet_mask: string;
  cidr?: string | null;
  vlan_id: number;
  mode: string;
  allowed_vlans: number[];
  mac: string;
  up: boolean;
}

export interface ServiceEntry {
  name: string;
  port: number;
  protocol: string;
  version: string;
  running: boolean;
  vulnerable: boolean;
  cve?: string | null;
}

export interface UserAccount {
  username: string;
  role: string;
  mfa_enabled: boolean;
  privileged: boolean;
  password_strength: string;
  disabled: boolean;
  compromised: boolean;
  kerberoastable: boolean;
  asrep_roastable: boolean;
}

export interface Vulnerability {
  id: string;
  name: string;
  cve?: string | null;
  severity: Severity;
  service?: string | null;
  port?: number | null;
  patched: boolean;
  description: string;
}

export interface DeviceProtections {
  edr: boolean;
  antivirus: boolean;
  patched: boolean;
  mfa: boolean;
  firewall_enabled: boolean;
  ids_enabled: boolean;
  ips_enabled: boolean;
  waf_enabled: boolean;
  backup_enabled: boolean;
  immutable_backup: boolean;
  pam_enforced: boolean;
  zero_trust_agent: boolean;
  nac_compliant: boolean;
  dns_security: boolean;
}

export interface Device {
  id: string;
  name: string;
  device_type: string;
  category: DeviceCategory;
  zone: string;
  tenant_id: string;
  os: string;
  ip?: string | null;
  subnet: string;
  gateway?: string | null;
  dns_server?: string | null;
  dhcp_enabled: boolean;
  vlan_id: number;
  interfaces: NetworkInterface[];
  routes: RouteEntry[];
  firewall_rules: FirewallRule[];
  allowed_vlans: number[];
  services: ServiceEntry[];
  users: UserAccount[];
  vulnerabilities: Vulnerability[];
  protections: DeviceProtections;
  hosted_on?: string | null;
  depends_on: string[];
  data_records: number;
  recovery_hours: number;
  availability: number;
  latency_ms: number;
  cpu_load: number;
  status: DeviceStatus;
  compromised_via?: string | null;
  x: number;
  y: number;
}

export interface NetworkLink {
  id: string;
  source: string;
  target: string;
  link_type: string;
  bandwidth_mbps: number;
  vlan_ids: number[];
  active: boolean;
  encrypted: boolean;
}

export interface VlanConfig {
  vlan_id: number;
  name: string;
  subnet: string;
  gateway: string;
  zone: string;
  tenant_id: string;
  isolated: boolean;
}

export interface BusinessService {
  id: string;
  name: string;
  tenant_id: string;
  required_devices: string[];
  hourly_cost_eur: number;
  rto_hours: number;
  criticality: Severity;
}

export interface DefenseControl {
  id: string;
  name: string;
  category: string;
  enabled: boolean;
  level: number;
  description: string;
  mitigates_categories: string[];
  mttd_reduction_pct: number;
  mttr_reduction_pct: number;
  monthly_cost_eur: number;
}

export interface Topology {
  id: string;
  name: string;
  description: string;
  is_preset: boolean;
  tenants: string[];
  vlans: VlanConfig[];
  devices: Device[];
  links: NetworkLink[];
  business_services: BusinessService[];
  defenses: DefenseControl[];
  created_at?: string;
  updated_at?: string;
}

export interface TopologySummary {
  id: string;
  name: string;
  description: string;
  is_preset: boolean;
  updated_at: string;
}

export interface DeviceTemplate {
  type: string;
  label: string;
  category: DeviceCategory;
  os: string;
  icon: string;
  default_ports: { name: string; port: number; protocol: string }[];
  recovery_hours: number;
}

export interface ReachabilityResult {
  reachable: boolean;
  source_id: string;
  target_id: string;
  port?: number | null;
  protocol: string;
  path: string[];
  hops: number;
  blocked_by?: string | null;
  reason: string;
  crossed_tenants: boolean;
  crossed_vlans: number[];
}

export interface AttackPhase {
  step: number;
  name: string;
  tactic: string;
  mitre_id: string;
  description: string;
}

export interface AttackDefinition {
  id: string;
  name: string;
  category: string;
  difficulty: string;
  description: string;
  target_types: string[];
  entry_point_types: string[];
  prerequisites: string[];
  required_conditions: string[];
  required_ports: number[];
  required_protocol: string;
  requires_network_path: boolean;
  requires_same_l2: boolean;
  requires_vuln_keyword?: string | null;
  requires_ad: boolean;
  phases: AttackPhase[];
  propagation_mode: string;
  impact_type: string;
  base_impact_score: number;
  iocs: string[];
  mitre_techniques: string[];
  countermeasures: string[];
  detection_sources: string[];
  blocked_by_defenses: string[];
}

export interface AttackChainStep {
  step_order: number;
  attack_id: string;
  source_device_id?: string | null;
  target_device_id?: string | null;
  objective: string;
}

export interface AttackChain {
  id: string;
  name: string;
  description: string;
  difficulty: string;
  steps: AttackChainStep[];
}

export interface SimulationEvent {
  id: string;
  tick: number;
  timestamp: string;
  event_type: string;
  severity: Severity;
  source_device_id?: string | null;
  target_device_id?: string | null;
  attack_id?: string | null;
  mitre_id?: string | null;
  message: string;
  details: Record<string, unknown>;
}

export interface SocAlert {
  id: string;
  tick: number;
  timestamp: string;
  source_tool: string;
  severity: Severity;
  title: string;
  description: string;
  device_id?: string | null;
  source_ip?: string | null;
  target_ip?: string | null;
  mitre_id?: string | null;
  iocs: string[];
  status: string;
  triage_status?: 'open' | 'investigating' | 'dismissed_fp' | 'escalated_tp' | 'contained' | string;
  is_false_positive?: boolean | null;
  is_detection?: boolean;
  evidence_hints?: Record<string, unknown>;
  triaged_by?: string | null;
  triage_note?: string | null;
  incident_id?: string | null;
}

export interface CollateralEvent {
  id: string;
  tick: number;
  timestamp: string;
  action_type: string;
  target_id: string;
  target_name: string;
  was_healthy: boolean;
  affected_device_ids: string[];
  affected_tenants: string[];
  summary: string;
  reverted: boolean;
}

export interface TenantSlaStatus {
  sla_ok: boolean;
  availability_pct: number;
  unavailable_services: number;
  degraded_services: number;
  rto_breached: boolean;
  collateral_affected: boolean;
}

export interface ClassroomScorecard {
  score: number;
  grade: string;
  mttd_ticks?: number | null;
  mttr_ticks?: number | null;
  mttd_hours: number;
  mttr_hours: number;
  true_positives_total: number;
  false_positives_total: number;
  tp_escalated_or_contained: number;
  fp_dismissed_correctly: number;
  fp_contained_erroneously: number;
  tp_dismissed_missed: number;
  compromised_isolated_count: number;
  healthy_isolated_collateral_count: number;
  collateral_downtime_cost_eur: number;
  tenant_sla_summary: Record<string, TenantSlaStatus>;
  summary: string;
  timeline_highlights: string[];
}

export interface ClassroomStatus {
  role: 'solo' | 'instructor' | 'trainee';
  room_code?: string | null;
  instructor_name?: string;
  blind_active: boolean;
  revealed: boolean;
  participants_count: number;
  trainees: { display_name: string; joined_at: string }[];
  noise_level?: 'off' | 'low' | 'medium' | 'high' | null;
  scorecard?: ClassroomScorecard | null;
  revealed_truth?: {
    attack_id?: string | null;
    chain_id?: string | null;
    scenario_name?: string | null;
    noise_level?: string | null;
  } | null;
}

export interface TriageLogEntry {
  tick: number;
  timestamp: string;
  actor: string;
  action: string;
  target_id: string;
  device_id?: string | null;
  was_healthy?: boolean;
  was_fp?: boolean;
  note?: string | null;
}

export interface SocIncident {
  id: string;
  title: string;
  severity: Severity;
  status: string;
  created_at: string;
  affected_devices: string[];
  alert_ids: string[];
  actions_taken: string[];
  mitre_techniques: string[];
}

export interface SystemLog {
  timestamp: string;
  tick: number;
  tool: string;
  severity: Severity;
  src_ip: string;
  dst_ip: string;
  msg: string;
}

export interface ServiceImpactRow {
  service_id: string;
  service_name: string;
  tenant_id: string;
  status: 'operational' | 'degraded' | 'unavailable';
  downtime_hours: number;
  rto_hours: number;
  rto_breached: boolean;
  estimated_cost_eur: number;
  impacted_dependencies: string[];
  impact_source?: 'healthy' | 'attack' | 'collateral' | 'mixed';
}

export interface MonteCarloSummary {
  iterations: number;
  mean_cost_eur: number;
  p90_cost_eur: number;
  max_cost_eur: number;
  rto_breach_probability_pct: number;
  histogram_bins: { range: string; count: number }[];
}

export interface RiskAnalysisReport {
  simulation_id: string;
  compromised_devices: number;
  degraded_or_down_devices: number;
  impacted_servers: number;
  unavailable_services: number;
  total_services: number;
  affected_data_records: number;
  mttd_hours: number;
  mttr_hours: number;
  outage_duration_hours: number;
  estimated_cost_eur: number;
  collateral_downtime_cost_eur?: number;
  collateral_events?: CollateralEvent[];
  tenant_sla_status?: Record<string, TenantSlaStatus>;
  defense_effectiveness_pct: number;
  business_impact_level: string;
  service_rows: ServiceImpactRow[];
  monte_carlo: MonteCarloSummary;
}

export interface ComparisonResult {
  attack_id: string;
  config_a_name: string;
  config_b_name: string;
  config_a_report: RiskAnalysisReport;
  config_b_report: RiskAnalysisReport;
  devices_saved: number;
  cost_saved_eur: number;
  mttd_improvement_hours: number;
  mttr_improvement_hours: number;
}

export interface SimulationState {
  simulation_id: string;
  state_epoch?: number;
  status: 'idle' | 'running' | 'paused' | 'completed' | 'stopped';
  tick: number;
  speed: number;
  pending_steps: number;
  current_attack_id?: string | null;
  current_chain_id?: string | null;
  noise_level?: string | null;
  topology: Topology;
  events: SimulationEvent[];
  alerts: SocAlert[];
  incidents: SocIncident[];
  system_logs: SystemLog[];
  triage_log?: TriageLogEntry[];
  active_edges: { source: string; target: string; blocked: string }[];
  risk_report: RiskAnalysisReport;
  classroom?: ClassroomStatus;
}

export interface DashboardSummary {
  topology_id: string;
  topology_name: string;
  tenants: string[];
  total_devices: number;
  active_servers: number;
  total_servers: number;
  network_segments: number;
  active_links: number;
  total_links: number;
  enabled_defenses: number;
  total_defenses: number;
  defense_posture_pct: number;
  mttd_hours: number;
  mttr_factor: number;
  simulated_vulnerabilities: number;
  available_attacks: number;
  available_chains: number;
  compromised_devices: number;
  isolated_devices: number;
  open_alerts_count: number;
  open_incidents_count: number;
  recent_alerts: SocAlert[];
  recent_simulations: {
    id: string;
    topology_id: string;
    scenario_name: string;
    compromised_devices: number;
    unavailable_services: number;
    estimated_cost_eur: number;
    created_at: string;
  }[];
  risk_report: RiskAnalysisReport;
  simulation_status: string;
  simulation_tick: number;
}

export interface AcademyModule {
  id: string;
  order: number;
  title: string;
  level: string;
  summary: string;
  theory: string;
  deep_dive: string;
  example: string;
  schematic: string;
  glossary: { term: string; def: string }[];
  linked_attacks: string[];
}

export interface InvestigationDrill {
  id: string;
  title: string;
  origin_note: string;
  company: string;
  intro: string;
  sources: Record<string, string>;
  phases: {
    step: number;
    title: string;
    text: string;
    decision: {
      question: string;
      options: {
        text: string;
        risk_delta: number;
        trust_delta: number;
        outcome?: string;
        feedback: string;
      }[];
    } | null;
  }[];
  clues: {
    id: string;
    phase: number;
    source: string;
    text: string;
    is_real: boolean;
    why: string;
  }[];
}

export interface QuizQuestion {
  id: string;
  level: string;
  type: string;
  module_id: string;
  question: string;
  options: string[];
}

export interface QuizGradeResult {
  saved?: boolean;
  timestamp?: string;
  level: string;
  total_questions: number;
  correct_count: number;
  wrong_count: number;
  score_pct: number;
  passed: boolean;
  results: {
    question_id: string;
    question: string;
    level: string;
    selected_index: number;
    selected_text: string;
    correct_index: number;
    correct_text: string;
    is_correct: boolean;
    explanation: string;
  }[];
}

export interface QuizProgressEntry {
  id: number;
  user_id: string;
  level: string;
  score_pct: number;
  correct_count: number;
  total_questions: number;
  passed: boolean;
  created_at: string;
}

export type UiMode = 'guided' | 'expert';

export type ActiveTab =
  | 'dashboard'
  | 'network-lab'
  | 'simulator'
  | 'soc'
  | 'academy'
  | 'risk'
  | 'tutorial';

export interface AuthUser {
  id: string;
  username: string;
  email: string;
  full_name: string;
  role: string;
  created_at?: string;
}

export interface AuthResponse {
  ok: boolean;
  token: string;
  user: AuthUser;
  has_synced_workspace?: boolean;
  last_synced_at?: string | null;
}

export interface SyncStatusResponse {
  user: AuthUser;
  has_workspace: boolean;
  active_tab: ActiveTab;
  active_topology_id: string;
  last_synced_at: string | null;
  counts: {
    topologies: number;
    custom_chains: number;
    simulation_runs: number;
    quiz_attempts: number;
  };
}
