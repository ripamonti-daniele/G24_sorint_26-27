import type {
  AcademyModule,
  AttackChain,
  AttackDefinition,
  AuthResponse,
  AuthUser,
  ClassroomScorecard,
  ClassroomStatus,
  CollateralEvent,
  ComparisonResult,
  DashboardSummary,
  DeviceTemplate,
  InvestigationDrill,
  QuizGradeResult,
  QuizProgressEntry,
  QuizQuestion,
  ReachabilityResult,
  SimulationState,
  SocAlert,
  SyncStatusResponse,
  Topology,
  TopologySummary,
} from '../types/cyber';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

const API_BASE = import.meta.env.VITE_API_URL || '';
const TOKEN_STORAGE_KEY = 'ecr_auth_token';
const SESSION_STORAGE_KEY = 'ecr_session_id';
const INSTRUCTOR_KEY_STORAGE = 'ecr_instructor_key';

export function getOrCreateSessionId(): string {
  try {
    let sid = localStorage.getItem(SESSION_STORAGE_KEY);
    if (!sid || !/^[a-zA-Z0-9_-]{8,64}$/.test(sid)) {
      const rand =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID().replace(/-/g, '')
          : `${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
      sid = `s_${rand}`.slice(0, 48);
      localStorage.setItem(SESSION_STORAGE_KEY, sid);
    }
    return sid;
  } catch {
    return `s_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  }
}

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) localStorage.setItem(TOKEN_STORAGE_KEY, token);
    else localStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // ignore storage restrictions
  }
}

export function getStoredInstructorKey(): string | null {
  try {
    return sessionStorage.getItem(INSTRUCTOR_KEY_STORAGE);
  } catch {
    return null;
  }
}

export function setStoredInstructorKey(key: string | null): void {
  try {
    if (key) sessionStorage.setItem(INSTRUCTOR_KEY_STORAGE, key);
    else sessionStorage.removeItem(INSTRUCTOR_KEY_STORAGE);
  } catch {
    // ignore storage restrictions
  }
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const token = getStoredToken();
  const sessionId = getOrCreateSessionId();
  const instructorKey = getStoredInstructorKey();
  const authHeader: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
  const instHeader: Record<string, string> = instructorKey ? { 'X-Instructor-Key': instructorKey } : {};
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      'X-Session-Id': sessionId,
      ...authHeader,
      ...instHeader,
      ...(options?.headers || {}),
    },
    ...options,
  });
  if (!res.ok) {
    let detail = `Errore HTTP ${res.status}`;
    try {
      const data = await res.json();
      detail = data.detail || data.message || detail;
    } catch {
      // ignore
    }
    throw new ApiError(detail, res.status);
  }
  return res.json() as Promise<T>;
}

export const api = {
  // Auth & Cloud Sync
  authRegister: (payload: {
    username: string;
    email: string;
    password: string;
    full_name?: string;
    role?: string;
  }) =>
    request<AuthResponse>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  authLogin: (payload: { identifier: string; password: string }) =>
    request<AuthResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  authLogout: () => request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),
  authMe: () => request<{ user: AuthUser }>('/api/auth/me'),
  getSyncState: () => request<SyncStatusResponse>('/api/sync/state'),
  putSyncState: (payload: { active_tab: string; topology?: Topology }) =>
    request<{ ok: boolean; updated_at: string; active_tab: string; active_topology_id: string }>(
      '/api/sync/state',
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      }
    ),
  restoreSyncState: () =>
    request<{
      restored: boolean;
      active_tab: string;
      last_synced_at: string | null;
      state: SimulationState;
    }>('/api/sync/restore', { method: 'POST' }),

  getDashboard: () => request<DashboardSummary>('/api/dashboard/summary'),
  getState: () => request<SimulationState>('/api/simulation/state'),

  // Catalogs
  getDeviceCatalog: () =>
    request<{ devices: DeviceTemplate[]; count: number }>('/api/catalog/devices'),
  getAttacks: (params?: { category?: string; difficulty?: string; search?: string }) => {
    const qs = new URLSearchParams();
    if (params?.category) qs.set('category', params.category);
    if (params?.difficulty) qs.set('difficulty', params.difficulty);
    if (params?.search) qs.set('search', params.search);
    return request<{ attacks: AttackDefinition[]; count: number; categories: string[] }>(
      `/api/catalog/attacks${qs.toString() ? `?${qs.toString()}` : ''}`
    );
  },
  getChains: () =>
    request<{ prebuilt: AttackChain[]; custom: AttackChain[]; all: AttackChain[] }>(
      '/api/catalog/chains'
    ),
  saveChain: (chain: AttackChain) =>
    request<{ ok: boolean; chain: AttackChain }>('/api/catalog/chains', {
      method: 'POST',
      body: JSON.stringify(chain),
    }),
  deleteChain: (chainId: string) =>
    request<{ ok: boolean }>(`/api/catalog/chains/${chainId}`, { method: 'DELETE' }),

  // Topologies & Network Lab
  getTopologies: () =>
    request<{ topologies: TopologySummary[]; active_id: string }>('/api/topologies'),
  saveTopology: (topology: Topology, activate = true) =>
    request<{ ok: boolean; topology: Topology }>(`/api/topologies?activate=${activate}`, {
      method: 'POST',
      body: JSON.stringify(topology),
    }),
  updateActiveTopology: (topology: Topology) =>
    request<{ ok: boolean; topology: Topology; state?: SimulationState }>('/api/topologies/active', {
      method: 'PUT',
      body: JSON.stringify(topology),
    }),
  loadTopology: (topologyId: string) =>
    request<{ ok: boolean; topology: Topology; state: SimulationState }>(
      `/api/topologies/load/${topologyId}`,
      { method: 'POST' }
    ),
  loadPreset: (preset: 'default' | 'protected') =>
    request<{ ok: boolean; topology: Topology; state: SimulationState }>(
      `/api/topologies/preset/${preset}`,
      { method: 'POST' }
    ),
  duplicateTopology: (topologyId: string, name?: string) =>
    request<{ ok: boolean; topology: Topology }>(`/api/topologies/${topologyId}/duplicate`, {
      method: 'POST',
      body: JSON.stringify({ name }),
    }),
  deleteTopology: (topologyId: string) =>
    request<{ ok: boolean }>(`/api/topologies/${topologyId}`, { method: 'DELETE' }),
  testReachability: (payload: {
    source_id: string;
    target_id: string;
    port?: number | null;
    protocol?: string;
    require_same_l2?: boolean;
  }) =>
    request<ReachabilityResult>('/api/network/reachability', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Simulation
  startAttack: (payload: {
    attack_id: string;
    source_device_id: string;
    target_device_id: string;
    mode: 'run' | 'step' | 'stream';
    reset_first?: boolean;
    speed?: number;
  }) =>
    request<SimulationState>('/api/simulation/start-attack', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  startChain: (payload: {
    chain_id?: string;
    custom_chain?: AttackChain;
    mode: 'run' | 'step' | 'stream';
    reset_first?: boolean;
    speed?: number;
  }) =>
    request<SimulationState>('/api/simulation/start-chain', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  stepSimulation: () => request<SimulationState>('/api/simulation/step', { method: 'POST' }),
  playSimulation: () => request<SimulationState>('/api/simulation/play', { method: 'POST' }),
  pauseSimulation: () => request<SimulationState>('/api/simulation/pause', { method: 'POST' }),
  resumeSimulation: () => request<SimulationState>('/api/simulation/resume', { method: 'POST' }),
  stopSimulation: () => request<SimulationState>('/api/simulation/stop', { method: 'POST' }),
  resetSimulation: () => request<SimulationState>('/api/simulation/reset', { method: 'POST' }),
  setSpeed: (speed: number) =>
    request<{ ok: boolean; speed: number }>('/api/simulation/speed', {
      method: 'PUT',
      body: JSON.stringify({ speed }),
    }),

  // Defenses & Comparator
  updateDefense: (defenseId: string, payload: { enabled?: boolean; level?: number }) =>
    request<{ ok: boolean }>(`/api/defenses/${defenseId}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  applyDefensePreset: (mode: 'unprotected' | 'hardened') =>
    request<{ ok: boolean }>('/api/defenses/apply-preset', {
      method: 'POST',
      body: JSON.stringify({ mode }),
    }),
  compareConfigs: (payload: {
    attack_id: string;
    source_device_id: string;
    target_device_id: string;
    config_a_defenses?: string[];
    config_b_defenses?: string[];
  }) =>
    request<ComparisonResult>('/api/simulation/compare', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // SOC
  openIncident: (payload: { title: string; alert_ids: string[]; severity: string }) =>
    request<{ ok: boolean }>('/api/soc/incidents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateAlertStatus: (alertId: string, status: string) =>
    request<{ ok: boolean }>(`/api/soc/alerts/${alertId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  updateIncidentStatus: (incidentId: string, status: string, note?: string) =>
    request<{ ok: boolean }>(`/api/soc/incidents/${incidentId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status, note }),
    }),
  socIsolate: (device_id: string) =>
    request<{ ok: boolean; message: string; collateral_damage?: CollateralEvent | null; state?: SimulationState }>(
      '/api/soc/actions/isolate',
      {
        method: 'POST',
        body: JSON.stringify({ device_id }),
      }
    ),
  socUnisolate: (device_id: string) =>
    request<{ ok: boolean; message: string; state?: SimulationState }>('/api/soc/unisolate', {
      method: 'POST',
      body: JSON.stringify({ device_id }),
    }),
  socBlock: (payload: {
    firewall_id?: string;
    src_cidr: string;
    dst_cidr?: string;
    port?: string;
  }) =>
    request<{ ok: boolean; message: string; collateral_damage?: CollateralEvent | null; state?: SimulationState }>(
      '/api/soc/actions/block',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),
  socUnblock: (rule_id: string, firewall_id?: string) =>
    request<{ ok: boolean; message: string; state?: SimulationState }>('/api/soc/unblock-ngfw', {
      method: 'POST',
      body: JSON.stringify({ rule_id, firewall_id }),
    }),
  socDisableAccount: (device_id: string, username: string) =>
    request<{ ok: boolean; message: string; collateral_damage?: CollateralEvent | null; state?: SimulationState }>(
      '/api/soc/actions/disable-account',
      {
        method: 'POST',
        body: JSON.stringify({ device_id, username }),
      }
    ),
  socEnableAccount: (device_id: string, username: string) =>
    request<{ ok: boolean; message: string; state?: SimulationState }>('/api/soc/enable-account', {
      method: 'POST',
      body: JSON.stringify({ device_id, username }),
    }),
  configureNoise: (noise_level: 'off' | 'low' | 'medium' | 'high', seed?: number | null) =>
    request<{ ok: boolean; noise_level: string; generated_count: number; state: SimulationState }>(
      '/api/soc/noise',
      {
        method: 'POST',
        body: JSON.stringify({ noise_level, seed: seed ?? null }),
      }
    ),
  triageAlert: (alertId: string, action: 'investigating' | 'dismissed_fp' | 'escalated_tp', note?: string) =>
    request<{ ok: boolean; alert: SocAlert }>(`/api/soc/alerts/${alertId}/triage`, {
      method: 'POST',
      body: JSON.stringify({ action, note }),
    }),
  socScan: (target_device_id?: string | null) =>
    request<{ ok: boolean; count: number; message: string; findings: unknown[]; state?: SimulationState }>(
      '/api/soc/actions/scan',
      {
        method: 'POST',
        body: JSON.stringify({ target_device_id: target_device_id || null }),
      }
    ),
  socSoarContain: () =>
    request<{ ok: boolean; message: string; state?: SimulationState }>('/api/soc/actions/soar-contain', {
      method: 'POST',
    }),
  socRestore: (device_id: string) =>
    request<{ ok: boolean; message: string; state?: SimulationState }>('/api/soc/actions/restore', {
      method: 'POST',
      body: JSON.stringify({ device_id }),
    }),

  // Classroom / Blind SOC
  createClassroom: (display_name = 'Instructor') =>
    request<{
      ok: boolean;
      room_code: string;
      instructor_key: string;
      role: 'instructor';
      blind_active: boolean;
      revealed: boolean;
      state: SimulationState;
    }>('/api/classroom/create', {
      method: 'POST',
      body: JSON.stringify({ display_name }),
    }),
  joinClassroom: (room_code: string, display_name = 'SOC Analyst') =>
    request<{
      ok: boolean;
      room_code: string;
      role: 'instructor' | 'trainee';
      blind_active: boolean;
      revealed: boolean;
      state: SimulationState;
    }>('/api/classroom/join', {
      method: 'POST',
      body: JSON.stringify({ room_code, display_name }),
    }),
  leaveClassroom: () =>
    request<{ ok: boolean; role: 'solo'; state: SimulationState }>('/api/classroom/leave', {
      method: 'POST',
    }),
  revealClassroom: (room_code?: string) =>
    request<{
      ok: boolean;
      room_code: string;
      revealed: boolean;
      scorecard: ClassroomScorecard;
      state: SimulationState;
    }>('/api/classroom/reveal', {
      method: 'POST',
      body: JSON.stringify({ room_code }),
    }),
  getClassroomStatus: () => request<ClassroomStatus>('/api/classroom/status'),

  // Export Incident / Debriefing Report
  exportSimulationReport: async (format: 'json' | 'md') => {
    const token = getStoredToken();
    const sessionId = getOrCreateSessionId();
    const res = await fetch(`${API_BASE}/api/simulation/report/export?format=${format}`, {
      headers: {
        'X-Session-Id': sessionId,
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    });
    if (!res.ok) {
      let detail = `Errore export HTTP ${res.status}`;
      try {
        const d = await res.json();
        detail = d.detail || detail;
      } catch {
        // ignore
      }
      throw new ApiError(detail, res.status);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `incident-report.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  // Academy
  getAcademyModules: () =>
    request<{ modules: AcademyModule[]; count: number }>('/api/academy/modules'),
  getAcademyDrill: () => request<InvestigationDrill>('/api/academy/drill'),
  getQuizQuestions: (level?: string) =>
    request<{ questions: QuizQuestion[]; count: number }>(
      `/api/academy/quiz${level && level !== 'Tutti' ? `?level=${encodeURIComponent(level)}` : ''}`
    ),
  submitQuiz: (payload: { user_id: string; level: string; answers: Record<string, number> }) =>
    request<QuizGradeResult>('/api/academy/quiz/submit', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getQuizProgress: (userId = 'analyst-default') =>
    request<{ history: QuizProgressEntry[] }>(
      `/api/academy/quiz/progress?user_id=${encodeURIComponent(userId)}`
    ),

  // Single-use WebSocket ticket (eliminates JWT / session secrets from WS URLs)
  getWsTicket: () =>
    request<{ ticket: string; expires_in: number }>('/api/ws/ticket', {
      method: 'POST',
    }),
};

export function createSimulationSocket(
  ticket: string,
  onState: (state: SimulationState) => void,
  onStatusChange: (connected: boolean) => void
): WebSocket {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const baseHost = import.meta.env.VITE_WS_URL
    ? import.meta.env.VITE_WS_URL
    : `${proto}//${window.location.host}`;
  const ws = new WebSocket(`${baseHost}/ws/simulation/active?ticket=${encodeURIComponent(ticket)}`);

  ws.onopen = () => onStatusChange(true);
  ws.onclose = () => onStatusChange(false);
  ws.onerror = () => onStatusChange(false);
  ws.onmessage = (ev) => {
    try {
      const parsed = JSON.parse(ev.data);
      if (parsed.type === 'simulation_state' && parsed.data) {
        const nextState = parsed.data as SimulationState;
        if (parsed.state_epoch !== undefined && nextState.state_epoch === undefined) {
          nextState.state_epoch = Number(parsed.state_epoch);
        }
        onState(nextState);
      }
    } catch {
      // ignore malformed messages
    }
  };
  return ws;
}
