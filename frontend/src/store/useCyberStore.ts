import { create } from 'zustand';
import {
  api,
  ApiError,
  createSimulationSocket,
  getStoredToken,
  setStoredInstructorKey,
  setStoredToken,
} from '../api/client';
import type {
  ActiveTab,
  AttackChain,
  AttackDefinition,
  AuthUser,
  ClassroomStatus,
  DashboardSummary,
  DeviceTemplate,
  SimulationState,
  Topology,
  TopologySummary,
  UiMode,
} from '../types/cyber';

const UI_MODE_STORAGE_KEY = 'ecr_ui_mode';

function loadInitialUiMode(): UiMode {
  try {
    return localStorage.getItem(UI_MODE_STORAGE_KEY) === 'expert' ? 'expert' : 'guided';
  } catch {
    return 'guided';
  }
}

interface CyberStore {
  uiMode: UiMode;
  setUiMode: (mode: UiMode) => void;
  activeTab: ActiveTab;
  setActiveTab: (tab: ActiveTab) => void;

  // Auth & Cloud Sync
  authChecked: boolean;
  user: AuthUser | null;
  guestMode: boolean;
  syncing: boolean;
  lastSyncedAt: string | null;
  loginUser: (identifier: string, password: string) => Promise<void>;
  registerUser: (payload: {
    username: string;
    email: string;
    password: string;
    full_name?: string;
    role?: string;
  }) => Promise<void>;
  logoutUser: () => Promise<void>;
  enterGuestMode: () => void;
  openAuthScreen: () => void;
  syncNow: (silent?: boolean) => Promise<void>;

  wsConnected: boolean;
  loading: boolean;
  isResetting: boolean;
  stateEpoch: number;
  error: string | null;
  toast: string | null;
  setToast: (msg: string | null) => void;
  setError: (err: string | null) => void;

  simState: SimulationState | null;
  dashboard: DashboardSummary | null;
  deviceCatalog: DeviceTemplate[];
  attacks: AttackDefinition[];
  attackCategories: string[];
  chains: AttackChain[];
  topologies: TopologySummary[];
  preselectedAttackId: string | null;
  setPreselectedAttackId: (id: string | null) => void;

  // Blind SOC Classroom
  classroom: ClassroomStatus | null;
  refreshClassroom: () => Promise<void>;
  createRoom: (displayName?: string) => Promise<{ room_code: string; instructor_key: string }>;
  joinRoom: (roomCode: string, displayName?: string) => Promise<void>;
  leaveRoom: () => Promise<void>;
  revealRoom: () => Promise<void>;

  init: () => Promise<void>;
  refreshDashboard: () => Promise<void>;
  refreshState: () => Promise<void>;
  refreshChains: () => Promise<void>;
  refreshTopologies: () => Promise<void>;

  applySimState: (state: SimulationState, options?: { forceEpoch?: boolean }) => void;
  resetSimulation: () => Promise<void>;
  saveTopologyToLab: (topo: Topology) => Promise<void>;
  loadPreset: (preset: 'default' | 'protected') => Promise<void>;
}

let socketInstance: WebSocket | null = null;
let reconnectTimer: number | null = null;
let wsReconnectAttempt = 0;
let wsConnectEpoch = 0;
let wsConnecting = false;
let dashboardFetchSeq = 0;

async function connectSimulationWs(
  force: boolean,
  onState: (state: SimulationState) => void,
  onStatusChange: (connected: boolean) => void
): Promise<void> {
  if (reconnectTimer !== null) {
    window.clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (force) {
    wsConnectEpoch += 1;
    wsReconnectAttempt = 0;
    wsConnecting = false;
    if (socketInstance) {
      socketInstance.onopen = null;
      socketInstance.onclose = null;
      socketInstance.onerror = null;
      socketInstance.onmessage = null;
      try {
        socketInstance.close();
      } catch {
        // ignore close errors
      }
      socketInstance = null;
    }
  } else {
    if (wsConnecting) return;
    if (socketInstance && socketInstance.readyState <= WebSocket.OPEN) return;
  }

  const myEpoch = wsConnectEpoch;
  wsConnecting = true;
  try {
    const { ticket } = await api.getWsTicket();
    if (myEpoch !== wsConnectEpoch) return;
    const ws = createSimulationSocket(ticket, onState, (connected) => {
      if (myEpoch !== wsConnectEpoch) return;
      onStatusChange(connected);
      if (connected) {
        wsReconnectAttempt = 0;
      } else if (reconnectTimer === null) {
        const delay = Math.min(30000, 1500 * Math.pow(2, wsReconnectAttempt));
        wsReconnectAttempt = Math.min(wsReconnectAttempt + 1, 5);
        reconnectTimer = window.setTimeout(() => {
          reconnectTimer = null;
          void connectSimulationWs(false, onState, onStatusChange);
        }, delay);
      }
    });
    socketInstance = ws;
  } catch (err) {
    if (myEpoch !== wsConnectEpoch) return;
    onStatusChange(false);
    if (err instanceof ApiError && err.status === 401) {
      wsReconnectAttempt = 0;
      return;
    }
    if (reconnectTimer === null) {
      const delay = Math.min(30000, 2000 * Math.pow(2, wsReconnectAttempt));
      wsReconnectAttempt = Math.min(wsReconnectAttempt + 1, 5);
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        void connectSimulationWs(false, onState, onStatusChange);
      }, delay);
    }
  } finally {
    if (myEpoch === wsConnectEpoch) {
      wsConnecting = false;
    }
  }
}

export const useCyberStore = create<CyberStore>((set, get) => ({
  uiMode: loadInitialUiMode(),
  setUiMode: (mode) => {
    set({ uiMode: mode });
    try {
      localStorage.setItem(UI_MODE_STORAGE_KEY, mode);
    } catch {
      // ignore storage errors
    }
  },
  activeTab: 'dashboard',
  setActiveTab: (tab) => {
    set({ activeTab: tab });
    if (get().user) {
      api
        .putSyncState({ active_tab: tab })
        .then((res) => set({ lastSyncedAt: res.updated_at }))
        .catch(() => {});
    }
  },

  authChecked: false,
  user: null,
  guestMode: false,
  syncing: false,
  lastSyncedAt: null,

  wsConnected: false,
  loading: false,
  isResetting: false,
  stateEpoch: 0,
  error: null,
  toast: null,
  setToast: (msg) => set({ toast: msg }),
  setError: (err) => set({ error: err }),

  simState: null,
  dashboard: null,
  deviceCatalog: [],
  attacks: [],
  attackCategories: [],
  chains: [],
  topologies: [],
  preselectedAttackId: null,
  setPreselectedAttackId: (id) => set({ preselectedAttackId: id }),

  classroom: null,

  applySimState: (state, options) => {
    const forceEpoch = Boolean(options?.forceEpoch);
    if (!forceEpoch && get().isResetting) {
      return;
    }
    const curEpoch = get().stateEpoch;
    const incomingEpoch = state.state_epoch ?? 0;
    const curRoom = get().classroom?.room_code ?? null;
    const incRoom = state.classroom?.room_code ?? null;

    if (
      !forceEpoch &&
      curRoom === incRoom &&
      curEpoch > 0 &&
      incomingEpoch > 0 &&
      incomingEpoch < curEpoch
    ) {
      return;
    }

    const prevTab = get().activeTab;
    const cls = state.classroom ?? null;
    const isBlindTrainee = Boolean(cls && cls.role === 'trainee' && !cls.revealed);
    const nextEpoch = incomingEpoch > 0 ? incomingEpoch : curEpoch;
    set({
      simState: state,
      stateEpoch: nextEpoch,
      classroom: cls,
      error: nextEpoch > curEpoch || forceEpoch ? null : get().error,
      ...(isBlindTrainee && prevTab === 'simulator' ? { activeTab: 'soc' } : {}),
    });

    const seq = ++dashboardFetchSeq;
    api
      .getDashboard()
      .then((dash) => {
        if (seq === dashboardFetchSeq) {
          set({ dashboard: dash });
        }
      })
      .catch(() => {});
  },

  resetSimulation: async () => {
    if (get().isResetting) return;
    set({ isResetting: true, error: null });
    try {
      const st = await api.resetSimulation();
      const prevTab = get().activeTab;
      const cls = st.classroom ?? null;
      const isBlindTrainee = Boolean(cls && cls.role === 'trainee' && !cls.revealed);
      const seq = ++dashboardFetchSeq;
      set({
        simState: st,
        stateEpoch: st.state_epoch ?? get().stateEpoch + 1,
        classroom: cls,
        isResetting: false,
        error: null,
        toast: 'Simulazione ripristinata allo stato iniziale pulito',
        ...(isBlindTrainee && prevTab === 'simulator' ? { activeTab: 'soc' } : {}),
      });
      const dash = await api.getDashboard().catch(() => null);
      if (dash && seq === dashboardFetchSeq) {
        set({ dashboard: dash });
      }
    } catch (err) {
      set({
        isResetting: false,
        error: err instanceof Error ? err.message : 'Errore reset simulazione',
      });
    }
  },

  loginUser: async (identifier, password) => {
    set({ loading: true, error: null });
    try {
      const res = await api.authLogin({ identifier, password });
      setStoredToken(res.token);
      set({ user: res.user, guestMode: false, lastSyncedAt: res.last_synced_at || null });

      const restored = await api.restoreSyncState();
      if (restored.restored && restored.state) {
        get().applySimState(restored.state, { forceEpoch: true });
        set({
          activeTab: (restored.active_tab as ActiveTab) || 'dashboard',
          lastSyncedAt: restored.last_synced_at,
        });
      }
      await Promise.all([
        get().refreshDashboard(),
        get().refreshChains(),
        get().refreshTopologies(),
      ]);
      void connectSimulationWs(
        true,
        (state) => get().applySimState(state),
        (connected) => set({ wsConnected: connected })
      );
      set({
        loading: false,
        toast: `Bentornato ${res.user.full_name}! Dati e topologia sincronizzati dal cloud.`,
      });
    } catch (err) {
      set({ loading: false });
      throw err;
    }
  },

  registerUser: async (payload) => {
    set({ loading: true, error: null });
    try {
      const res = await api.authRegister(payload);
      setStoredToken(res.token);
      set({
        user: res.user,
        guestMode: false,
        lastSyncedAt: new Date().toISOString(),
      });
      await Promise.all([
        get().refreshDashboard(),
        get().refreshChains(),
        get().refreshTopologies(),
      ]);
      void connectSimulationWs(
        true,
        (state) => get().applySimState(state),
        (connected) => set({ wsConnected: connected })
      );
      set({
        loading: false,
        toast: `Account "${res.user.username}" creato e sincronizzato nel database!`,
      });
    } catch (err) {
      set({ loading: false });
      throw err;
    }
  },

  logoutUser: async () => {
    try {
      await api.authLogout();
    } catch {
      // ignore
    }
    setStoredToken(null);
    setStoredInstructorKey(null);
    set({
      user: null,
      guestMode: false,
      classroom: null,
      lastSyncedAt: null,
      toast: 'Disconnesso. Accedi per sincronizzare il tuo workspace.',
    });
    void connectSimulationWs(
      true,
      (state) => get().applySimState(state),
      (connected) => set({ wsConnected: connected })
    );
    await Promise.all([get().refreshState(), get().refreshDashboard(), get().refreshTopologies()]).catch(() => {});
  },

  enterGuestMode: () => {
    set({ guestMode: true });
    void connectSimulationWs(
      false,
      (state) => get().applySimState(state),
      (connected) => set({ wsConnected: connected })
    );
  },

  openAuthScreen: () => {
    set({ guestMode: false });
  },

  syncNow: async (silent = false) => {
    const user = get().user;
    const simState = get().simState;
    if (!user || !simState) return;
    set({ syncing: true });
    try {
      const res = await api.putSyncState({
        active_tab: get().activeTab,
        topology: simState.topology,
      });
      await Promise.all([
        get().refreshDashboard(),
        get().refreshChains(),
        get().refreshTopologies(),
      ]);
      set({
        syncing: false,
        lastSyncedAt: res.updated_at,
        ...(silent ? {} : { toast: 'Workspace sincronizzato su Cloud Database.' }),
      });
    } catch (err) {
      set({
        syncing: false,
        ...(silent ? {} : { error: err instanceof Error ? err.message : 'Errore sincronizzazione' }),
      });
    }
  },

  init: async () => {
    set({ loading: true, error: null });
    try {
      let currentUser: AuthUser | null = null;
      const token = getStoredToken();
      if (token) {
        try {
          const me = await api.authMe();
          currentUser = me.user;
          set({ user: currentUser });
          const restored = await api.restoreSyncState();
          if (restored.restored && restored.state) {
            set({
              simState: restored.state,
              classroom: restored.state.classroom ?? null,
              activeTab: (restored.active_tab as ActiveTab) || 'dashboard',
              lastSyncedAt: restored.last_synced_at,
            });
          }
        } catch {
          setStoredToken(null);
        }
      }

      const [state, dash, devCat, atkCat, chainsRes, toposRes] = await Promise.all([
        api.getState(),
        api.getDashboard(),
        api.getDeviceCatalog(),
        api.getAttacks(),
        api.getChains(),
        api.getTopologies(),
      ]);
      set({
        authChecked: true,
        simState: state,
        stateEpoch: state.state_epoch ?? 1,
        classroom: state.classroom ?? null,
        dashboard: dash,
        deviceCatalog: devCat.devices,
        attacks: atkCat.attacks,
        attackCategories: atkCat.categories,
        chains: chainsRes.all,
        topologies: toposRes.topologies,
        loading: false,
      });
    } catch (err) {
      set({
        authChecked: true,
        loading: false,
        error: err instanceof Error ? err.message : 'Impossibile connettersi al backend API',
      });
    }

    void connectSimulationWs(
      false,
      (state) => get().applySimState(state),
      (connected) => set({ wsConnected: connected })
    );
  },

  refreshDashboard: async () => {
    try {
      const seq = ++dashboardFetchSeq;
      const dash = await api.getDashboard();
      if (seq === dashboardFetchSeq) {
        set({ dashboard: dash });
      }
    } catch {
      // ignore
    }
  },

  refreshState: async () => {
    const state = await api.getState();
    get().applySimState(state, { forceEpoch: true });
  },

  refreshChains: async () => {
    const chainsRes = await api.getChains();
    set({ chains: chainsRes.all });
  },

  refreshTopologies: async () => {
    const res = await api.getTopologies();
    set({ topologies: res.topologies });
  },

  refreshClassroom: async () => {
    try {
      const cls = await api.getClassroomStatus();
      set({ classroom: cls });
    } catch {
      // ignore
    }
  },

  createRoom: async (displayName = 'Instructor') => {
    const res = await api.createClassroom(displayName);
    setStoredInstructorKey(res.instructor_key);
    get().applySimState(res.state, { forceEpoch: true });
    await Promise.all([get().refreshDashboard(), get().refreshTopologies()]);
    set({
      toast: `Stanza Blind SOC ${res.room_code} creata (ruolo Instructor). Condividi il codice con l'aula.`,
    });
    return { room_code: res.room_code, instructor_key: res.instructor_key };
  },

  joinRoom: async (roomCode, displayName = 'SOC Analyst') => {
    const res = await api.joinClassroom(roomCode, displayName);
    setStoredInstructorKey(null);
    get().applySimState(res.state, { forceEpoch: true });
    set({
      activeTab: res.role === 'trainee' && !res.revealed ? 'soc' : get().activeTab,
      toast:
        res.role === 'instructor'
          ? `Riconnesso alla stanza ${res.room_code} come Instructor.`
          : `Entrato nella stanza Blind SOC ${res.room_code} come Trainee. Analizza gli alert nella SOC Console!`,
    });
    await get().refreshDashboard();
  },

  leaveRoom: async () => {
    const res = await api.leaveClassroom();
    setStoredInstructorKey(null);
    get().applySimState(res.state, { forceEpoch: true });
    await Promise.all([get().refreshDashboard(), get().refreshTopologies(), get().refreshChains()]);
    set({ toast: 'Sei uscito dalla stanza aula. Workspace personale ripristinato.' });
  },

  revealRoom: async () => {
    const code = get().classroom?.room_code;
    const res = await api.revealClassroom(code || undefined);
    get().applySimState(res.state, { forceEpoch: true });
    set({
      toast: 'Debriefing sbloccato: truth, falsi positivi e pagella (0-100) ora visibili a tutta l’aula!',
    });
  },

  saveTopologyToLab: async (topo) => {
    const res = await api.updateActiveTopology(topo);
    if (res.state) {
      get().applySimState(res.state, { forceEpoch: true });
    } else {
      const cur = get().simState;
      if (cur) {
        set({ simState: { ...cur, topology: res.topology } });
      }
      await get().refreshDashboard();
    }
    if (get().user) {
      set({ lastSyncedAt: new Date().toISOString() });
    }
  },

  loadPreset: async (preset) => {
    set({ loading: true });
    try {
      const res = await api.loadPreset(preset);
      get().applySimState(res.state, { forceEpoch: true });
      await get().refreshTopologies();
      if (get().user) {
        await get().syncNow(true);
      }
      set({
        loading: false,
        toast:
          preset === 'protected'
            ? 'Topologia Hardened MSP caricata (16 difese attive, tenant isolati)'
            : 'Topologia Lab Baseline caricata',
      });
    } catch (err) {
      set({
        loading: false,
        error: err instanceof Error ? err.message : 'Errore caricamento preset',
      });
    }
  },
}));
