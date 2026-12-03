import { create } from 'zustand';
import {
  api,
  createSimulationSocket,
  getStoredToken,
  setStoredToken,
} from '../api/client';
import type {
  ActiveTab,
  AttackChain,
  AttackDefinition,
  AuthUser,
  DashboardSummary,
  DeviceTemplate,
  SimulationState,
  Topology,
  TopologySummary,
} from '../types/cyber';

interface CyberStore {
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

  init: () => Promise<void>;
  refreshDashboard: () => Promise<void>;
  refreshState: () => Promise<void>;
  refreshChains: () => Promise<void>;
  refreshTopologies: () => Promise<void>;

  applySimState: (state: SimulationState) => void;
  saveTopologyToLab: (topo: Topology) => Promise<void>;
  loadPreset: (preset: 'default' | 'protected') => Promise<void>;
}

let socketInstance: WebSocket | null = null;
let reconnectTimer: number | null = null;
let wsReconnectAttempt = 0;
let wsConnectEpoch = 0;
let wsConnecting = false;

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
  } catch {
    if (myEpoch !== wsConnectEpoch) return;
    onStatusChange(false);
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

  applySimState: (state) => {
    set({ simState: state });
    api.getDashboard().then((dash) => set({ dashboard: dash })).catch(() => {});
  },

  loginUser: async (identifier, password) => {
    set({ loading: true, error: null });
    try {
      const res = await api.authLogin({ identifier, password });
      setStoredToken(res.token);
      set({ user: res.user, guestMode: false, lastSyncedAt: res.last_synced_at || null });

      const restored = await api.restoreSyncState();
      if (restored.restored && restored.state) {
        set({
          simState: restored.state,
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
    set({
      user: null,
      guestMode: false,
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
      const dash = await api.getDashboard();
      set({ dashboard: dash });
    } catch {
      // ignore
    }
  },

  refreshState: async () => {
    const state = await api.getState();
    get().applySimState(state);
  },

  refreshChains: async () => {
    const chainsRes = await api.getChains();
    set({ chains: chainsRes.all });
  },

  refreshTopologies: async () => {
    const res = await api.getTopologies();
    set({ topologies: res.topologies });
  },

  saveTopologyToLab: async (topo) => {
    const res = await api.updateActiveTopology(topo);
    const cur = get().simState;
    if (cur) {
      set({ simState: { ...cur, topology: res.topology } });
    }
    if (get().user) {
      set({ lastSyncedAt: new Date().toISOString() });
    }
    await get().refreshDashboard();
  },

  loadPreset: async (preset) => {
    set({ loading: true });
    try {
      const res = await api.loadPreset(preset);
      get().applySimState(res.state);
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
