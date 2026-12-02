import { create } from 'zustand';
import { api, createSimulationSocket } from '../api/client';
import type {
  ActiveTab,
  AttackChain,
  AttackDefinition,
  DashboardSummary,
  DeviceTemplate,
  SimulationState,
  Topology,
  TopologySummary,
} from '../types/cyber';

interface CyberStore {
  activeTab: ActiveTab;
  setActiveTab: (tab: ActiveTab) => void;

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

export const useCyberStore = create<CyberStore>((set, get) => ({
  activeTab: 'dashboard',
  setActiveTab: (tab) => set({ activeTab: tab }),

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
    // Keep dashboard KPIs synchronized with live simulation state
    api.getDashboard().then((dash) => set({ dashboard: dash })).catch(() => {});
  },

  init: async () => {
    set({ loading: true, error: null });
    try {
      const [state, dash, devCat, atkCat, chainsRes, toposRes] = await Promise.all([
        api.getState(),
        api.getDashboard(),
        api.getDeviceCatalog(),
        api.getAttacks(),
        api.getChains(),
        api.getTopologies(),
      ]);
      set({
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
        loading: false,
        error: err instanceof Error ? err.message : 'Impossibile connettersi al backend API',
      });
    }

    const connectWs = () => {
      if (socketInstance && socketInstance.readyState <= WebSocket.OPEN) return;
      socketInstance = createSimulationSocket(
        (state) => get().applySimState(state),
        (connected) => {
          set({ wsConnected: connected });
          if (!connected && reconnectTimer === null) {
            reconnectTimer = window.setTimeout(() => {
              reconnectTimer = null;
              connectWs();
            }, 3000);
          }
        }
      );
    };
    connectWs();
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
    await get().refreshDashboard();
  },

  loadPreset: async (preset) => {
    set({ loading: true });
    try {
      const res = await api.loadPreset(preset);
      get().applySimState(res.state);
      await get().refreshTopologies();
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
