import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  applyEdgeChanges,
  applyNodeChanges,
  type Connection,
  type Edge,
  type EdgeChange,
  type Node,
  type NodeChange,
  type NodeProps,
  useReactFlow,
} from '@xyflow/react';
import {
  Activity,
  ChevronDown,
  Copy,
  FilePlus2,
  FolderOpen,
  Layers,
  Link2,
  Maximize2,
  Plus,
  Save,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../../api/client';
import { DeviceIcon, STATUS_STYLES } from '../../components/DeviceIcon';
import { RangeSlider } from '../../components/RangeSlider';
import { useCyberStore } from '../../store/useCyberStore';
import type {
  Device,
  DeviceCategory,
  DeviceTemplate,
  NetworkLink,
  ReachabilityResult,
  Topology,
  VlanConfig,
} from '../../types/cyber';
import { DeviceInspector } from './DeviceInspector';

type CyberNodeData = {
  device: Device;
  selectedId: string | null;
};

const DeviceNode: React.FC<NodeProps<Node<CyberNodeData>>> = ({ data }) => {
  const { device, selectedId } = data;
  const st = STATUS_STYLES[device.status] || STATUS_STYLES.healthy;
  const isSelected = selectedId === device.id;

  return (
    <div
      className={`min-w-[180px] max-w-[215px] rounded-xl border-2 px-3 py-2.5 shadow-lg transition-all cursor-pointer ${
        st.bg
      } ${isSelected ? 'border-cyan-400 ring-2 ring-cyan-500/35' : st.border}`}
    >
      <Handle type="target" position={Position.Left} className="!w-3 !h-3 !bg-cyan-400 !border-slate-900" />
      <Handle type="source" position={Position.Right} className="!w-3 !h-3 !bg-cyan-400 !border-slate-900" />
      <Handle type="target" position={Position.Top} id="top-t" className="!w-2.5 !h-2.5 !bg-slate-400 !border-slate-900" />
      <Handle type="source" position={Position.Bottom} id="bot-s" className="!w-2.5 !h-2.5 !bg-slate-400 !border-slate-900" />

      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <div className="p-1.5 rounded-lg bg-slate-900/90 border border-slate-700/80 shrink-0">
            <DeviceIcon deviceType={device.device_type} className={`w-4 h-4 ${st.text}`} />
          </div>
          <div className="min-w-0">
            <div className="text-xs font-bold text-slate-100 truncate leading-snug">
              {device.name}
            </div>
            <div className="text-xs font-mono text-cyan-300 truncate">
              {device.ip || device.device_type}
            </div>
          </div>
        </div>
        <span className={`w-2.5 h-2.5 rounded-full mt-1 shrink-0 ${st.dot}`} />
      </div>

      <div className="mt-2 flex items-center justify-between gap-1.5 text-xs font-mono">
        <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700/80 text-slate-200">
          V{device.vlan_id}
        </span>
        {device.tenant_id !== 'sorint-core' && device.tenant_id !== 'external' && (
          <span className="px-2 py-0.5 rounded bg-indigo-500/20 border border-indigo-500/40 text-indigo-200 truncate max-w-[82px]">
            {device.tenant_id}
          </span>
        )}
        <span className={`px-2 py-0.5 rounded border ${st.badge}`}>{st.label}</span>
      </div>
    </div>
  );
};

const NODE_TYPES = { cyberDevice: DeviceNode };

const CATEGORY_LABELS: { id: DeviceCategory | 'all'; label: string }[] = [
  { id: 'all', label: 'Tutti' },
  { id: 'network', label: 'Rete' },
  { id: 'endpoint', label: 'Endpoint' },
  { id: 'server', label: 'Server' },
  { id: 'virtualization_cloud', label: 'Cloud' },
  { id: 'storage_backup', label: 'Storage' },
  { id: 'external', label: 'Esterno' },
];

const NetworkLabInner: React.FC = () => {
  const {
    simState,
    deviceCatalog,
    topologies,
    classroom,
    saveTopologyToLab,
    loadPreset,
    applySimState,
    refreshTopologies,
    setToast,
    setError,
  } = useCyberStore();
  const isReadOnly = Boolean(classroom?.role === 'trainee' && !classroom.revealed);

  const reactFlowWrapper = useRef<HTMLDivElement | null>(null);
  const presetMenuRef = useRef<HTMLDivElement | null>(null);
  const { screenToFlowPosition, fitView, zoomTo } = useReactFlow();

  const topology = simState?.topology;
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  // Collapsible Device Library Drawer — closed by default so map owns full canvas
  const [showLibraryDrawer, setShowLibraryDrawer] = useState(false);
  const [showPresetMenu, setShowPresetMenu] = useState(false);
  const [zoomPct, setZoomPct] = useState(85);

  const [catFilter, setCatFilter] = useState<DeviceCategory | 'all'>('all');
  const [paletteSearch, setPaletteSearch] = useState('');

  // Modals
  const [showVlanModal, setShowVlanModal] = useState(false);
  const [showPingModal, setShowPingModal] = useState(false);
  const [showSaveAsModal, setShowSaveAsModal] = useState(false);
  const [saveName, setSaveName] = useState('');

  // Ping / Reachability state
  const [pingSrc, setPingSrc] = useState('pc-corp-01');
  const [pingDst, setPingDst] = useState('srv-db');
  const [pingPort, setPingPort] = useState('5432');
  const [pingProto, setPingProto] = useState('TCP');
  const [pingSameL2, setPingSameL2] = useState(false);
  const [pingResult, setPingResult] = useState<ReachabilityResult | null>(null);

  // New VLAN form
  const [newVlanId, setNewVlanId] = useState(90);
  const [newVlanName, setNewVlanName] = useState('DMZ Secondary');
  const [newVlanSubnet, setNewVlanSubnet] = useState('10.95.0.0/24');
  const [newVlanGw, setNewVlanGw] = useState('10.95.0.1');
  const [newVlanTenant] = useState('sorint-core');

  const [nodes, setNodes] = useState<Node<CyberNodeData>[]>([]);
  const [edges, setEdges] = useState<Edge[]>([]);

  useEffect(() => {
    if (!showPresetMenu) return;
    const onDown = (e: MouseEvent) => {
      if (presetMenuRef.current && !presetMenuRef.current.contains(e.target as globalThis.Node)) {
        setShowPresetMenu(false);
      }
    };
    window.addEventListener('mousedown', onDown);
    return () => window.removeEventListener('mousedown', onDown);
  }, [showPresetMenu]);

  useEffect(() => {
    if (!topology) return;
    const activeEdges = simState?.active_edges || [];

    setNodes(
      topology.devices.map((dev) => ({
        id: dev.id,
        type: 'cyberDevice',
        position: { x: dev.x, y: dev.y },
        data: { device: dev, selectedId: selectedDeviceId },
      }))
    );

    setEdges(
      topology.links.map((lk) => {
        const hit = activeEdges.find(
          (ae) =>
            (ae.source === lk.source && ae.target === lk.target) ||
            (ae.source === lk.target && ae.target === lk.source)
        );
        let stroke = '#334155';
        let animated = false;
        if (!lk.active) {
          stroke = '#475569';
        } else if (hit) {
          stroke = hit.blocked === 'true' ? '#f59e0b' : '#ef4444';
          animated = hit.blocked !== 'true';
        } else if (lk.link_type === 'fiber' || lk.link_type === 'trunk') {
          stroke = '#0284c7';
        } else if (lk.link_type === 'vpn') {
          stroke = '#8b5cf6';
        } else if (lk.link_type === 'cloud') {
          stroke = '#06b6d4';
        }

        const isSel = selectedEdgeId === lk.id;
        return {
          id: lk.id,
          source: lk.source,
          target: lk.target,
          animated,
          label: lk.vlan_ids.length ? `V${lk.vlan_ids.join(',')}` : lk.link_type.toUpperCase(),
          labelStyle: { fill: '#cbd5e1', fontSize: 11, fontFamily: 'monospace' },
          labelBgStyle: { fill: '#080f1c', fillOpacity: 0.9 },
          style: {
            stroke: isSel ? '#22d3ee' : stroke,
            strokeWidth: isSel || hit ? 2.8 : 1.8,
            strokeDasharray: lk.active ? undefined : '5 5',
          },
        };
      })
    );
  }, [topology, simState?.active_edges, simState?.state_epoch, selectedDeviceId, selectedEdgeId]);

  useEffect(() => {
    setPingResult(null);
    setSelectedEdgeId(null);
    setSelectedDeviceId((cur) =>
      cur && !topology?.devices.some((d) => d.id === cur) ? null : cur
    );
  }, [simState?.state_epoch]);

  const onNodesChange = useCallback((changes: NodeChange<Node<CyberNodeData>>[]) => {
    setNodes((nds) => applyNodeChanges(changes, nds));
  }, []);

  const onEdgesChange = useCallback((changes: EdgeChange<Edge>[]) => {
    setEdges((eds) => applyEdgeChanges(changes, eds));
  }, []);

  const onNodeDragStop = useCallback(
    async (_: unknown, node: Node) => {
      if (!topology || isReadOnly) return;
      const updatedDevices = topology.devices.map((d) =>
        d.id === node.id
          ? { ...d, x: Math.round(node.position.x), y: Math.round(node.position.y) }
          : d
      );
      await saveTopologyToLab({ ...topology, devices: updatedDevices });
    },
    [topology, isReadOnly, saveTopologyToLab]
  );

  const onConnect = useCallback(
    async (conn: Connection) => {
      if (!topology || isReadOnly || !conn.source || !conn.target || conn.source === conn.target)
        return;
      const exists = topology.links.some(
        (l) =>
          (l.source === conn.source && l.target === conn.target) ||
          (l.source === conn.target && l.target === conn.source)
      );
      if (exists) return;
      const srcDev = topology.devices.find((d) => d.id === conn.source);
      const newLink: NetworkLink = {
        id: `L-${Date.now().toString(36).slice(-5)}`,
        source: conn.source,
        target: conn.target,
        link_type: 'ethernet',
        bandwidth_mbps: 1000,
        vlan_ids: srcDev ? [srcDev.vlan_id] : [20],
        active: true,
        encrypted: true,
      };
      await saveTopologyToLab({ ...topology, links: [...topology.links, newLink] });
      setToast(`Collegamento creato: ${conn.source} ↔ ${conn.target}`);
    },
    [topology, isReadOnly, saveTopologyToLab, setToast]
  );

  const addDeviceFromTemplate = useCallback(
    async (tpl: DeviceTemplate, xPos?: number, yPos?: number) => {
      if (!topology) return;
      const count = topology.devices.filter((d) => d.device_type === tpl.type).length + 1;
      const newId = `${tpl.type.replace(/_/g, '-')}-${Date.now().toString(36).slice(-4)}`;
      const defaultVlan =
        tpl.category === 'server'
          ? 30
          : tpl.category === 'storage_backup'
          ? 70
          : tpl.category === 'network'
          ? 10
          : 20;
      const vlanObj = topology.vlans.find((v) => v.vlan_id === defaultVlan);
      const subnetBase = vlanObj
        ? vlanObj.subnet.split('/')[0].split('.').slice(0, 3).join('.')
        : '10.20.0';
      const hostOctet = Math.min(250, 100 + topology.devices.length);

      const newDevice: Device = {
        id: newId,
        name: `${tpl.label} ${count}`,
        device_type: tpl.type,
        category: tpl.category,
        zone: vlanObj?.zone || 'Corporate LAN',
        tenant_id: 'sorint-core',
        os: tpl.os,
        ip: tpl.type === 'internet' ? '203.0.113.50' : `${subnetBase}.${hostOctet}`,
        subnet: vlanObj?.subnet || '10.20.0.0/24',
        gateway: tpl.type === 'internet' ? null : vlanObj?.gateway || '10.20.0.1',
        dns_server: '10.50.0.53',
        dhcp_enabled: tpl.category === 'endpoint',
        vlan_id: tpl.type === 'internet' ? 0 : defaultVlan,
        interfaces: [],
        routes: [],
        firewall_rules: [],
        allowed_vlans: [10, 20, 30, 40, 50, 60, 70, 80, 100, 200],
        services: tpl.default_ports.map((p) => ({
          name: p.name,
          port: p.port,
          protocol: p.protocol,
          version: '1.0',
          running: true,
          vulnerable: false,
        })),
        users: [],
        vulnerabilities: [],
        protections: {
          edr: false,
          antivirus: false,
          patched: true,
          mfa: false,
          firewall_enabled: true,
          ids_enabled: false,
          ips_enabled: false,
          waf_enabled: false,
          backup_enabled: false,
          immutable_backup: tpl.type === 'immutable_backup',
          pam_enforced: false,
          zero_trust_agent: false,
          nac_compliant: true,
          dns_security: false,
        },
        depends_on: [],
        data_records: tpl.category === 'server' ? 20000 : 0,
        recovery_hours: tpl.recovery_hours,
        availability: 100,
        latency_ms: 5,
        cpu_load: 15,
        status: 'healthy',
        x: xPos ?? 300 + (topology.devices.length % 5) * 80,
        y: yPos ?? 200 + (topology.devices.length % 4) * 70,
      };

      await saveTopologyToLab({ ...topology, devices: [...topology.devices, newDevice] });
      setSelectedDeviceId(newDevice.id);
      setToast(`Aggiunto ${newDevice.name} (${newDevice.ip})`);
    },
    [topology, saveTopologyToLab, setToast]
  );

  const onDrop = useCallback(
    async (event: React.DragEvent) => {
      event.preventDefault();
      if (isReadOnly) return;
      const raw = event.dataTransfer.getData('application/cyber-device');
      if (!raw) return;
      const tpl = JSON.parse(raw) as DeviceTemplate;
      const pos = screenToFlowPosition({ x: event.clientX, y: event.clientY });
      await addDeviceFromTemplate(tpl, Math.round(pos.x), Math.round(pos.y));
    },
    [isReadOnly, screenToFlowPosition, addDeviceFromTemplate]
  );

  const selectedDevice = useMemo(
    () => topology?.devices.find((d) => d.id === selectedDeviceId) || null,
    [topology, selectedDeviceId]
  );

  const selectedEdge = useMemo(
    () => topology?.links.find((l) => l.id === selectedEdgeId) || null,
    [topology, selectedEdgeId]
  );

  const filteredTemplates = useMemo(() => {
    return deviceCatalog.filter((t) => {
      if (catFilter !== 'all' && t.category !== catFilter) return false;
      if (paletteSearch.trim()) {
        const q = paletteSearch.toLowerCase();
        return t.label.toLowerCase().includes(q) || t.type.toLowerCase().includes(q);
      }
      return true;
    });
  }, [deviceCatalog, catFilter, paletteSearch]);

  const handleSaveTopology = async () => {
    if (!topology) return;
    try {
      await api.saveTopology(topology, true);
      await refreshTopologies();
      setToast(`Topologia "${topology.name}" salvata nel database`);
      setShowPresetMenu(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore salvataggio');
    }
  };

  const handleDuplicate = async () => {
    if (!topology) return;
    try {
      const name = saveName.trim() || `Custom - ${topology.name}`;
      const newTopo: Topology = {
        ...topology,
        id: `topo-${Date.now().toString(36)}`,
        name,
        is_preset: false,
      };
      await api.saveTopology(newTopo, true);
      applySimState(await api.getState());
      await refreshTopologies();
      setShowSaveAsModal(false);
      setSaveName('');
      setToast(`Topologia salvata come "${name}"`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore duplicazione');
    }
  };

  const handleCreateBlank = async () => {
    if (!topology) return;
    const blank: Topology = {
      id: `lab-custom-${Date.now().toString(36)}`,
      name: 'Nuova Topologia Personalizzata',
      description: 'Infrastruttura vuota creata nel Network Lab',
      is_preset: false,
      tenants: ['sorint-core', 'tenant-alpha'],
      vlans: [
        { vlan_id: 10, name: 'Management', subnet: '10.10.0.0/24', gateway: '10.10.0.1', zone: 'DC', tenant_id: 'sorint-core', isolated: false },
        { vlan_id: 20, name: 'Corporate Users', subnet: '10.20.0.0/24', gateway: '10.20.0.1', zone: 'LAN', tenant_id: 'sorint-core', isolated: false },
        { vlan_id: 30, name: 'Servers', subnet: '10.30.0.0/24', gateway: '10.30.0.1', zone: 'Server Farm', tenant_id: 'sorint-core', isolated: false },
      ],
      devices: [],
      links: [],
      business_services: [],
      defenses: topology.defenses,
    };
    await saveTopologyToLab(blank);
    setSelectedDeviceId(null);
    setShowPresetMenu(false);
    setShowLibraryDrawer(true);
    setToast('Creata nuova area vuota: aggiungi i dispositivi dal drawer a sinistra.');
  };

  const handleLoadTopology = async (topoId: string) => {
    try {
      const res = await api.loadTopology(topoId);
      applySimState(res.state);
      setSelectedDeviceId(null);
      setShowPresetMenu(false);
      setToast(`Topologia "${res.topology.name}" caricata`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore caricamento');
    }
  };

  const handleRunPing = async () => {
    try {
      const res = await api.testReachability({
        source_id: pingSrc,
        target_id: pingDst,
        port: pingPort ? Number(pingPort) : null,
        protocol: pingProto,
        require_same_l2: pingSameL2,
      });
      setPingResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore diagnostica');
    }
  };

  if (!topology) {
    return <div className="p-8 text-base text-slate-300">Caricamento Network Lab...</div>;
  }

  return (
    <div className="flex flex-col h-[calc(100vh-7.5rem)] rounded-2xl border border-slate-800 bg-[#080f1d] overflow-hidden">
      {/* Essential Top Toolbar (max 4 clear actions) */}
      <div className="px-4 py-3 border-b border-slate-800 bg-[#0a1324] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className="flex items-center gap-2 text-sm">
            <FolderOpen className="w-4 h-4 text-cyan-400 shrink-0" />
            <span className="font-semibold text-white truncate max-w-[260px]">
              {topology.name}
            </span>
          </div>
          <span className="text-xs font-mono text-slate-400 hidden sm:inline">
            {topology.devices.length} nodi · {topology.vlans.length} VLAN
          </span>
          {isReadOnly && (
            <span className="px-2.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/40 text-amber-200 text-xs font-bold">
              SOLA LETTURA (BLIND SOC)
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {!isReadOnly && (
            <button
              onClick={() => setShowLibraryDrawer((v) => !v)}
              className={`flex items-center gap-1.5 px-3.5 py-2 rounded-xl border text-xs sm:text-sm font-semibold transition ${
                showLibraryDrawer
                  ? 'bg-cyan-500/20 border-cyan-500/50 text-cyan-200'
                  : 'bg-cyan-600 hover:bg-cyan-500 border-cyan-500 text-white'
              }`}
            >
              <Plus className="w-4 h-4" />
              <span>{showLibraryDrawer ? 'Chiudi Libreria' : '+ Aggiungi Nodo'}</span>
            </button>
          )}

          <button
            onClick={() => {
              if (topology.devices.length >= 2) {
                if (!topology.devices.some((d) => d.id === pingSrc)) setPingSrc(topology.devices[0].id);
                if (!topology.devices.some((d) => d.id === pingDst)) setPingDst(topology.devices[1].id);
              }
              setShowPingModal(true);
            }}
            className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 text-xs sm:text-sm font-semibold transition"
          >
            <Activity className="w-4 h-4" />
            <span>Test Raggiungibilità</span>
          </button>

          {/* Preset Rete & Salvataggio Popover */}
          <div className="relative" ref={presetMenuRef}>
            <button
              onClick={() => setShowPresetMenu((v) => !v)}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs sm:text-sm font-semibold transition"
            >
              <Layers className="w-4 h-4 text-indigo-300" />
              <span>Preset Rete</span>
              <ChevronDown className="w-4 h-4 text-slate-400" />
            </button>

            {showPresetMenu && (
              <div className="absolute right-0 mt-2 w-80 rounded-2xl bg-[#0b1324] border border-slate-700 shadow-2xl p-4 z-50 space-y-3 text-sm">
                <div>
                  <label className="text-xs font-semibold text-slate-300 block mb-1.5">
                    Carica Topologia Salvata
                  </label>
                  <select
                    value={topology.id}
                    disabled={isReadOnly}
                    onChange={(e) => handleLoadTopology(e.target.value)}
                    className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-slate-100 text-xs disabled:opacity-60"
                  >
                    {topologies.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.name} {t.is_preset ? '(Preset)' : ''}
                      </option>
                    ))}
                  </select>
                </div>

                {!isReadOnly && (
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      onClick={() => {
                        void loadPreset('default');
                        setShowPresetMenu(false);
                      }}
                      className="px-3 py-2 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 text-xs font-semibold"
                    >
                      Lab Baseline
                    </button>
                    <button
                      onClick={() => {
                        void loadPreset('protected');
                        setShowPresetMenu(false);
                      }}
                      className="px-3 py-2 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-200 text-xs font-semibold"
                    >
                      Hardened MSP
                    </button>
                  </div>
                )}

                <button
                  onClick={() => {
                    setShowVlanModal(true);
                    setShowPresetMenu(false);
                  }}
                  className="w-full px-3 py-2 rounded-xl bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/40 text-indigo-200 text-xs font-semibold flex items-center justify-center gap-2"
                >
                  <Layers className="w-4 h-4" /> Gestisci VLAN ({topology.vlans.length})
                </button>

                {!isReadOnly && (
                  <div className="pt-2 border-t border-slate-800 space-y-2">
                    <button
                      onClick={handleSaveTopology}
                      className="w-full px-3 py-2 rounded-xl bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/40 text-emerald-200 text-xs font-semibold flex items-center justify-center gap-2"
                    >
                      <Save className="w-4 h-4" /> Salva Topologia
                    </button>
                    <div className="grid grid-cols-2 gap-2">
                      <button
                        onClick={() => {
                          setSaveName(`Copia di ${topology.name}`);
                          setShowSaveAsModal(true);
                          setShowPresetMenu(false);
                        }}
                        className="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold flex items-center justify-center gap-1"
                      >
                        <Copy className="w-3.5 h-3.5" /> Salva con Nome
                      </button>
                      <button
                        onClick={handleCreateBlank}
                        className="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold flex items-center justify-center gap-1"
                      >
                        <FilePlus2 className="w-3.5 h-3.5" /> Rete Vuota
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          <button
            onClick={() => {
              void fitView({ duration: 350, padding: 0.15 });
              setZoomPct(85);
            }}
            className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs sm:text-sm font-semibold transition"
          >
            <Maximize2 className="w-4 h-4 text-cyan-300" />
            <span>Centra Mappa</span>
          </button>
        </div>
      </div>

      {/* Selected Edge Bar */}
      {selectedEdge && (
        <div className="px-4 py-2.5 border-b border-slate-800 bg-slate-900/90 flex flex-wrap items-center justify-between gap-3 text-sm">
          <div className="flex flex-wrap items-center gap-3">
            <span className="flex items-center gap-1.5 text-cyan-300 font-semibold">
              <Link2 className="w-4 h-4" /> Link {selectedEdge.id}:
            </span>
            <span className="font-mono text-slate-100">
              {selectedEdge.source} ↔ {selectedEdge.target}
            </span>
            <select
              value={selectedEdge.link_type}
              disabled={isReadOnly}
              onChange={(e) => {
                if (isReadOnly) return;
                const links = topology.links.map((l) =>
                  l.id === selectedEdge.id ? { ...l, link_type: e.target.value } : l
                );
                saveTopologyToLab({ ...topology, links });
              }}
              className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-700 text-xs disabled:opacity-60"
            >
              <option value="ethernet">ethernet</option>
              <option value="trunk">trunk</option>
              <option value="fiber">fiber</option>
              <option value="vpn">vpn</option>
              <option value="wan">wan</option>
              <option value="cloud">cloud</option>
            </select>
            <div className="flex items-center gap-1.5 text-xs">
              <span className="text-slate-300">VLANs:</span>
              <input
                value={selectedEdge.vlan_ids.join(',')}
                disabled={isReadOnly}
                onChange={(e) => {
                  if (isReadOnly) return;
                  const vIds = e.target.value
                    .split(',')
                    .map((s) => parseInt(s.trim(), 10))
                    .filter((n) => !Number.isNaN(n));
                  const links = topology.links.map((l) =>
                    l.id === selectedEdge.id ? { ...l, vlan_ids: vIds } : l
                  );
                  saveTopologyToLab({ ...topology, links });
                }}
                className="w-28 px-2 py-1 rounded-lg bg-slate-950 border border-slate-700 font-mono text-xs disabled:opacity-60"
              />
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs">
            {!isReadOnly && (
              <>
                <button
                  onClick={() => {
                    const links = topology.links.map((l) =>
                      l.id === selectedEdge.id ? { ...l, active: !l.active } : l
                    );
                    saveTopologyToLab({ ...topology, links });
                  }}
                  className={`px-3 py-1 rounded-lg font-semibold ${
                    selectedEdge.active
                      ? 'bg-emerald-500/20 text-emerald-200'
                      : 'bg-slate-700 text-slate-200'
                  }`}
                >
                  {selectedEdge.active ? 'Link Attivo' : 'Link Disattivo'}
                </button>
                <button
                  onClick={() => {
                    const links = topology.links.filter((l) => l.id !== selectedEdge.id);
                    saveTopologyToLab({ ...topology, links });
                    setSelectedEdgeId(null);
                  }}
                  className="px-3 py-1 rounded-lg bg-red-500/20 text-red-200 hover:bg-red-500/30 flex items-center gap-1 font-semibold"
                >
                  <Trash2 className="w-3.5 h-3.5" /> Elimina
                </button>
              </>
            )}
            <button onClick={() => setSelectedEdgeId(null)} className="text-slate-400 hover:text-white px-1">
              ✕
            </button>
          </div>
        </div>
      )}

      {/* Workspace: Collapsible Drawer + Full Canvas + Inspector */}
      <div className="flex-1 flex min-h-0 overflow-hidden relative">
        {/* Collapsible Device Library Drawer (Closed by Default) */}
        {!isReadOnly && showLibraryDrawer && (
          <div className="w-72 shrink-0 border-r border-slate-800 bg-[#070e1b] flex flex-col z-20">
            <div className="p-3.5 border-b border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <div className="text-sm font-bold text-white">
                  Libreria Dispositivi ({deviceCatalog.length})
                </div>
                <button
                  onClick={() => setShowLibraryDrawer(false)}
                  className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <div className="relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                <input
                  value={paletteSearch}
                  onChange={(e) => setPaletteSearch(e.target.value)}
                  placeholder="Cerca firewall, server, PC..."
                  className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-sm text-slate-100"
                />
              </div>
              <div className="flex flex-wrap gap-1.5">
                {CATEGORY_LABELS.map((c) => (
                  <button
                    key={c.id}
                    onClick={() => setCatFilter(c.id)}
                    className={`px-2.5 py-1 rounded-lg text-xs font-semibold ${
                      catFilter === c.id
                        ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/45'
                        : 'bg-slate-900 text-slate-300 border border-slate-800 hover:text-white'
                    }`}
                  >
                    {c.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex-1 overflow-y-auto p-3 space-y-2">
              {filteredTemplates.map((tpl) => (
                <div
                  key={tpl.type}
                  draggable
                  onDragStart={(e) => {
                    e.dataTransfer.setData('application/cyber-device', JSON.stringify(tpl));
                    e.dataTransfer.effectAllowed = 'move';
                  }}
                  onClick={() => addDeviceFromTemplate(tpl)}
                  title="Trascina sulla mappa o clicca per aggiungere"
                  className="p-3 rounded-xl bg-slate-900/75 hover:bg-slate-800 border border-slate-800 hover:border-cyan-500/45 flex items-center justify-between gap-2.5 cursor-grab active:cursor-grabbing group transition"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <DeviceIcon deviceType={tpl.type} className="w-4 h-4 text-cyan-400 shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-white truncate">{tpl.label}</div>
                      <div className="text-xs text-slate-400 truncate">{tpl.os}</div>
                    </div>
                  </div>
                  <Plus className="w-4 h-4 text-slate-400 group-hover:text-cyan-300 shrink-0" />
                </div>
              ))}
            </div>
            <div className="p-3 border-t border-slate-800 text-xs text-slate-400 text-center">
              Trascina sulla mappa o clicca per aggiungere
            </div>
          </div>
        )}

        {/* Center React Flow Canvas */}
        <div
          ref={reactFlowWrapper}
          className="flex-1 relative bg-[#050911]"
          onDragOver={(e) => {
            e.preventDefault();
            e.dataTransfer.dropEffect = isReadOnly ? 'none' : 'move';
          }}
          onDrop={onDrop}
        >
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={NODE_TYPES}
            nodesDraggable={!isReadOnly}
            nodesConnectable={!isReadOnly}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeDragStop={onNodeDragStop}
            onConnect={onConnect}
            onMoveEnd={(_, vp) => setZoomPct(Math.round(vp.zoom * 100))}
            onNodeClick={(_, n) => {
              setSelectedDeviceId(n.id);
              setSelectedEdgeId(null);
            }}
            onEdgeClick={(_, e) => {
              setSelectedEdgeId(e.id);
              setSelectedDeviceId(null);
            }}
            onPaneClick={() => {
              setSelectedDeviceId(null);
              setSelectedEdgeId(null);
            }}
            fitView
            minZoom={0.4}
            maxZoom={1.5}
          >
            <Background color="#1e293b" gap={24} size={1} />
            <Controls />
            <MiniMap
              nodeColor={(n) => {
                const dev = (n.data as CyberNodeData)?.device;
                if (!dev) return '#334155';
                if (dev.status === 'compromised' || dev.status === 'encrypted') return '#ef4444';
                if (dev.status === 'isolated') return '#8b5cf6';
                if (dev.status === 'down' || dev.status === 'degraded') return '#f59e0b';
                return '#0ea5e9';
              }}
            />
          </ReactFlow>

          {/* Floating Bottom Bar: Compact Color Legend + Synchronized Zoom RangeSlider */}
          <div className="absolute bottom-3 left-3 right-3 sm:right-auto sm:max-w-3xl flex flex-wrap items-center gap-4 px-4 py-2.5 rounded-2xl bg-[#080f1c]/95 border border-slate-800 shadow-xl z-10">
            <div className="flex flex-wrap items-center gap-3 text-xs text-slate-200">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-400" /> Sano
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-orange-400" /> Degradato
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-red-500" /> Compromesso
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-violet-400" /> Isolato
              </span>
            </div>

            <div className="w-48 pl-2 sm:border-l border-slate-800">
              <RangeSlider
                label="Zoom Mappa"
                value={zoomPct}
                min={40}
                max={150}
                step={5}
                valueLabel={`${zoomPct}%`}
                compact
                accent="cyan"
                onChange={(pct) => {
                  setZoomPct(pct);
                  void zoomTo(pct / 100, { duration: 150 });
                }}
              />
            </div>
          </div>
        </div>

        {/* Right Device Inspector */}
        {selectedDevice && (
          <DeviceInspector
            key={`${selectedDevice.id}-${simState?.state_epoch ?? 0}-${selectedDevice.status}`}
            device={selectedDevice}
            allDevices={topology.devices}
            vlans={topology.vlans}
            tenants={topology.tenants}
            readOnly={isReadOnly}
            onChange={(updated) => {
              if (isReadOnly) return;
              const updatedDevices = topology.devices.map((d) =>
                d.id === updated.id ? updated : d
              );
              const tenants = Array.from(new Set([...topology.tenants, updated.tenant_id]));
              saveTopologyToLab({ ...topology, devices: updatedDevices, tenants });
            }}
            onDelete={(devId) => {
              if (isReadOnly) return;
              const updatedDevices = topology.devices.filter((d) => d.id !== devId);
              const links = topology.links.filter(
                (l) => l.source !== devId && l.target !== devId
              );
              saveTopologyToLab({ ...topology, devices: updatedDevices, links });
              setSelectedDeviceId(null);
            }}
            onClose={() => setSelectedDeviceId(null)}
          />
        )}
      </div>

      {/* VLAN Manager Modal */}
      {showVlanModal && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center z-50 p-4">
          <div className="w-full max-w-2xl rounded-2xl bg-[#0b1220] border border-slate-700 p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-lg font-bold text-white">Gestione VLAN &amp; Segmenti di Rete</h3>
              <button onClick={() => setShowVlanModal(false)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="max-h-64 overflow-y-auto space-y-2 text-sm">
              {topology.vlans.map((v, idx) => (
                <div
                  key={v.vlan_id}
                  className="p-3 rounded-xl bg-slate-900 border border-slate-800 flex items-center justify-between gap-3"
                >
                  <div className="font-mono text-xs">
                    <span className="text-cyan-400 font-bold">VLAN {v.vlan_id}</span> ·{' '}
                    <span className="text-white">{v.name}</span> ({v.subnet}, GW {v.gateway}) ·{' '}
                    <span className="text-indigo-300">{v.tenant_id}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      disabled={isReadOnly}
                      onClick={() => {
                        if (isReadOnly) return;
                        const vlans = topology.vlans.map((item, i) =>
                          i === idx ? { ...item, isolated: !item.isolated } : item
                        );
                        saveTopologyToLab({ ...topology, vlans });
                      }}
                      className={`px-2.5 py-1 rounded-lg text-xs font-semibold border disabled:opacity-60 ${
                        v.isolated
                          ? 'bg-emerald-500/20 text-emerald-200 border-emerald-500/40'
                          : 'bg-slate-800 text-slate-300 border-slate-700'
                      }`}
                    >
                      {v.isolated ? 'Isolata' : 'Inter-VLAN Aperta'}
                    </button>
                    {!isReadOnly && (
                      <button
                        onClick={() =>
                          saveTopologyToLab({
                            ...topology,
                            vlans: topology.vlans.filter((_, i) => i !== idx),
                          })
                        }
                        className="text-slate-400 hover:text-red-400"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>

            {!isReadOnly && (
              <div className="p-3.5 rounded-xl bg-slate-900/75 border border-slate-800 grid grid-cols-5 gap-2 text-xs">
                <input
                  type="number"
                  value={newVlanId}
                  onChange={(e) => setNewVlanId(Number(e.target.value))}
                  placeholder="ID"
                  className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono"
                />
                <input
                  value={newVlanName}
                  onChange={(e) => setNewVlanName(e.target.value)}
                  placeholder="Nome VLAN"
                  className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700"
                />
                <input
                  value={newVlanSubnet}
                  onChange={(e) => setNewVlanSubnet(e.target.value)}
                  placeholder="Subnet CIDR"
                  className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono"
                />
                <input
                  value={newVlanGw}
                  onChange={(e) => setNewVlanGw(e.target.value)}
                  placeholder="Gateway"
                  className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono"
                />
                <button
                  onClick={() => {
                    const v: VlanConfig = {
                      vlan_id: newVlanId,
                      name: newVlanName,
                      subnet: newVlanSubnet,
                      gateway: newVlanGw,
                      zone: 'Custom',
                      tenant_id: newVlanTenant,
                      isolated: false,
                    };
                    saveTopologyToLab({ ...topology, vlans: [...topology.vlans, v] });
                  }}
                  className="px-3 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold"
                >
                  + Aggiungi
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Reachability Diagnostic Modal */}
      {showPingModal && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center z-50 p-4">
          <div className="w-full max-w-xl rounded-2xl bg-[#0b1220] border border-slate-700 p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-lg font-bold text-white">Diagnostica Raggiungibilità L2/L3</h3>
              <button onClick={() => setShowPingModal(false)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-sm">
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Sorgente</label>
                <select
                  value={pingSrc}
                  onChange={(e) => setPingSrc(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700"
                >
                  {topology.devices.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name} ({d.ip || d.id} · V{d.vlan_id})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Destinazione</label>
                <select
                  value={pingDst}
                  onChange={(e) => setPingDst(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700"
                >
                  {topology.devices.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name} ({d.ip || d.id} · V{d.vlan_id})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Porta</label>
                <input
                  value={pingPort}
                  onChange={(e) => setPingPort(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 font-mono"
                />
              </div>
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Protocollo</label>
                <select
                  value={pingProto}
                  onChange={(e) => setPingProto(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700"
                >
                  <option value="TCP">TCP</option>
                  <option value="UDP">UDP</option>
                  <option value="ANY">ANY</option>
                </select>
              </div>
            </div>
            <label className="flex items-center gap-2 text-sm text-slate-200">
              <input
                type="checkbox"
                checked={pingSameL2}
                onChange={(e) => setPingSameL2(e.target.checked)}
                className="accent-cyan-500"
              />
              <span>Richiedi stesso dominio Layer 2 (ARP/LLMNR)</span>
            </label>
            <button
              onClick={handleRunPing}
              className="w-full py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-bold"
            >
              Verifica Raggiungibilità su Grafo Reale
            </button>

            {pingResult && (
              <div
                className={`p-4 rounded-xl border text-sm space-y-2 ${
                  pingResult.reachable
                    ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-100'
                    : 'bg-red-500/10 border-red-500/40 text-red-100'
                }`}
              >
                <div className="font-bold text-base">
                  {pingResult.reachable ? '✓ RAGGIUNGIBILE' : '✕ BLOCCATO / IRRAGGIUNGIBILE'}
                </div>
                <div>{pingResult.reason}</div>
                {pingResult.path.length > 0 && (
                  <div className="font-mono text-xs text-cyan-300">
                    Percorso ({pingResult.hops} hop): {pingResult.path.join(' → ')}
                  </div>
                )}
                <div className="font-mono text-xs text-slate-300">
                  VLAN attraversate: {pingResult.crossed_vlans.join(', ')} · Cross-Tenant:{' '}
                  {pingResult.crossed_tenants ? 'Sì' : 'No'}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Save As Modal */}
      {showSaveAsModal && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center z-50 p-4">
          <div className="w-full max-w-md rounded-2xl bg-[#0b1220] border border-slate-700 p-6 space-y-4">
            <h3 className="text-lg font-bold text-white">Salva / Duplica Topologia</h3>
            <input
              value={saveName}
              onChange={(e) => setSaveName(e.target.value)}
              placeholder="Nome nuova topologia"
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-900 border border-slate-700 text-sm text-slate-100"
            />
            <div className="flex justify-end gap-2.5">
              <button
                onClick={() => setShowSaveAsModal(false)}
                className="px-4 py-2 rounded-xl bg-slate-800 text-sm text-slate-200"
              >
                Annulla
              </button>
              <button
                onClick={handleDuplicate}
                className="px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-sm font-semibold text-white"
              >
                Salva Topologia
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export const NetworkLabView: React.FC = () => (
  <ReactFlowProvider>
    <NetworkLabInner />
  </ReactFlowProvider>
);
