import React, { useEffect, useMemo, useState } from 'react';
import type { EChartsOption } from 'echarts';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  Eye,
  FileText,
  GitCompare,
  Lock,
  Play,
  Radar,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Unlock,
  UserX,
  Zap,
} from 'lucide-react';
import { api } from '../../api/client';
import { STATUS_STYLES } from '../../components/DeviceIcon';
import { EChart } from '../../components/EChart';
import { RangeSlider } from '../../components/RangeSlider';
import { useCyberStore } from '../../store/useCyberStore';
import type { ComparisonResult, DefenseControl } from '../../types/cyber';
import { DebriefPanel } from './DebriefPanel';

const NOISE_LEVELS = ['off', 'low', 'medium', 'high'] as const;
const NOISE_STEPS = [
  { value: 0, label: 'Spento', description: 'Zero falsi positivi di sfondo: visualizzi solo alert di attacco reale.' },
  { value: 1, label: 'Basso', description: 'Aggiunge 3 alert benigni di routine (alert fatigue minima).' },
  { value: 2, label: 'Medio', description: 'Aggiunge 6 alert di rumore realistici da turno SOC standard.' },
  { value: 3, label: 'Alto', description: 'Aggiunge 10 falsi positivi: stress test di triage rapido SOC.' },
];

const MASTER_POSTURE_STEPS = [
  {
    value: 0,
    label: '0 · Esposta',
    description: 'Nessuna difesa avanzata attiva: massimo rischio di propagazione laterale e ransomware.',
  },
  {
    value: 1,
    label: '1 · Base',
    description: 'Solo Firewall perimetrale, IDS, SIEM e patch base attivi su infrastruttura.',
  },
  {
    value: 2,
    label: '2 · Aziendale',
    description: 'Attiva EDR, MFA, WAF, IPS, segmentazione tenant, PAM vault e Backup immutabili.',
  },
  {
    value: 3,
    label: '3 · Zero Trust',
    description: 'Massima maturità L3 su tutti i 16 controlli difensivi, inclusi Zero Trust e NAC.',
  },
];

const MACRO_LEVEL_STEPS = [
  { value: 0, label: 'L0' },
  { value: 1, label: 'L1' },
  { value: 2, label: 'L2' },
  { value: 3, label: 'L3' },
];

interface MacroAreaConfig {
  id: 'endpoint' | 'network' | 'identity' | 'backup_soc';
  title: string;
  accent: 'cyan' | 'emerald' | 'amber' | 'violet';
  controlIds: string[];
  levelTargets: Record<number, { enabledIds: string[]; level: number; desc: string }>;
}

const MACRO_AREAS: MacroAreaConfig[] = [
  {
    id: 'endpoint',
    title: 'Endpoint & EDR',
    accent: 'emerald',
    controlIds: ['edr', 'patch_management', 'vuln_management', 'waf'],
    levelTargets: {
      0: { enabledIds: [], level: 1, desc: 'Endpoint e server senza EDR, WAF o gestione patch automatica.' },
      1: { enabledIds: ['patch_management'], level: 1, desc: 'Patch automatiche base sui sistemi principali.' },
      2: { enabledIds: ['edr', 'patch_management', 'waf'], level: 2, desc: 'EDR attivo su host/server, patch rapide e WAF applicativo.' },
      3: { enabledIds: ['edr', 'patch_management', 'vuln_management', 'waf'], level: 3, desc: 'EDR comportamentale L3, WAF inline, patch & scan continuo CVE.' },
    },
  },
  {
    id: 'network',
    title: 'Rete & Firewall NGFW',
    accent: 'cyan',
    controlIds: ['firewall', 'ips', 'network_segmentation', 'dns_security', 'nac'],
    levelTargets: {
      0: { enabledIds: [], level: 1, desc: 'Rete piatta e aperta senza segmentazione VLAN né filtri inline.' },
      1: { enabledIds: ['firewall'], level: 1, desc: 'Solo Firewall perimetrale stateful base.' },
      2: { enabledIds: ['firewall', 'ips', 'network_segmentation', 'dns_security'], level: 2, desc: 'Segmentazione tenant Alpha/Beta, IPS, DNS security e NGFW.' },
      3: { enabledIds: ['firewall', 'ips', 'network_segmentation', 'dns_security', 'nac'], level: 3, desc: 'Protezione completa perimetrale + segmentazione L2/L3 + NAC 802.1X.' },
    },
  },
  {
    id: 'identity',
    title: 'Identità & Active Directory',
    accent: 'violet',
    controlIds: ['mfa', 'pam', 'access_control', 'zero_trust'],
    levelTargets: {
      0: { enabledIds: [], level: 1, desc: 'Accessi privi di MFA, PAM o controllo privilegi minimi.' },
      1: { enabledIds: ['mfa'], level: 1, desc: 'MFA attiva su accessi remoti VPN e console principali.' },
      2: { enabledIds: ['mfa', 'pam', 'access_control'], level: 2, desc: 'MFA + PAM Just-in-Time + RBAC privilegi minimi su AD.' },
      3: { enabledIds: ['mfa', 'pam', 'access_control', 'zero_trust'], level: 3, desc: 'Identità Zero Trust L3 continua con PAM Tiering rigoroso.' },
    },
  },
  {
    id: 'backup_soc',
    title: 'Backup & Monitoraggio SOC',
    accent: 'amber',
    controlIds: ['ids', 'siem', 'immutable_backup'],
    levelTargets: {
      0: { enabledIds: [], level: 1, desc: 'Nessun sensore SIEM/IDS né copie di backup immutabili.' },
      1: { enabledIds: ['ids', 'siem'], level: 1, desc: 'IDS passivo e SIEM base per raccolta log.' },
      2: { enabledIds: ['ids', 'siem', 'immutable_backup'], level: 2, desc: 'SIEM + IDS attivi insieme a Backup Immutabile WORM Object Lock.' },
      3: { enabledIds: ['ids', 'siem', 'immutable_backup'], level: 3, desc: 'Correlazione SOC L3 massima + Vault WORM anti-ransomware.' },
    },
  },
];

function computeMacroLevel(area: MacroAreaConfig, defenses: DefenseControl[]): number {
  const relevant = defenses.filter((d) => area.controlIds.includes(d.id));
  if (relevant.length === 0) return 0;
  const enabled = relevant.filter((d) => d.enabled);
  if (enabled.length === 0) return 0;
  if (enabled.length === relevant.length && enabled.every((d) => d.level >= 3)) return 3;
  if (enabled.length >= Math.max(2, Math.ceil(relevant.length * 0.6))) return 2;
  return 1;
}

function computeMasterLevel(defenses: DefenseControl[]): number {
  const enabled = defenses.filter((d) => d.enabled);
  if (enabled.length === 0) return 0;
  if (enabled.length === defenses.length && enabled.every((d) => d.level >= 3)) return 3;
  if (enabled.length >= 10) return 2;
  return 1;
}

export const SocDefenseView: React.FC = () => {
  const { uiMode, simState, attacks, classroom, applySimState, revealRoom, setToast, setError } =
    useCyberStore();
  const [subTab, setSubTab] = useState<'soc' | 'defenses' | 'compare'>('soc');
  const [granularOpen, setGranularOpen] = useState<boolean>(uiMode === 'expert');
  const [manualResponseOpen, setManualResponseOpen] = useState<boolean>(uiMode === 'expert');
  const [defenseBusy, setDefenseBusy] = useState(false);

  const isBlindTrainee = Boolean(classroom?.role === 'trainee' && !classroom.revealed);
  const isInstructor = classroom?.role === 'instructor';

  useEffect(() => {
    setGranularOpen(uiMode === 'expert');
    setManualResponseOpen(uiMode === 'expert');
  }, [uiMode]);

  // SOC triage state
  const [selectedAlerts, setSelectedAlerts] = useState<string[]>([]);
  const [incidentTitle, setIncidentTitle] = useState('Incidente di Sicurezza Multi-Stage');
  const [toolFilter, setToolFilter] = useState('Tutti');
  const [triageFilter, setTriageFilter] = useState('Tutti');
  const [expandedHints, setExpandedHints] = useState<Record<string, boolean>>({});

  // SOC active containment forms
  const [actionDeviceId, setActionDeviceId] = useState('ws-admin');
  const [blockSrc, setBlockSrc] = useState('10.20.0.15');
  const [blockDst, setBlockDst] = useState('10.30.0.0/24');
  const [blockPort, setBlockPort] = useState('445');
  const [acctDeviceId, setAcctDeviceId] = useState('vpn-gw');
  const [acctUser, setAcctUser] = useState('vpn_ops');
  const [scanResultMsg, setScanResultMsg] = useState<string | null>(null);

  // Config A vs B comparator state
  const [cmpAttackId, setCmpAttackId] = useState('ransomware');
  const [cmpSrcId, setCmpSrcId] = useState('ws-admin');
  const [cmpDstId, setCmpDstId] = useState('srv-file');
  const [cmpResult, setCmpResult] = useState<ComparisonResult | null>(null);
  const [cmpLoading, setCmpLoading] = useState(false);

  const devices = simState?.topology.devices || [];
  const defenses = simState?.topology.defenses || [];
  const alerts = simState?.alerts || [];
  const incidents = simState?.incidents || [];
  const logs = simState?.system_logs || [];
  const stateEpoch = simState?.state_epoch ?? 0;

  useEffect(() => {
    setSelectedAlerts([]);
    setExpandedHints({});
    setScanResultMsg(null);
    setCmpResult(null);
  }, [stateEpoch]);

  useEffect(() => {
    if (devices.length > 0 && !devices.some((d) => d.id === actionDeviceId)) {
      const firstNonExt = devices.find((d) => d.device_type !== 'internet');
      if (firstNonExt) setActionDeviceId(firstNonExt.id);
    }
    if (devices.length > 0 && !devices.some((d) => d.id === acctDeviceId && d.users.length > 0)) {
      const firstWithUsers = devices.find((d) => d.users.length > 0);
      if (firstWithUsers) {
        setAcctDeviceId(firstWithUsers.id);
        if (firstWithUsers.users[0]) setAcctUser(firstWithUsers.users[0].username);
      }
    }
  }, [devices, actionDeviceId, acctDeviceId]);

  const currentNoise = (simState?.noise_level || classroom?.noise_level || 'off') as
    | 'off'
    | 'low'
    | 'medium'
    | 'high';
  const currentNoiseIndex = Math.max(0, NOISE_LEVELS.indexOf(currentNoise));

  const masterLevel = useMemo(() => computeMasterLevel(defenses), [defenses]);

  const activeCollaterals = useMemo(
    () => (simState?.risk_report?.collateral_events || []).filter((c) => !c.reverted),
    [simState?.risk_report?.collateral_events]
  );

  const emergencyFwRules = useMemo(
    () =>
      devices.flatMap((d) =>
        d.firewall_rules
          .filter((r) => r.id.startsWith('SOC-BLK-'))
          .map((r) => ({ firewallId: d.id, firewallName: d.name, rule: r }))
      ),
    [devices]
  );

  const disabledAccounts = useMemo(
    () =>
      devices.flatMap((d) =>
        d.users
          .filter((u) => u.disabled)
          .map((u) => ({ deviceId: d.id, deviceName: d.name, username: u.username, role: u.role }))
      ),
    [devices]
  );

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a) => {
      if (toolFilter !== 'Tutti' && a.source_tool !== toolFilter) return false;
      const tStatus = a.triage_status || 'open';
      if (triageFilter !== 'Tutti' && tStatus !== triageFilter) return false;
      return true;
    });
  }, [alerts, toolFilter, triageFilter]);

  const affectedDevices = useMemo(
    () => devices.filter((d) => d.status !== 'healthy' && d.device_type !== 'internet'),
    [devices]
  );

  const handleOpenIncident = async () => {
    const ids = selectedAlerts.length > 0 ? selectedAlerts : alerts.slice(0, 3).map((a) => a.id);
    if (ids.length === 0) {
      setError('Seleziona almeno un alert o esegui prima una simulazione per generare telemetria.');
      return;
    }
    try {
      await api.openIncident({ title: incidentTitle, alert_ids: ids, severity: 'high' });
      applySimState(await api.getState());
      setSelectedAlerts([]);
      setToast('Incidente SOC aperto e correlato agli alert');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore apertura incidente');
    }
  };

  const handleIsolate = async (devId: string) => {
    try {
      const res = await api.socIsolate(devId);
      applySimState(res.state ?? (await api.getState()), { forceEpoch: true });
      setToast(
        res.collateral_damage
          ? `${res.message} ⚠ COLLATERALE: ${res.collateral_damage.summary}`
          : res.message
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore isolamento');
    }
  };

  const handleUnisolate = async (devId: string) => {
    try {
      const res = await api.socUnisolate(devId);
      applySimState(res.state ?? (await api.getState()), { forceEpoch: true });
      setToast(res.message);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore rimozione isolamento');
    }
  };

  const handleRestore = async (devId: string) => {
    try {
      const res = await api.socRestore(devId);
      applySimState(res.state ?? (await api.getState()), { forceEpoch: true });
      setToast(res.message);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore ripristino');
    }
  };

  const handleBlock = async () => {
    try {
      const res = await api.socBlock({
        firewall_id: 'ngfw-01',
        src_cidr: blockSrc,
        dst_cidr: blockDst,
        port: blockPort,
      });
      applySimState(res.state ?? (await api.getState()), { forceEpoch: true });
      setToast(
        res.collateral_damage
          ? `${res.message} ⚠ COLLATERALE: ${res.collateral_damage.summary}`
          : res.message
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore blocco firewall');
    }
  };

  const handleUnblock = async (ruleId: string, firewallId: string) => {
    try {
      const res = await api.socUnblock(ruleId, firewallId);
      applySimState(res.state ?? (await api.getState()), { forceEpoch: true });
      setToast(res.message);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore rimozione regola NGFW');
    }
  };

  const handleDisableAcct = async () => {
    try {
      const res = await api.socDisableAccount(acctDeviceId, acctUser);
      applySimState(res.state ?? (await api.getState()), { forceEpoch: true });
      setToast(
        res.collateral_damage
          ? `${res.message} ⚠ COLLATERALE: ${res.collateral_damage.summary}`
          : res.message
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore disabilitazione account');
    }
  };

  const handleEnableAcct = async (deviceId: string, username: string) => {
    try {
      const res = await api.socEnableAccount(deviceId, username);
      applySimState(res.state ?? (await api.getState()), { forceEpoch: true });
      setToast(res.message);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore riabilitazione account');
    }
  };

  const handleNoiseSlider = async (idx: number) => {
    const lvl = NOISE_LEVELS[Math.max(0, Math.min(3, Math.round(idx)))];
    try {
      const res = await api.configureNoise(lvl);
      applySimState(res.state);
      setToast(`Alert Fatigue impostata su ${lvl.toUpperCase()} (+${res.generated_count} alert di rumore)`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore configurazione rumore');
    }
  };

  const handleTriage = async (
    alertId: string,
    action: 'investigating' | 'dismissed_fp' | 'escalated_tp'
  ) => {
    try {
      await api.triageAlert(alertId, action);
      applySimState(await api.getState());
      setToast(`Alert ${alertId} aggiornato`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore triage alert');
    }
  };

  const handleExportReport = async (fmt: 'md' | 'json') => {
    try {
      await api.exportSimulationReport(fmt);
      setToast(`Report post-incidente esportato in formato ${fmt.toUpperCase()}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore export report');
    }
  };

  const handleVulnScan = async () => {
    try {
      const res = await api.socScan(null);
      setScanResultMsg(res.message);
      applySimState(await api.getState());
      setToast(res.message);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore scansione');
    }
  };

  const handleSoarContain = async () => {
    try {
      const res = await api.socSoarContain();
      applySimState(await api.getState());
      setToast(res.message);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore playbook SOAR');
    }
  };

  const handleToggleDefense = async (id: string, enabled: boolean, level: number) => {
    try {
      await api.updateDefense(id, { enabled, level });
      applySimState(await api.getState(), { forceEpoch: true });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore aggiornamento difesa');
    }
  };

  const handleMasterPostureSlider = async (level: number) => {
    if (isBlindTrainee || defenseBusy) return;
    setDefenseBusy(true);
    try {
      const target = Math.max(0, Math.min(3, Math.round(level)));
      if (target === 0) {
        await api.applyDefensePreset('unprotected');
        await Promise.all(
          defenses.map((d) => api.updateDefense(d.id, { enabled: false, level: 1 }))
        );
      } else if (target === 1) {
        await api.applyDefensePreset('unprotected');
      } else if (target === 2) {
        await api.applyDefensePreset('hardened');
        await Promise.all(
          defenses.map((d) =>
            api.updateDefense(d.id, {
              enabled: d.id !== 'zero_trust' && d.id !== 'nac',
              level: 2,
            })
          )
        );
      } else {
        await api.applyDefensePreset('hardened');
      }
      applySimState(await api.getState(), { forceEpoch: true });
      setToast(`Livello Sicurezza Infrastruttura impostato a ${MASTER_POSTURE_STEPS[target].label}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore aggiornamento postura');
    } finally {
      setDefenseBusy(false);
    }
  };

  const handleMacroAreaSlider = async (area: MacroAreaConfig, level: number) => {
    if (isBlindTrainee || defenseBusy) return;
    setDefenseBusy(true);
    try {
      const target = Math.max(0, Math.min(3, Math.round(level)));
      const cfg = area.levelTargets[target];
      await Promise.all(
        area.controlIds.map((cid) =>
          api.updateDefense(cid, {
            enabled: cfg.enabledIds.includes(cid),
            level: cfg.level,
          })
        )
      );
      applySimState(await api.getState(), { forceEpoch: true });
      setToast(`${area.title}: livello L${target} applicato (${cfg.enabledIds.length} controlli attivi)`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore aggiornamento macro-area difensiva');
    } finally {
      setDefenseBusy(false);
    }
  };

  const handleRunCompare = async () => {
    setCmpLoading(true);
    try {
      const res = await api.compareConfigs({
        attack_id: cmpAttackId,
        source_device_id: cmpSrcId,
        target_device_id: cmpDstId,
      });
      setCmpResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore confronto A/B');
    } finally {
      setCmpLoading(false);
    }
  };

  const cmpChartOption = useMemo<EChartsOption>(() => {
    if (!cmpResult) return {};
    return {
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#0f172a',
        borderColor: '#334155',
        textStyle: { color: '#e2e8f0', fontSize: 13 },
      },
      legend: {
        data: ['Config A (Unprotected)', 'Config B (Hardened)'],
        textStyle: { color: '#cbd5e1', fontSize: 12 },
      },
      grid: { top: 36, right: 20, bottom: 28, left: 48 },
      xAxis: {
        type: 'category',
        data: ['Dispositivi Colpiti', 'Servizi Down', 'MTTD (h)', 'MTTR (h)'],
        axisLabel: { color: '#cbd5e1', fontSize: 12 },
      },
      yAxis: {
        type: 'value',
        axisLabel: { color: '#cbd5e1', fontSize: 12 },
        splitLine: { lineStyle: { color: '#1e293b' } },
      },
      series: [
        {
          name: 'Config A (Unprotected)',
          type: 'bar',
          itemStyle: { color: '#ef4444' },
          data: [
            cmpResult.config_a_report.compromised_devices,
            cmpResult.config_a_report.unavailable_services,
            cmpResult.config_a_report.mttd_hours,
            cmpResult.config_a_report.mttr_hours,
          ],
        },
        {
          name: 'Config B (Hardened)',
          type: 'bar',
          itemStyle: { color: '#10b981' },
          data: [
            cmpResult.config_b_report.compromised_devices,
            cmpResult.config_b_report.unavailable_services,
            cmpResult.config_b_report.mttd_hours,
            cmpResult.config_b_report.mttr_hours,
          ],
        },
      ],
    };
  }, [cmpResult]);

  const usersOnAcctDevice = useMemo(() => {
    const dev = devices.find((d) => d.id === acctDeviceId);
    return dev?.users || [];
  }, [devices, acctDeviceId]);

  const tryIsolateTargetFromAlert = (targetIp?: string | null) => {
    if (!targetIp) return null;
    return devices.find((d) => d.ip === targetIp && d.device_type !== 'internet') || null;
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Sub-navigation + Quick Actions */}
      <div className="p-4 lg:p-5 rounded-2xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-2 bg-slate-900 p-1.5 rounded-xl border border-slate-800">
          {[
            { id: 'soc', label: `Coda Alert SOC (${alerts.length})`, icon: ShieldAlert },
            {
              id: 'defenses',
              label: `Difese & Postura (${defenses.filter((d) => d.enabled).length}/16)`,
              icon: ShieldCheck,
            },
            ...(!isBlindTrainee
              ? [{ id: 'compare', label: 'Confronto A vs B', icon: GitCompare }]
              : []),
          ].map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                onClick={() => setSubTab(t.id as typeof subTab)}
                className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold transition border ${
                  subTab === t.id
                    ? 'bg-cyan-500/20 text-cyan-200 border-cyan-500/45'
                    : 'border-transparent text-slate-300 hover:text-white hover:bg-slate-800/60'
                }`}
              >
                <Icon className="w-4 h-4" />
                <span>{t.label}</span>
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2.5 text-sm">
          <button
            onClick={handleVulnScan}
            className="px-4 py-2 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 font-semibold flex items-center gap-2 transition"
          >
            <Radar className="w-4 h-4" /> Scansione CVE
          </button>
          <button
            onClick={handleSoarContain}
            className="px-4 py-2 rounded-xl bg-violet-600/25 hover:bg-violet-600/35 border border-violet-500/40 text-violet-100 font-semibold flex items-center gap-2 transition"
          >
            <Zap className="w-4 h-4" /> SOAR Auto-Contain
          </button>
          {isInstructor && !classroom?.revealed && (
            <button
              onClick={() => void revealRoom()}
              className="px-4 py-2 rounded-xl bg-emerald-600/25 hover:bg-emerald-600/35 border border-emerald-500/40 text-emerald-100 font-semibold flex items-center gap-2"
            >
              <Eye className="w-4 h-4" /> Rivela Debriefing
            </button>
          )}
          {!isBlindTrainee && uiMode === 'expert' && (
            <>
              <button
                onClick={() => handleExportReport('md')}
                className="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-200 text-xs font-semibold flex items-center gap-1.5"
              >
                <FileText className="w-4 h-4" /> .MD
              </button>
              <button
                onClick={() => handleExportReport('json')}
                className="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold flex items-center gap-1.5"
              >
                <Download className="w-4 h-4" /> JSON
              </button>
            </>
          )}
        </div>
      </div>

      {scanResultMsg && (
        <div className="px-4 py-3 rounded-xl bg-amber-500/15 border border-amber-500/40 text-sm text-amber-100 flex items-center justify-between gap-3">
          <span>{scanResultMsg}</span>
          <button onClick={() => setScanResultMsg(null)} className="text-amber-300 font-bold">
            ✕
          </button>
        </div>
      )}

      {/* SUBTAB 1: SOC CONSOLE */}
      {subTab === 'soc' && (
        <div className="space-y-6">
          {classroom?.scorecard && (
            <DebriefPanel
              scorecard={classroom.scorecard}
              classroom={classroom}
              onError={(msg) => setError(msg)}
              onToast={(msg) => setToast(msg)}
            />
          )}

          {/* Alert Fatigue Slider (Strictly hidden for Blind SOC Trainees) */}
          {!isBlindTrainee && (
            <div className="p-5 rounded-2xl bg-[#0b1220] border border-slate-800">
              <RangeSlider
                label="Alert Fatigue — Livello Falsi Positivi nel SOC"
                value={currentNoiseIndex}
                steps={NOISE_STEPS}
                accent="amber"
                onChange={handleNoiseSlider}
              />
            </div>
          )}

          {/* Active Collateral Damage Banner */}
          {activeCollaterals.length > 0 && (
            <div className="p-5 rounded-2xl bg-amber-950/25 border border-amber-500/40 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-base font-bold text-amber-200">
                <span className="flex items-center gap-2">
                  <AlertTriangle className="w-5 h-5 text-amber-400" />
                  Danno Collaterale Attivo ({activeCollaterals.length})
                </span>
                <span className="font-mono text-amber-300">
                  Costo downtime:{' '}
                  {(simState?.risk_report?.collateral_downtime_cost_eur ?? 0).toLocaleString('it-IT')} €
                </span>
              </div>
              <div className="space-y-2">
                {activeCollaterals.map((ce) => (
                  <div
                    key={ce.id}
                    className="p-3.5 rounded-xl bg-slate-950/80 border border-amber-500/30 flex flex-wrap items-center justify-between gap-3 text-sm"
                  >
                    <div className="text-slate-100">
                      <span className="font-mono text-xs text-amber-300 uppercase mr-2">
                        [{ce.action_type}]
                      </span>
                      {ce.summary}
                      {ce.affected_tenants.length > 0 && (
                        <span className="ml-2 text-indigo-300 font-mono text-xs">
                          Tenant: {ce.affected_tenants.join(', ')}
                        </span>
                      )}
                    </div>
                    {(ce.action_type === 'isolate_host' || ce.action_type === 'isolate') && (
                      <button
                        onClick={() => handleUnisolate(ce.target_id)}
                        className="px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/35 border border-emerald-500/40 text-emerald-200 text-xs font-semibold flex items-center gap-1.5"
                      >
                        <RotateCcw className="w-3.5 h-3.5" /> Rollback Isolamento
                      </button>
                    )}
                    {ce.action_type === 'block_ngfw' && (
                      <button
                        onClick={() => handleUnblock(ce.target_id, 'ngfw-01')}
                        className="px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/35 border border-emerald-500/40 text-emerald-200 text-xs font-semibold flex items-center gap-1.5"
                      >
                        <RotateCcw className="w-3.5 h-3.5" /> Rimuovi Regola NGFW
                      </button>
                    )}
                    {ce.action_type === 'disable_account' && ce.target_id.includes(':') && (
                      <button
                        onClick={() => {
                          const [devId, ...uParts] = ce.target_id.split(':');
                          void handleEnableAcct(devId, uParts.join(':'));
                        }}
                        className="px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/35 border border-emerald-500/40 text-emerald-200 text-xs font-semibold flex items-center gap-1.5"
                      >
                        <RotateCcw className="w-3.5 h-3.5" /> Riabilita Account
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Affected Nodes Quick Containment Strip */}
          {affectedDevices.length > 0 && (
            <div className="p-5 rounded-2xl bg-red-950/15 border border-red-500/35 flex flex-wrap items-center justify-between gap-3">
              <div className="text-sm font-bold text-red-200 flex items-center gap-2">
                <AlertTriangle className="w-5 h-5 text-red-400" />
                Nodi Impattati ({affectedDevices.length})
              </div>
              <div className="flex flex-wrap gap-2.5">
                {affectedDevices.map((d) => (
                  <div
                    key={d.id}
                    className={`px-3 py-2 rounded-xl border text-xs flex items-center gap-2.5 ${
                      STATUS_STYLES[d.status].badge
                    }`}
                  >
                    <span className="font-semibold">{d.name}</span>
                    {d.status !== 'isolated' ? (
                      <button
                        onClick={() => handleIsolate(d.id)}
                        className="px-2.5 py-1 rounded-lg bg-violet-500/30 hover:bg-violet-500/50 text-violet-100 text-xs font-semibold"
                      >
                        Isola Host
                      </button>
                    ) : (
                      <>
                        <button
                          onClick={() => handleUnisolate(d.id)}
                          className="px-2.5 py-1 rounded-lg bg-cyan-500/30 hover:bg-cyan-500/50 text-cyan-100 text-xs font-semibold flex items-center gap-1"
                        >
                          <Unlock className="w-3.5 h-3.5" /> Rimuovi Isolamento
                        </button>
                        <button
                          onClick={() => handleRestore(d.id)}
                          className="px-2.5 py-1 rounded-lg bg-emerald-500/30 hover:bg-emerald-500/50 text-emerald-100 text-xs font-semibold"
                        >
                          Ripristina
                        </button>
                      </>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Main Grid: Focused Alert Queue (7 cols) + Incidents & Logs (5 cols) */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Airy Focused Alert Queue */}
            <div className="lg:col-span-7 p-5 lg:p-6 rounded-2xl bg-[#0b1220] border border-slate-800 flex flex-col min-h-[540px] max-h-[680px]">
              <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
                <div>
                  <h2 className="text-lg font-semibold text-white">Coda Alert SIEM / EDR / NDR</h2>
                  <p className="text-xs text-slate-400">
                    Scegli Conferma, Archivia FP oppure espandi Azioni / Evidenze per ogni alert
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={toolFilter}
                    onChange={(e) => setToolFilter(e.target.value)}
                    className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200"
                  >
                    {['Tutti', 'SIEM', 'EDR', 'IDS', 'IPS', 'WAF', 'NDR', 'Firewall', 'VulnScanner', 'SOAR'].map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                  <button
                    onClick={handleOpenIncident}
                    className="px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold"
                  >
                    Apri Incidente ({selectedAlerts.length || Math.min(3, alerts.length)})
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 mb-4 text-xs">
                {[
                  { id: 'Tutti', label: 'Tutti' },
                  { id: 'open', label: 'Aperti' },
                  { id: 'investigating', label: 'In Analisi' },
                  { id: 'escalated_tp', label: 'Confermati TP' },
                  { id: 'dismissed_fp', label: 'Archiviati FP' },
                ].map((f) => (
                  <button
                    key={f.id}
                    onClick={() => setTriageFilter(f.id)}
                    className={`px-3 py-1.5 rounded-lg font-semibold border transition ${
                      triageFilter === f.id
                        ? 'bg-cyan-500/20 text-cyan-200 border-cyan-500/45'
                        : 'bg-slate-900 text-slate-300 border-slate-800 hover:text-white'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>

              <div className="flex-1 overflow-y-auto space-y-3 pr-1">
                {filteredAlerts.length === 0 ? (
                  <div className="py-16 text-center text-sm text-slate-400 border border-dashed border-slate-800 rounded-xl">
                    Nessun alert corrisponde ai filtri selezionati.
                  </div>
                ) : (
                  filteredAlerts.map((al) => {
                    const checked = selectedAlerts.includes(al.id);
                    const tStatus = al.triage_status || 'open';
                    const hints = al.evidence_hints || {};
                    const detailsOpen = Boolean(expandedHints[al.id]);
                    const targetHost = tryIsolateTargetFromAlert(al.target_ip);

                    return (
                      <div
                        key={al.id}
                        className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 space-y-3 transition hover:border-slate-700"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <label className="flex items-start gap-3 cursor-pointer min-w-0 flex-1">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() =>
                                setSelectedAlerts(
                                  checked
                                    ? selectedAlerts.filter((x) => x !== al.id)
                                    : [...selectedAlerts, al.id]
                                )
                              }
                              className="mt-1 accent-cyan-500"
                            />
                            <div className="min-w-0 space-y-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-950 text-cyan-300 border border-slate-800">
                                  {al.source_tool}
                                </span>
                                <span
                                  className={`font-mono text-xs px-2 py-0.5 rounded uppercase font-semibold ${
                                    al.severity === 'critical'
                                      ? 'bg-red-500/20 text-red-200 border border-red-500/40'
                                      : al.severity === 'high'
                                      ? 'bg-orange-500/20 text-orange-200 border border-orange-500/40'
                                      : 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/35'
                                  }`}
                                >
                                  {al.severity}
                                </span>
                                {al.is_false_positive !== undefined && al.is_false_positive !== null && (
                                  <span
                                    className={`px-2 py-0.5 rounded text-xs font-mono font-bold border ${
                                      al.is_false_positive
                                        ? 'bg-slate-800 text-slate-200 border-slate-700'
                                        : 'bg-rose-500/20 text-rose-200 border-rose-500/40'
                                    }`}
                                  >
                                    {al.is_false_positive ? 'FALSO POSITIVO' : 'VERO POSITIVO'}
                                  </span>
                                )}
                              </div>
                              <h3 className="text-base font-semibold text-white">{al.title}</h3>
                            </div>
                          </label>

                          <span
                            className={`px-2.5 py-1 rounded-full text-xs font-mono shrink-0 ${
                              tStatus === 'escalated_tp'
                                ? 'bg-red-500/20 text-red-200'
                                : tStatus === 'dismissed_fp'
                                ? 'bg-emerald-500/15 text-emerald-200'
                                : tStatus === 'investigating'
                                ? 'bg-amber-500/20 text-amber-200'
                                : 'bg-slate-950 text-slate-300'
                            }`}
                          >
                            {tStatus}
                          </span>
                        </div>

                        <p className="text-sm text-slate-300 pl-7 leading-relaxed">{al.description}</p>

                        {/* Only 3 crisp actions per alert */}
                        <div className="pl-7 flex flex-wrap items-center justify-between gap-3 pt-1">
                          <div className="font-mono text-xs text-slate-400 flex flex-wrap gap-3">
                            <span>T+{al.tick}</span>
                            {al.target_ip && <span>DST {al.target_ip}</span>}
                            {al.mitre_id && <span className="text-rose-300">{al.mitre_id}</span>}
                          </div>

                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <button
                              onClick={() => handleTriage(al.id, 'escalated_tp')}
                              className="px-3 py-1.5 rounded-lg bg-red-500/20 hover:bg-red-500/35 border border-red-500/40 text-red-100 font-semibold transition"
                            >
                              Conferma
                            </button>
                            <button
                              onClick={() => handleTriage(al.id, 'dismissed_fp')}
                              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-semibold transition"
                            >
                              Archivia FP
                            </button>
                            <button
                              onClick={() =>
                                setExpandedHints((prev) => ({ ...prev, [al.id]: !prev[al.id] }))
                              }
                              className="px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 font-semibold flex items-center gap-1 transition"
                            >
                              <span>Azioni / Evidenze</span>
                              {detailsOpen ? (
                                <ChevronUp className="w-3.5 h-3.5" />
                              ) : (
                                <ChevronDown className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                        </div>

                        {detailsOpen && (
                          <div className="ml-7 p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-3 text-xs">
                            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800">
                              <div className="font-mono text-slate-300 flex flex-wrap gap-3">
                                <span>ID: {al.id}</span>
                                {al.source_ip && <span>SRC: {al.source_ip}</span>}
                                {al.target_ip && <span>DST: {al.target_ip}</span>}
                              </div>
                              <div className="flex flex-wrap gap-2">
                                <button
                                  onClick={() => handleTriage(al.id, 'investigating')}
                                  className="px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/35 border border-amber-500/40 text-amber-200 font-semibold"
                                >
                                  Segna in Analisi
                                </button>
                                {targetHost && targetHost.status !== 'isolated' && (
                                  <button
                                    onClick={() => handleIsolate(targetHost.id)}
                                    className="px-2.5 py-1 rounded-lg bg-violet-500/25 hover:bg-violet-500/40 border border-violet-500/40 text-violet-100 font-semibold"
                                  >
                                    Isola {targetHost.name}
                                  </button>
                                )}
                              </div>
                            </div>

                            {Object.keys(hints).length > 0 ? (
                              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-slate-300">
                                {Object.entries(hints).map(([k, v]) => (
                                  <div key={k} className="truncate">
                                    <span className="text-slate-400">{k}:</span>{' '}
                                    <span className="text-cyan-300">{String(v)}</span>
                                  </div>
                                ))}
                              </div>
                            ) : (
                              <div className="text-slate-400">
                                Nessuna evidenza forense aggiuntiva allegata a questo alert.
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            {/* Right Column: Incidents + Telemetry Logs */}
            <div className="lg:col-span-5 space-y-5">
              <div className="p-5 rounded-2xl bg-[#0b1220] border border-slate-800 flex flex-col min-h-[260px] max-h-[330px]">
                <div className="flex items-center justify-between gap-2 mb-3">
                  <h3 className="text-lg font-semibold text-white">
                    Incidenti ({incidents.length})
                  </h3>
                  <input
                    value={incidentTitle}
                    onChange={(e) => setIncidentTitle(e.target.value)}
                    aria-label="Titolo nuovo incidente"
                    className="px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200 w-48"
                  />
                </div>
                <div className="flex-1 overflow-y-auto space-y-2.5">
                  {incidents.length === 0 ? (
                    <div className="text-sm text-slate-400 py-8 text-center">
                      Seleziona uno o più alert a sinistra e clicca &quot;Apri Incidente&quot;.
                    </div>
                  ) : (
                    incidents.map((inc) => (
                      <div key={inc.id} className="p-3.5 rounded-xl bg-slate-900 border border-slate-800 text-sm">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-bold text-white truncate">
                            {inc.id}: {inc.title}
                          </span>
                          <select
                            value={inc.status}
                            onChange={async (e) => {
                              await api.updateIncidentStatus(inc.id, e.target.value);
                              applySimState(await api.getState());
                            }}
                            className="px-2 py-1 rounded-lg bg-slate-950 border border-slate-700 text-xs text-cyan-300"
                          >
                            <option value="open">open</option>
                            <option value="investigating">investigating</option>
                            <option value="contained">contained</option>
                            <option value="eradicated">eradicated</option>
                            <option value="recovered">recovered</option>
                          </select>
                        </div>
                        <div className="text-xs text-slate-400 mt-1.5">
                          Host: {inc.affected_devices.join(', ') || 'N/D'} · Alert: {inc.alert_ids.length}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div className="p-5 rounded-2xl bg-[#0b1220] border border-slate-800 flex flex-col min-h-[260px] max-h-[330px]">
                <div className="flex items-center gap-2 text-lg font-semibold text-white mb-3">
                  <Terminal className="w-5 h-5 text-emerald-400" />
                  <span>Log &amp; Telemetria Live</span>
                </div>
                <div className="flex-1 overflow-y-auto bg-black/50 rounded-xl p-3 font-mono text-xs space-y-1.5 border border-slate-800">
                  {logs.length === 0 ? (
                    <div className="text-slate-400">In attesa di eventi telemetrici...</div>
                  ) : (
                    logs.map((lg, i) => (
                      <div key={i} className="text-slate-200 leading-relaxed">
                        <span className="text-cyan-400">[T+{lg.tick}]</span>{' '}
                        <span className="text-amber-300">[{lg.tool}]</span>{' '}
                        <span className="text-slate-400">
                          {lg.src_ip}→{lg.dst_ip}
                        </span>{' '}
                        {lg.msg}
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* Expandable Manual Containment Playbooks (Host, Firewall NGFW, IAM) */}
          <div className="rounded-2xl bg-[#0b1220] border border-slate-800 overflow-hidden">
            <button
              type="button"
              onClick={() => setManualResponseOpen((v) => !v)}
              className="w-full px-6 py-4 flex items-center justify-between gap-4 text-left hover:bg-slate-900/40 transition"
            >
              <div>
                <h3 className="text-base font-semibold text-white">
                  Contenimento Manuale Avanzato (EDR, Firewall NGFW, IAM)
                </h3>
                <p className="text-xs text-slate-400">
                  Isola host specifici, applica regole DENY Priority 1 su NGFW o disabilita account compromessi con rollback
                </p>
              </div>
              <div className="flex items-center gap-2 text-sm font-semibold text-cyan-300 shrink-0">
                <span>{manualResponseOpen ? 'Nascondi' : 'Apri controlli'}</span>
                {manualResponseOpen ? <ChevronUp className="w-5 h-5" /> : <ChevronDown className="w-5 h-5" />}
              </div>
            </button>

            {manualResponseOpen && (
              <div className="p-5 pt-2 border-t border-slate-800 space-y-4">
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                  {/* Endpoint Isolate / Restore */}
                  <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3 text-sm">
                    <div className="font-bold text-white flex items-center gap-2">
                      <Lock className="w-4 h-4 text-violet-400" /> EDR / NAC Contenimento Host
                    </div>
                    <select
                      value={actionDeviceId}
                      onChange={(e) => setActionDeviceId(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                    >
                      {devices
                        .filter((d) => d.device_type !== 'internet')
                        .map((d) => (
                          <option key={d.id} value={d.id}>
                            {d.name} [{d.status.toUpperCase()}] ({d.ip})
                          </option>
                        ))}
                    </select>
                    <div className="grid grid-cols-2 gap-2">
                      <button
                        onClick={() => handleIsolate(actionDeviceId)}
                        className="py-2 rounded-lg bg-violet-600/25 hover:bg-violet-600/40 border border-violet-500/40 text-violet-100 text-xs font-semibold"
                      >
                        Isola Endpoint
                      </button>
                      <button
                        onClick={() => handleRestore(actionDeviceId)}
                        className="py-2 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/40 text-emerald-200 text-xs font-semibold flex items-center justify-center gap-1"
                      >
                        <RefreshCw className="w-3.5 h-3.5" /> Ripristina
                      </button>
                    </div>
                  </div>

                  {/* Firewall Block */}
                  <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3 text-sm">
                    <div className="font-bold text-white flex items-center gap-2">
                      <Shield className="w-4 h-4 text-red-400" /> Regola Emergenza NGFW
                    </div>
                    <div className="grid grid-cols-3 gap-2 font-mono text-xs">
                      <input
                        value={blockSrc}
                        onChange={(e) => setBlockSrc(e.target.value)}
                        placeholder="Src CIDR"
                        className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700"
                      />
                      <input
                        value={blockDst}
                        onChange={(e) => setBlockDst(e.target.value)}
                        placeholder="Dst CIDR"
                        className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700"
                      />
                      <input
                        value={blockPort}
                        onChange={(e) => setBlockPort(e.target.value)}
                        placeholder="Porta"
                        className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700"
                      />
                    </div>
                    <button
                      onClick={handleBlock}
                      className="w-full py-2 rounded-lg bg-red-600/25 hover:bg-red-600/35 border border-red-500/40 text-red-100 text-xs font-semibold"
                    >
                      Applica DENY Priority 1 su NGFW
                    </button>
                  </div>

                  {/* Disable Account */}
                  <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3 text-sm">
                    <div className="font-bold text-white flex items-center gap-2">
                      <UserX className="w-4 h-4 text-amber-400" /> IAM Revoca Account
                    </div>
                    <div className="grid grid-cols-2 gap-2 text-xs">
                      <select
                        value={acctDeviceId}
                        onChange={(e) => {
                          setAcctDeviceId(e.target.value);
                          const dev = devices.find((d) => d.id === e.target.value);
                          if (dev?.users[0]) setAcctUser(dev.users[0].username);
                        }}
                        className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700"
                      >
                        {devices
                          .filter((d) => d.users.length > 0)
                          .map((d) => (
                            <option key={d.id} value={d.id}>
                              {d.name}
                            </option>
                          ))}
                      </select>
                      <select
                        value={acctUser}
                        onChange={(e) => setAcctUser(e.target.value)}
                        className="px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono"
                      >
                        {usersOnAcctDevice.map((u) => (
                          <option key={u.username} value={u.username}>
                            {u.username} {u.disabled ? '(off)' : ''}
                          </option>
                        ))}
                      </select>
                    </div>
                    <button
                      onClick={handleDisableAcct}
                      className="w-full py-2 rounded-lg bg-amber-600/25 hover:bg-amber-600/35 border border-amber-500/40 text-amber-100 text-xs font-semibold"
                    >
                      Disabilita Account &amp; Sessioni
                    </button>
                  </div>
                </div>

                {(emergencyFwRules.length > 0 || disabledAccounts.length > 0) && (
                  <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 flex flex-wrap items-center gap-2.5 text-xs">
                    <span className="font-bold text-slate-200 mr-1">Contenimenti Reversibili Attivi:</span>
                    {emergencyFwRules.map(({ firewallId, rule }) => (
                      <div
                        key={`${firewallId}-${rule.id}`}
                        className="px-3 py-1.5 rounded-lg bg-red-950/30 border border-red-500/35 text-red-100 flex items-center gap-2"
                      >
                        <span className="font-mono">
                          {rule.id}: {rule.src_cidr}→{rule.dst_cidr}:{rule.port}
                        </span>
                        <button
                          onClick={() => handleUnblock(rule.id, firewallId)}
                          className="px-2 py-0.5 rounded bg-emerald-500/25 hover:bg-emerald-500/40 text-emerald-100 font-semibold"
                        >
                          Rimuovi
                        </button>
                      </div>
                    ))}
                    {disabledAccounts.map((acc) => (
                      <div
                        key={`${acc.deviceId}-${acc.username}`}
                        className="px-3 py-1.5 rounded-lg bg-amber-950/30 border border-amber-500/35 text-amber-100 flex items-center gap-2"
                      >
                        <span className="font-mono">
                          {acc.username}@{acc.deviceId}
                        </span>
                        <button
                          onClick={() => handleEnableAcct(acc.deviceId, acc.username)}
                          className="px-2 py-0.5 rounded bg-emerald-500/25 hover:bg-emerald-500/40 text-emerald-100 font-semibold"
                        >
                          Riabilita
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* SUBTAB 2: POSTURA DIFENSIVA CON SLIDER & 16 CONTROLLI GRANULARI */}
      {subTab === 'defenses' && (
        <div className="space-y-6">
          {/* Master Posture Slider */}
          <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h2 className="text-lg font-semibold text-white">
                  Postura Difensiva Semplificata (Slider Interattivi)
                </h2>
                <p className="text-sm text-slate-300 mt-1">
                  Muovi lo slider principale per impostare l&apos;intera infrastruttura, oppure regola le 4 macro-aree aziendali.
                </p>
              </div>
              {isBlindTrainee && (
                <span className="px-3 py-1.5 rounded-xl bg-amber-500/15 border border-amber-500/40 text-amber-200 text-xs font-bold">
                  SOLA LETTURA (BLIND SOC)
                </span>
              )}
            </div>

            <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800">
              <RangeSlider
                label="Livello Sicurezza Infrastruttura"
                value={masterLevel}
                steps={MASTER_POSTURE_STEPS}
                accent={masterLevel >= 2 ? 'emerald' : masterLevel === 1 ? 'amber' : 'rose'}
                disabled={isBlindTrainee || defenseBusy}
                onChange={handleMasterPostureSlider}
              />
            </div>

            {/* 4 Macro-Area Sliders */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              {MACRO_AREAS.map((area) => {
                const areaLvl = computeMacroLevel(area, defenses);
                const areaDesc = area.levelTargets[areaLvl]?.desc;
                const activeCount = defenses.filter(
                  (d) => area.controlIds.includes(d.id) && d.enabled
                ).length;

                return (
                  <div
                    key={area.id}
                    className="p-5 rounded-xl bg-slate-900/65 border border-slate-800 space-y-2"
                  >
                    <RangeSlider
                      label={`${area.title} (${activeCount}/${area.controlIds.length} attivi)`}
                      value={areaLvl}
                      steps={MACRO_LEVEL_STEPS}
                      valueLabel={`Livello L${areaLvl}`}
                      description={areaDesc}
                      accent={area.accent}
                      disabled={isBlindTrainee || defenseBusy}
                      onChange={(lvl) => handleMacroAreaSlider(area, lvl)}
                    />
                  </div>
                );
              })}
            </div>
          </div>

          {/* Expandable Accordion for 16 Granular Controls */}
          <div className="rounded-2xl bg-[#0b1220] border border-slate-800 overflow-hidden">
            <button
              type="button"
              onClick={() => setGranularOpen((v) => !v)}
              className="w-full px-6 py-4 flex items-center justify-between gap-4 text-left hover:bg-slate-900/40 transition"
            >
              <div>
                <h3 className="text-base font-semibold text-white">
                  Configurazione granulare (16 controlli)
                </h3>
                <p className="text-xs text-slate-400">
                  Attiva, disattiva e imposta manualmente il livello L1–L3 di ciascuno dei 16 controlli difensivi
                </p>
              </div>
              <div className="flex items-center gap-2 text-sm font-semibold text-cyan-300 shrink-0">
                <span>{granularOpen ? 'Comprimi' : 'Espandi 16 controlli'}</span>
                {granularOpen ? <ChevronUp className="w-5 h-5" /> : <ChevronDown className="w-5 h-5" />}
              </div>
            </button>

            {granularOpen && (
              <div className="p-5 pt-3 border-t border-slate-800 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
                {defenses.map((df) => (
                  <div
                    key={df.id}
                    className={`p-4 rounded-xl border transition flex flex-col justify-between gap-3 ${
                      df.enabled
                        ? 'bg-emerald-950/15 border-emerald-500/40'
                        : 'bg-slate-900/60 border-slate-800'
                    }`}
                  >
                    <div>
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <span className="text-xs font-mono uppercase text-cyan-400">
                            {df.category}
                          </span>
                          <h4 className="text-sm font-bold text-white mt-0.5">{df.name}</h4>
                        </div>
                        <button
                          disabled={isBlindTrainee}
                          onClick={() => handleToggleDefense(df.id, !df.enabled, df.level)}
                          className={`px-2.5 py-1 rounded-lg text-xs font-bold border disabled:opacity-60 ${
                            df.enabled
                              ? 'bg-emerald-500/20 text-emerald-200 border-emerald-500/40'
                              : 'bg-slate-800 text-slate-300 border-slate-700'
                          }`}
                        >
                          {df.enabled ? 'ATTIVA' : 'OFF'}
                        </button>
                      </div>
                      <p className="text-xs text-slate-300 mt-2 leading-relaxed">{df.description}</p>
                    </div>

                    <div className="space-y-2 pt-3 border-t border-slate-800/80">
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-slate-400">Maturità:</span>
                        <div className="flex gap-1.5">
                          {[1, 2, 3].map((lvl) => (
                            <button
                              key={lvl}
                              disabled={isBlindTrainee}
                              onClick={() => handleToggleDefense(df.id, df.enabled, lvl)}
                              className={`px-2 py-0.5 rounded font-mono disabled:opacity-60 ${
                                df.level === lvl
                                  ? 'bg-cyan-500/30 text-cyan-200 border border-cyan-500/45 font-bold'
                                  : 'bg-slate-950 text-slate-400 border border-slate-800'
                              }`}
                            >
                              L{lvl}
                            </button>
                          ))}
                        </div>
                      </div>
                      <div className="flex justify-between text-xs font-mono text-slate-400">
                        <span>MTTD -{df.mttd_reduction_pct}%</span>
                        <span>MTTR -{df.mttr_reduction_pct}%</span>
                        <span>{df.monthly_cost_eur}€/m</span>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* SUBTAB 3: CONFIG A vs CONFIG B COMPARATOR */}
      {subTab === 'compare' && !isBlindTrainee && (
        <div className="space-y-5">
          <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-4">
            <div>
              <h2 className="text-lg font-bold text-white">
                Confronto Deterministico: Rete Non Protetta (Config A) vs Hardened (Config B)
              </h2>
              <p className="text-sm text-slate-300 mt-1">
                Esegue lo stesso attacco in parallelo su due cloni per misurare il valore reale di EDR, MFA, PAM, Segmentazione e Backup WORM.
              </p>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-sm">
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Scenario</label>
                <select
                  value={cmpAttackId}
                  onChange={(e) => setCmpAttackId(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-slate-100"
                >
                  {attacks.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Sorgente</label>
                <select
                  value={cmpSrcId}
                  onChange={(e) => setCmpSrcId(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-slate-100"
                >
                  {devices.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name} ({d.ip})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Bersaglio</label>
                <select
                  value={cmpDstId}
                  onChange={(e) => setCmpDstId(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-slate-100"
                >
                  {devices
                    .filter((d) => d.device_type !== 'internet')
                    .map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.name} ({d.ip})
                      </option>
                    ))}
                </select>
              </div>
              <div className="flex items-end">
                <button
                  onClick={handleRunCompare}
                  disabled={cmpLoading}
                  className="w-full py-2.5 px-4 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-bold flex items-center justify-center gap-2 transition"
                >
                  <Play className="w-4 h-4" />
                  {cmpLoading ? 'Analisi...' : 'Confronta A vs B'}
                </button>
              </div>
            </div>
          </div>

          {cmpResult && (
            <div className="space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="p-5 rounded-2xl bg-emerald-950/20 border border-emerald-500/40">
                  <div className="text-xs text-emerald-300 font-semibold">Nodi Protetti</div>
                  <div className="text-3xl font-bold font-mono text-white mt-1">
                    {cmpResult.devices_saved}
                  </div>
                </div>
                <div className="p-5 rounded-2xl bg-emerald-950/20 border border-emerald-500/40">
                  <div className="text-xs text-emerald-300 font-semibold">Risparmio Stimato</div>
                  <div className="text-3xl font-bold font-mono text-emerald-300 mt-1">
                    {cmpResult.cost_saved_eur.toLocaleString('it-IT')} €
                  </div>
                </div>
                <div className="p-5 rounded-2xl bg-[#0b1220] border border-slate-800">
                  <div className="text-xs text-cyan-300 font-semibold">Riduzione MTTD</div>
                  <div className="text-3xl font-bold font-mono text-white mt-1">
                    -{cmpResult.mttd_improvement_hours}h
                  </div>
                </div>
                <div className="p-5 rounded-2xl bg-[#0b1220] border border-slate-800">
                  <div className="text-xs text-cyan-300 font-semibold">Riduzione MTTR</div>
                  <div className="text-3xl font-bold font-mono text-white mt-1">
                    -{cmpResult.mttr_improvement_hours}h
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                <div className="lg:col-span-6 grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
                  {[
                    { title: cmpResult.config_a_name, rep: cmpResult.config_a_report, bad: true },
                    { title: cmpResult.config_b_name, rep: cmpResult.config_b_report, bad: false },
                  ].map((col, idx) => (
                    <div
                      key={idx}
                      className={`p-5 rounded-2xl border space-y-3 ${
                        col.bad
                          ? 'bg-red-950/15 border-red-500/40'
                          : 'bg-emerald-950/15 border-emerald-500/40'
                      }`}
                    >
                      <div className="flex items-center gap-2 font-bold text-white">
                        {col.bad ? (
                          <Activity className="w-5 h-5 text-red-400 shrink-0" />
                        ) : (
                          <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
                        )}
                        <span className="leading-snug">{col.title}</span>
                      </div>
                      <div className="space-y-2 pt-2 font-mono text-xs">
                        <div className="flex justify-between">
                          <span className="text-slate-400">Compromessi:</span>
                          <span className="text-white font-bold">{col.rep.compromised_devices}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">Servizi Down:</span>
                          <span className="text-white">
                            {col.rep.unavailable_services}/{col.rep.total_services}
                          </span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">Record Coinvolti:</span>
                          <span className="text-white">
                            {col.rep.affected_data_records.toLocaleString('it-IT')}
                          </span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">MTTD / Outage:</span>
                          <span className="text-white">
                            {col.rep.mttd_hours}h / {col.rep.outage_duration_hours}h
                          </span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">Costo Stimato:</span>
                          <span className={col.bad ? 'text-red-300 font-bold' : 'text-emerald-300 font-bold'}>
                            {col.rep.estimated_cost_eur.toLocaleString('it-IT')} €
                          </span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>

                <div className="lg:col-span-6 p-5 rounded-2xl bg-[#0b1220] border border-slate-800">
                  <h3 className="text-base font-bold text-white mb-3">Confronto Grafico Impatto</h3>
                  <EChart option={cmpChartOption} height={250} />
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
