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
  Volume2,
  Zap,
} from 'lucide-react';
import { api } from '../../api/client';
import { STATUS_STYLES } from '../../components/DeviceIcon';
import { EChart } from '../../components/EChart';
import { useCyberStore } from '../../store/useCyberStore';
import type { ComparisonResult } from '../../types/cyber';
import { DebriefPanel } from './DebriefPanel';

export const SocDefenseView: React.FC = () => {
  const { simState, attacks, classroom, applySimState, revealRoom, setToast, setError } = useCyberStore();
  const [subTab, setSubTab] = useState<'soc' | 'defenses' | 'compare'>('soc');

  const isBlindTrainee = Boolean(classroom?.role === 'trainee' && !classroom.revealed);
  const isInstructor = classroom?.role === 'instructor';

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

  // Synchronize and clear transient UI state across resets / epoch transitions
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
  const currentNoise = ((simState?.noise_level || classroom?.noise_level || 'off') as
    | 'off'
    | 'low'
    | 'medium'
    | 'high');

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

  const handleNoiseChange = async (lvl: 'off' | 'low' | 'medium' | 'high') => {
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
      setToast(`Alert ${alertId} aggiornato a "${action}"`);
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
      applySimState(await api.getState());
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore aggiornamento difesa');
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
      tooltip: { trigger: 'axis', backgroundColor: '#0f172a', borderColor: '#334155', textStyle: { color: '#e2e8f0' } },
      legend: { data: ['Config A (Unprotected)', 'Config B (Hardened)'], textStyle: { color: '#cbd5e1', fontSize: 11 } },
      grid: { top: 32, right: 20, bottom: 26, left: 48 },
      xAxis: {
        type: 'category',
        data: ['Dispositivi Colpiti', 'Servizi Down', 'MTTD (h)', 'MTTR (h)'],
        axisLabel: { color: '#94a3b8', fontSize: 11 },
      },
      yAxis: {
        type: 'value',
        axisLabel: { color: '#94a3b8', fontSize: 10 },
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

  return (
    <div className="space-y-4">
      {/* Sub-navigation */}
      <div className="p-3 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1.5 bg-slate-900 p-1 rounded-lg border border-slate-800">
          {[
            { id: 'soc', label: `SOC Console (${alerts.length} Alert)`, icon: ShieldAlert },
            { id: 'defenses', label: `Sistema di Difesa (${defenses.filter((d) => d.enabled).length}/16)`, icon: ShieldCheck },
            ...(!isBlindTrainee
              ? [{ id: 'compare', label: 'Confronto Config A vs B', icon: GitCompare }]
              : []),
          ].map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                onClick={() => setSubTab(t.id as typeof subTab)}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition ${
                  subTab === t.id
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5" /> {t.label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          {!isBlindTrainee && (
            <div className="flex items-center gap-1 bg-slate-900 px-2 py-1 rounded-lg border border-slate-800">
              <Volume2 className="w-3.5 h-3.5 text-amber-400" />
              <span className="text-[11px] text-slate-400 hidden sm:inline">Noise:</span>
              {(['off', 'low', 'medium', 'high'] as const).map((lvl) => (
                <button
                  key={lvl}
                  onClick={() => handleNoiseChange(lvl)}
                  className={`px-1.5 py-0.5 rounded text-[10px] font-mono uppercase ${
                    currentNoise === lvl
                      ? 'bg-amber-500/25 text-amber-200 border border-amber-500/40 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {lvl}
                </button>
              ))}
            </div>
          )}
          <button
            onClick={handleVulnScan}
            className="px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-300 font-semibold flex items-center gap-1.5"
          >
            <Radar className="w-3.5 h-3.5" /> Vulnerability Scan
          </button>
          <button
            onClick={handleSoarContain}
            className="px-3 py-1.5 rounded-lg bg-violet-600/25 hover:bg-violet-600/35 border border-violet-500/40 text-violet-200 font-semibold flex items-center gap-1.5"
          >
            <Zap className="w-3.5 h-3.5" /> SOAR Auto-Containment
          </button>
          {isInstructor && !classroom?.revealed && (
            <button
              onClick={() => void revealRoom()}
              className="px-3 py-1.5 rounded-lg bg-emerald-600/25 hover:bg-emerald-600/35 border border-emerald-500/40 text-emerald-200 font-semibold flex items-center gap-1.5"
            >
              <Eye className="w-3.5 h-3.5" /> Reveal Debriefing
            </button>
          )}
          {!isBlindTrainee && (
            <div className="flex items-center gap-1">
              <button
                onClick={() => handleExportReport('md')}
                className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300 font-semibold flex items-center gap-1"
                title="Esporta Incident Report in Markdown"
              >
                <FileText className="w-3.5 h-3.5" /> .MD
              </button>
              <button
                onClick={() => handleExportReport('json')}
                className="px-2 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 font-semibold flex items-center gap-1"
                title="Esporta Incident Report in JSON"
              >
                <Download className="w-3.5 h-3.5" /> JSON
              </button>
            </div>
          )}
        </div>
      </div>

      {scanResultMsg && (
        <div className="px-3.5 py-2 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex justify-between">
          <span>{scanResultMsg}</span>
          <button onClick={() => setScanResultMsg(null)} className="text-amber-300 font-bold">✕</button>
        </div>
      )}

      {/* SUBTAB 1: SOC CONSOLE */}
      {subTab === 'soc' && (
        <div className="space-y-4">
          {classroom?.scorecard && (
            <DebriefPanel
              scorecard={classroom.scorecard}
              classroom={classroom}
              onError={(msg) => setError(msg)}
              onToast={(msg) => setToast(msg)}
            />
          )}

          {activeCollaterals.length > 0 && (
            <div className="p-3 rounded-xl bg-amber-950/25 border border-amber-500/40 space-y-2">
              <div className="flex items-center justify-between text-xs font-bold text-amber-300">
                <span className="flex items-center gap-1.5">
                  <AlertTriangle className="w-4 h-4 text-amber-400" />
                  Danno Collaterale Attivo ({activeCollaterals.length}) — Costo downtime stimato:{' '}
                  {(simState?.risk_report?.collateral_downtime_cost_eur ?? 0).toLocaleString('it-IT')} €
                </span>
              </div>
              <div className="space-y-1.5">
                {activeCollaterals.map((ce) => (
                  <div
                    key={ce.id}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-950/70 border border-amber-500/25 flex flex-wrap items-center justify-between gap-2 text-[11px]"
                  >
                    <div className="text-slate-200">
                      <span className="font-mono text-amber-300 uppercase mr-1.5">[{ce.action_type}]</span>
                      {ce.summary}
                      {ce.affected_tenants.length > 0 && (
                        <span className="ml-2 text-indigo-300 font-mono">
                          Tenant: {ce.affected_tenants.join(', ')}
                        </span>
                      )}
                    </div>
                    {(ce.action_type === 'isolate_host' || ce.action_type === 'isolate') && (
                      <button
                        onClick={() => handleUnisolate(ce.target_id)}
                        className="px-2 py-0.5 rounded bg-emerald-500/20 hover:bg-emerald-500/35 border border-emerald-500/40 text-emerald-200 text-[10px] font-semibold flex items-center gap-1"
                      >
                        <RotateCcw className="w-3 h-3" /> Rollback Isolamento
                      </button>
                    )}
                    {ce.action_type === 'block_ngfw' && (
                      <button
                        onClick={() => handleUnblock(ce.target_id, 'ngfw-01')}
                        className="px-2 py-0.5 rounded bg-emerald-500/20 hover:bg-emerald-500/35 border border-emerald-500/40 text-emerald-200 text-[10px] font-semibold flex items-center gap-1"
                      >
                        <RotateCcw className="w-3 h-3" /> Rimuovi Regola NGFW
                      </button>
                    )}
                    {ce.action_type === 'disable_account' && ce.target_id.includes(':') && (
                      <button
                        onClick={() => {
                          const [devId, ...uParts] = ce.target_id.split(':');
                          void handleEnableAcct(devId, uParts.join(':'));
                        }}
                        className="px-2 py-0.5 rounded bg-emerald-500/20 hover:bg-emerald-500/35 border border-emerald-500/40 text-emerald-200 text-[10px] font-semibold flex items-center gap-1"
                      >
                        <RotateCcw className="w-3 h-3" /> Riabilita Account
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Active Response Playbooks Bar */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
            {/* Endpoint Isolate / Restore */}
            <div className="p-3.5 rounded-xl bg-[#0b1220] border border-slate-800 space-y-2 text-xs">
              <div className="font-bold text-slate-200 flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5 text-violet-400" /> EDR / NAC Contenimento Host
              </div>
              <select
                value={actionDeviceId}
                onChange={(e) => setActionDeviceId(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700"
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
                  className="py-1.5 rounded bg-violet-600/25 hover:bg-violet-600/40 border border-violet-500/40 text-violet-200 font-semibold"
                >
                  Isola Endpoint
                </button>
                <button
                  onClick={() => handleRestore(actionDeviceId)}
                  className="py-1.5 rounded bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/40 text-emerald-300 font-semibold flex items-center justify-center gap-1"
                >
                  <RefreshCw className="w-3 h-3" /> Ripristina
                </button>
              </div>
            </div>

            {/* Firewall Block */}
            <div className="p-3.5 rounded-xl bg-[#0b1220] border border-slate-800 space-y-2 text-xs">
              <div className="font-bold text-slate-200 flex items-center gap-1.5">
                <Shield className="w-3.5 h-3.5 text-red-400" /> Regola Blocco Emergenza NGFW
              </div>
              <div className="grid grid-cols-3 gap-1.5 font-mono">
                <input
                  value={blockSrc}
                  onChange={(e) => setBlockSrc(e.target.value)}
                  placeholder="Src IP/CIDR"
                  className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700"
                />
                <input
                  value={blockDst}
                  onChange={(e) => setBlockDst(e.target.value)}
                  placeholder="Dst CIDR"
                  className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700"
                />
                <input
                  value={blockPort}
                  onChange={(e) => setBlockPort(e.target.value)}
                  placeholder="Porta"
                  className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700"
                />
              </div>
              <button
                onClick={handleBlock}
                className="w-full py-1.5 rounded bg-red-600/25 hover:bg-red-600/35 border border-red-500/40 text-red-200 font-semibold"
              >
                Applica DENY Priority 1 su NGFW
              </button>
            </div>

            {/* Disable Compromised User */}
            <div className="p-3.5 rounded-xl bg-[#0b1220] border border-slate-800 space-y-2 text-xs">
              <div className="font-bold text-slate-200 flex items-center gap-1.5">
                <UserX className="w-3.5 h-3.5 text-amber-400" /> IAM Revoca / Disabilita Account
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                <select
                  value={acctDeviceId}
                  onChange={(e) => {
                    setAcctDeviceId(e.target.value);
                    const dev = devices.find((d) => d.id === e.target.value);
                    if (dev?.users[0]) setAcctUser(dev.users[0].username);
                  }}
                  className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700"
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
                  className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 font-mono"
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
                className="w-full py-1.5 rounded bg-amber-600/25 hover:bg-amber-600/35 border border-amber-500/40 text-amber-200 font-semibold"
              >
                Disabilita Account & Revoca Sessioni
              </button>
            </div>
          </div>

          {/* Compromised / Affected Nodes Strip */}
          {affectedDevices.length > 0 && (
            <div className="p-3 rounded-xl bg-red-950/15 border border-red-500/30 flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-bold text-red-300 flex items-center gap-1.5">
                <AlertTriangle className="w-4 h-4" /> Dispositivi Impattati ({affectedDevices.length}):
              </div>
              <div className="flex flex-wrap gap-2">
                {affectedDevices.map((d) => (
                  <div
                    key={d.id}
                    className={`px-2 py-1 rounded-lg border text-[11px] flex items-center gap-2 ${
                      STATUS_STYLES[d.status].badge
                    }`}
                  >
                    <span className="font-semibold">{d.name}</span>
                    {d.status !== 'isolated' ? (
                      <button
                        onClick={() => handleIsolate(d.id)}
                        className="px-1.5 py-0.5 rounded bg-violet-500/30 hover:bg-violet-500/50 text-violet-100 text-[10px]"
                      >
                        Isola
                      </button>
                    ) : (
                      <>
                        <button
                          onClick={() => handleUnisolate(d.id)}
                          className="px-1.5 py-0.5 rounded bg-cyan-500/30 hover:bg-cyan-500/50 text-cyan-100 text-[10px] flex items-center gap-1"
                        >
                          <Unlock className="w-2.5 h-2.5" /> Rimuovi Isolamento
                        </button>
                        <button
                          onClick={() => handleRestore(d.id)}
                          className="px-1.5 py-0.5 rounded bg-emerald-500/30 hover:bg-emerald-500/50 text-emerald-100 text-[10px]"
                        >
                          Ripristina Backup
                        </button>
                      </>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Reversible Firewall & Account Actions */}
          {(emergencyFwRules.length > 0 || disabledAccounts.length > 0) && (
            <div className="p-3 rounded-xl bg-slate-900/70 border border-slate-800 flex flex-wrap items-center gap-2 text-[11px]">
              <span className="font-bold text-slate-300 mr-1">Contenimenti Reversibili Attivi:</span>
              {emergencyFwRules.map(({ firewallId, rule }) => (
                <div
                  key={`${firewallId}-${rule.id}`}
                  className="px-2 py-1 rounded-lg bg-red-950/30 border border-red-500/30 text-red-200 flex items-center gap-2"
                >
                  <span className="font-mono">
                    {rule.id}: {rule.src_cidr}→{rule.dst_cidr}:{rule.port}
                  </span>
                  <button
                    onClick={() => handleUnblock(rule.id, firewallId)}
                    className="px-1.5 py-0.5 rounded bg-emerald-500/25 hover:bg-emerald-500/40 text-emerald-200 text-[10px] font-semibold"
                  >
                    Rimuovi Regola
                  </button>
                </div>
              ))}
              {disabledAccounts.map((acc) => (
                <div
                  key={`${acc.deviceId}-${acc.username}`}
                  className="px-2 py-1 rounded-lg bg-amber-950/30 border border-amber-500/30 text-amber-200 flex items-center gap-2"
                >
                  <span className="font-mono">
                    {acc.username}@{acc.deviceId} (disabled)
                  </span>
                  <button
                    onClick={() => handleEnableAcct(acc.deviceId, acc.username)}
                    className="px-1.5 py-0.5 rounded bg-emerald-500/25 hover:bg-emerald-500/40 text-emerald-200 text-[10px] font-semibold"
                  >
                    Riabilita Account
                  </button>
                </div>
              ))}
            </div>
          )}

          {/* Alerts + Incidents + System Logs */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Alerts Triage */}
            <div className="lg:col-span-7 p-4 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-col h-[460px]">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <h3 className="text-sm font-bold text-white">SIEM / EDR / IDS Alert Queue</h3>
                <div className="flex items-center gap-2">
                  <select
                    value={toolFilter}
                    onChange={(e) => setToolFilter(e.target.value)}
                    className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-xs"
                  >
                    {['Tutti', 'SIEM', 'EDR', 'IDS', 'IPS', 'WAF', 'NDR', 'Firewall', 'VulnScanner', 'SOAR'].map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                  <input
                    value={incidentTitle}
                    onChange={(e) => setIncidentTitle(e.target.value)}
                    className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-xs w-44"
                  />
                  <button
                    onClick={handleOpenIncident}
                    className="px-2.5 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold"
                  >
                    Apri Incidente
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 mb-2.5 text-[10px]">
                {[
                  { id: 'Tutti', label: 'Tutti' },
                  { id: 'open', label: 'Open' },
                  { id: 'investigating', label: 'Investigating' },
                  { id: 'escalated_tp', label: 'Escalated TP' },
                  { id: 'dismissed_fp', label: 'Dismissed FP' },
                ].map((f) => (
                  <button
                    key={f.id}
                    onClick={() => setTriageFilter(f.id)}
                    className={`px-2 py-0.5 rounded font-semibold border ${
                      triageFilter === f.id
                        ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
                        : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>

              <div className="flex-1 overflow-y-auto space-y-2 pr-1">
                {filteredAlerts.length === 0 ? (
                  <div className="py-12 text-center text-xs text-slate-500">
                    Nessun alert registrato per il filtro selezionato.
                  </div>
                ) : (
                  filteredAlerts.map((al) => {
                    const checked = selectedAlerts.includes(al.id);
                    const tStatus = al.triage_status || 'open';
                    const hints = al.evidence_hints || {};
                    const hasHints = Object.keys(hints).length > 0;
                    const hintsOpen = Boolean(expandedHints[al.id]);
                    return (
                      <div
                        key={al.id}
                        className="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800 text-xs space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <label className="flex items-center gap-2 cursor-pointer min-w-0">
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
                            />
                            <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-950 text-cyan-400">
                              {al.source_tool}
                            </span>
                            <span
                              className={`font-mono text-[10px] px-1.5 py-0.5 rounded uppercase ${
                                al.severity === 'critical'
                                  ? 'bg-red-500/20 text-red-300'
                                  : al.severity === 'high'
                                  ? 'bg-orange-500/20 text-orange-300'
                                  : 'bg-cyan-500/15 text-cyan-300'
                              }`}
                            >
                              {al.severity}
                            </span>
                            <span className="font-semibold text-slate-100 truncate">{al.title}</span>
                          </label>
                          <div className="flex items-center gap-1.5 shrink-0">
                            {al.is_false_positive !== undefined && al.is_false_positive !== null && (
                              <span
                                className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold border ${
                                  al.is_false_positive
                                    ? 'bg-slate-800 text-slate-300 border-slate-700'
                                    : 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                                }`}
                              >
                                {al.is_false_positive ? 'FALSO POSITIVO' : 'VERO POSITIVO'}
                              </span>
                            )}
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                                tStatus === 'escalated_tp'
                                  ? 'bg-red-500/20 text-red-300'
                                  : tStatus === 'dismissed_fp'
                                  ? 'bg-emerald-500/15 text-emerald-300'
                                  : tStatus === 'investigating'
                                  ? 'bg-amber-500/20 text-amber-300'
                                  : 'bg-slate-950 text-slate-400'
                              }`}
                            >
                              {tStatus}
                            </span>
                          </div>
                        </div>
                        <p className="text-[11px] text-slate-400 pl-6">{al.description}</p>
                        <div className="pl-6 flex flex-wrap items-center justify-between gap-2">
                          <div className="font-mono text-[10px] text-slate-500 flex flex-wrap gap-3">
                            <span>{al.id}</span>
                            {al.source_ip && <span>SRC: {al.source_ip}</span>}
                            {al.target_ip && <span>DST: {al.target_ip}</span>}
                            {al.mitre_id && <span className="text-rose-400">{al.mitre_id}</span>}
                          </div>
                          <div className="flex items-center gap-1 text-[10px]">
                            <button
                              onClick={() => handleTriage(al.id, 'investigating')}
                              className="px-1.5 py-0.5 rounded bg-amber-500/15 hover:bg-amber-500/30 border border-amber-500/30 text-amber-200 font-semibold"
                            >
                              Indaga
                            </button>
                            <button
                              onClick={() => handleTriage(al.id, 'escalated_tp')}
                              className="px-1.5 py-0.5 rounded bg-red-500/20 hover:bg-red-500/35 border border-red-500/40 text-red-200 font-semibold"
                            >
                              Conferma TP
                            </button>
                            <button
                              onClick={() => handleTriage(al.id, 'dismissed_fp')}
                              className="px-1.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 font-semibold"
                            >
                              Archivia FP
                            </button>
                            {hasHints && (
                              <button
                                onClick={() =>
                                  setExpandedHints((prev) => ({ ...prev, [al.id]: !prev[al.id] }))
                                }
                                className="px-1.5 py-0.5 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-cyan-200 font-semibold flex items-center gap-0.5"
                              >
                                Evidenze
                                {hintsOpen ? (
                                  <ChevronUp className="w-3 h-3" />
                                ) : (
                                  <ChevronDown className="w-3 h-3" />
                                )}
                              </button>
                            )}
                          </div>
                        </div>
                        {hasHints && hintsOpen && (
                          <div className="ml-6 p-2 rounded bg-slate-950 border border-slate-800 grid grid-cols-1 sm:grid-cols-2 gap-1 font-mono text-[10px] text-slate-300">
                            {Object.entries(hints).map(([k, v]) => (
                              <div key={k} className="truncate">
                                <span className="text-slate-500">{k}:</span>{' '}
                                <span className="text-cyan-300">{String(v)}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            {/* Incidents + System Logs */}
            <div className="lg:col-span-5 space-y-4">
              <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 h-[205px] flex flex-col">
                <h3 className="text-sm font-bold text-white mb-2">
                  Incidenti Aperti ({incidents.length})
                </h3>
                <div className="flex-1 overflow-y-auto space-y-2">
                  {incidents.length === 0 ? (
                    <div className="text-xs text-slate-500 py-6 text-center">
                      Nessun incidente correlato. Seleziona degli alert e clicca &quot;Apri Incidente&quot;.
                    </div>
                  ) : (
                    incidents.map((inc) => (
                      <div key={inc.id} className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 text-xs">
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
                            className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-700 text-[10px] text-cyan-300"
                          >
                            <option value="open">open</option>
                            <option value="investigating">investigating</option>
                            <option value="contained">contained</option>
                            <option value="eradicated">eradicated</option>
                            <option value="recovered">recovered</option>
                          </select>
                        </div>
                        <div className="text-[10px] text-slate-400 mt-1">
                          Host: {inc.affected_devices.join(', ') || 'N/D'} • Alert: {inc.alert_ids.length}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 h-[209px] flex flex-col">
                <div className="flex items-center gap-1.5 text-sm font-bold text-white mb-2">
                  <Terminal className="w-4 h-4 text-emerald-400" />
                  <span>Log di Sistema & Telemetria SIEM</span>
                </div>
                <div className="flex-1 overflow-y-auto bg-black/50 rounded-lg p-2 font-mono text-[10px] space-y-1 border border-slate-800/80">
                  {logs.length === 0 ? (
                    <div className="text-slate-600">In attesa di eventi telemetrici...</div>
                  ) : (
                    logs.map((lg, i) => (
                      <div key={i} className="text-slate-300 leading-tight">
                        <span className="text-cyan-400">[T+{lg.tick}]</span>{' '}
                        <span className="text-amber-300">[{lg.tool}]</span>{' '}
                        <span className="text-slate-500">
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
        </div>
      )}

      {/* SUBTAB 2: 16 DEFENSES */}
      {subTab === 'defenses' && (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-bold text-white">Controlli di Sicurezza Enterprise (16)</h2>
              <p className="text-xs text-slate-400">
                Ogni controllo attiva/disattiva logiche reali nel SimulationEngine, riduce MTTD/MTTR e blocca le categorie di attacco corrispondenti.
              </p>
            </div>
            <div className="flex items-center gap-2">
              {isBlindTrainee ? (
                <span className="px-2.5 py-1 rounded-lg bg-amber-500/15 border border-amber-500/40 text-amber-300 text-xs font-bold">
                  SOLA LETTURA (BLIND SOC)
                </span>
              ) : (
                <>
                  <button
                    onClick={async () => {
                      await api.applyDefensePreset('unprotected');
                      applySimState(await api.getState());
                      setToast('Configurazione A (Minimal Baseline) applicata');
                    }}
                    className="px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-300 text-xs font-semibold"
                  >
                    Preset Minimo (Config A)
                  </button>
                  <button
                    onClick={async () => {
                      await api.applyDefensePreset('hardened');
                      applySimState(await api.getState());
                      setToast('Configurazione B (Hardened Enterprise) applicata');
                    }}
                    className="px-3 py-1.5 rounded-lg bg-emerald-600/25 hover:bg-emerald-600/35 border border-emerald-500/40 text-emerald-300 text-xs font-semibold"
                  >
                    Preset Hardened (Config B)
                  </button>
                </>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
            {defenses.map((df) => (
              <div
                key={df.id}
                className={`p-3.5 rounded-xl border transition flex flex-col justify-between gap-3 ${
                  df.enabled
                    ? 'bg-emerald-950/15 border-emerald-500/40'
                    : 'bg-[#0b1220] border-slate-800'
                }`}
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="text-[10px] font-mono uppercase text-cyan-400">{df.category}</span>
                      <h3 className="text-xs font-bold text-white mt-0.5">{df.name}</h3>
                    </div>
                    <button
                      disabled={isBlindTrainee}
                      onClick={() => handleToggleDefense(df.id, !df.enabled, df.level)}
                      className={`px-2 py-0.5 rounded text-[10px] font-bold border disabled:opacity-60 ${
                        df.enabled
                          ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                          : 'bg-slate-800 text-slate-400 border-slate-700'
                      }`}
                    >
                      {df.enabled ? 'ATTIVA' : 'OFF'}
                    </button>
                  </div>
                  <p className="text-[11px] text-slate-400 mt-1.5 leading-snug">{df.description}</p>
                </div>

                <div className="space-y-2 pt-2 border-t border-slate-800/70">
                  <div className="flex items-center justify-between text-[10px]">
                    <span className="text-slate-400">Livello Maturità:</span>
                    <div className="flex gap-1">
                      {[1, 2, 3].map((lvl) => (
                        <button
                          key={lvl}
                          disabled={isBlindTrainee}
                          onClick={() => handleToggleDefense(df.id, df.enabled, lvl)}
                          className={`px-1.5 py-0.5 rounded font-mono disabled:opacity-60 ${
                            df.level === lvl
                              ? 'bg-cyan-500/30 text-cyan-200 border border-cyan-500/40'
                              : 'bg-slate-900 text-slate-500'
                          }`}
                        >
                          L{lvl}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="flex justify-between text-[10px] font-mono text-slate-400">
                    <span>MTTD -{df.mttd_reduction_pct}%</span>
                    <span>MTTR -{df.mttr_reduction_pct}%</span>
                    <span>{df.monthly_cost_eur}€/m</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* SUBTAB 3: CONFIG A vs CONFIG B COMPARATOR */}
      {subTab === 'compare' && !isBlindTrainee && (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 space-y-3">
            <div>
              <h2 className="text-base font-bold text-white">
                Comparatore Deterministico: Rete Non Protetta (Config A) vs Hardened (Config B)
              </h2>
              <p className="text-xs text-slate-400">
                Esegue lo stesso attacco in parallelo su due cloni dell&apos;infrastruttura per misurare l&apos;impatto reale di Segmentazione, EDR, MFA, PAM e Backup Immutabili.
              </p>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
              <div>
                <label className="text-slate-400">Scenario di Attacco</label>
                <select
                  value={cmpAttackId}
                  onChange={(e) => setCmpAttackId(e.target.value)}
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700"
                >
                  {attacks.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="text-slate-400">Sorgente</label>
                <select
                  value={cmpSrcId}
                  onChange={(e) => setCmpSrcId(e.target.value)}
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700"
                >
                  {devices.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name} ({d.ip})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="text-slate-400">Bersaglio Iniziale</label>
                <select
                  value={cmpDstId}
                  onChange={(e) => setCmpDstId(e.target.value)}
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700"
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
                  className="w-full py-2 px-3 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold flex items-center justify-center gap-1.5"
                >
                  <Play className="w-3.5 h-3.5" />
                  {cmpLoading ? 'Analisi in corso...' : 'Esegui Confronto A vs B'}
                </button>
              </div>
            </div>
          </div>

          {cmpResult && (
            <div className="space-y-4">
              {/* Delta KPIs */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className="p-3.5 rounded-xl bg-emerald-950/20 border border-emerald-500/40">
                  <div className="text-[11px] text-emerald-300">Sistemi Protetti / Salvati</div>
                  <div className="text-2xl font-bold font-mono text-white mt-1">
                    {cmpResult.devices_saved} nodi
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-emerald-950/20 border border-emerald-500/40">
                  <div className="text-[11px] text-emerald-300">Risparmio Economico Stimato</div>
                  <div className="text-2xl font-bold font-mono text-emerald-300 mt-1">
                    {cmpResult.cost_saved_eur.toLocaleString('it-IT')} €
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-[#0b1220] border border-slate-800">
                  <div className="text-[11px] text-cyan-300">Miglioramento MTTD</div>
                  <div className="text-2xl font-bold font-mono text-white mt-1">
                    -{cmpResult.mttd_improvement_hours} ore
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-[#0b1220] border border-slate-800">
                  <div className="text-[11px] text-cyan-300">Miglioramento MTTR</div>
                  <div className="text-2xl font-bold font-mono text-white mt-1">
                    -{cmpResult.mttr_improvement_hours} ore
                  </div>
                </div>
              </div>

              {/* Side by side + Chart */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                <div className="lg:col-span-6 grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  {[
                    { title: cmpResult.config_a_name, rep: cmpResult.config_a_report, bad: true },
                    { title: cmpResult.config_b_name, rep: cmpResult.config_b_report, bad: false },
                  ].map((col, idx) => (
                    <div
                      key={idx}
                      className={`p-4 rounded-xl border space-y-2 ${
                        col.bad
                          ? 'bg-red-950/15 border-red-500/40'
                          : 'bg-emerald-950/15 border-emerald-500/40'
                      }`}
                    >
                      <div className="flex items-center gap-1.5 font-bold text-white">
                        {col.bad ? (
                          <Activity className="w-4 h-4 text-red-400 shrink-0" />
                        ) : (
                          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                        )}
                        <span className="leading-tight">{col.title}</span>
                      </div>
                      <div className="space-y-1.5 pt-2 font-mono text-[11px]">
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
                          <span className="text-white">{col.rep.affected_data_records.toLocaleString('it-IT')}</span>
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

                <div className="lg:col-span-6 p-4 rounded-xl bg-[#0b1220] border border-slate-800">
                  <h3 className="text-sm font-bold text-white mb-2">Confronto Grafico Impatto</h3>
                  <EChart option={cmpChartOption} height={240} />
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
