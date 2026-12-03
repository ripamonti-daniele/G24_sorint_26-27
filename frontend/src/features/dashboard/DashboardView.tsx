import React, { useEffect, useMemo, useState } from 'react';
import type { EChartsOption } from 'echarts';
import {
  AlertTriangle,
  ArrowRight,
  ChevronDown,
  ChevronUp,
  Compass,
  Crosshair,
  Euro,
  HeartPulse,
  Network,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { EChart } from '../../components/EChart';
import { useCyberStore } from '../../store/useCyberStore';

const TENANT_LABELS: Record<string, { title: string; role: string }> = {
  'sorint-core': { title: 'SORINT.lab Core', role: 'Management, SOC & Shared Data Center' },
  'tenant-alpha': { title: 'Tenant Alpha', role: 'Cliente Retail & E-Commerce' },
  'tenant-beta': { title: 'Tenant Beta', role: 'Cliente Finance & ERP Critico' },
};

export const DashboardView: React.FC = () => {
  const { dashboard, simState, setActiveTab, classroom, uiMode } = useCyberStore();
  const isBlindTrainee = Boolean(classroom?.role === 'trainee' && !classroom.revealed);

  const [detailsOpen, setDetailsOpen] = useState<boolean>(uiMode === 'expert');

  useEffect(() => {
    setDetailsOpen(uiMode === 'expert');
  }, [uiMode]);

  const devices = simState?.topology.devices || [];
  const defenses = simState?.topology.defenses || [];
  const risk = simState?.risk_report || dashboard?.risk_report;

  const nonExtDevices = useMemo(
    () => devices.filter((d) => d.device_type !== 'internet'),
    [devices]
  );

  const healthyCount = useMemo(
    () => nonExtDevices.filter((d) => d.status === 'healthy').length,
    [nonExtDevices]
  );

  const networkHealthPct = useMemo(() => {
    if (nonExtDevices.length === 0) return 100;
    return Math.round((healthyCount / nonExtDevices.length) * 100);
  }, [healthyCount, nonExtDevices.length]);

  const tenantSummaries = useMemo(() => {
    const tenantIds = Array.from(
      new Set([
        ...(dashboard?.tenants || ['sorint-core', 'tenant-alpha', 'tenant-beta']),
        ...nonExtDevices.map((d) => d.tenant_id).filter((t) => t && t !== 'external'),
      ])
    ).slice(0, 4);

    const slaMap = risk?.tenant_sla_status || {};

    return tenantIds.map((tid) => {
      const tDevices = nonExtDevices.filter((d) => d.tenant_id === tid);
      const tCompromised = tDevices.filter((d) =>
        ['compromised', 'encrypted', 'down'].includes(d.status)
      ).length;
      const tIsolated = tDevices.filter((d) => d.status === 'isolated').length;
      const tDegraded = tDevices.filter((d) =>
        ['degraded', 'exposed'].includes(d.status)
      ).length;
      const sla = slaMap[tid];
      const availability =
        sla?.availability_pct ??
        (tDevices.length > 0
          ? Math.round(
              tDevices.reduce((acc, d) => acc + (d.availability ?? 100), 0) / tDevices.length
            )
          : 100);
      const slaOk = sla ? sla.sla_ok : tCompromised === 0;
      const meta = TENANT_LABELS[tid] || { title: tid, role: 'Tenant MSP Isolabile' };

      return {
        id: tid,
        title: meta.title,
        role: meta.role,
        totalDevices: tDevices.length,
        compromised: tCompromised,
        isolated: tIsolated,
        degraded: tDegraded,
        availability,
        slaOk,
        collateralAffected: Boolean(sla?.collateral_affected),
      };
    });
  }, [dashboard?.tenants, nonExtDevices, risk?.tenant_sla_status]);

  const statusChartOption = useMemo<EChartsOption>(() => {
    const counts: Record<string, number> = {
      healthy: 0,
      compromised: 0,
      encrypted: 0,
      down: 0,
      degraded: 0,
      isolated: 0,
      exposed: 0,
    };
    nonExtDevices.forEach((d) => {
      counts[d.status] = (counts[d.status] || 0) + 1;
    });
    return {
      tooltip: {
        trigger: 'item',
        backgroundColor: '#0f172a',
        borderColor: '#334155',
        textStyle: { color: '#e2e8f0', fontSize: 13 },
      },
      legend: { bottom: 0, textStyle: { color: '#cbd5e1', fontSize: 12 } },
      series: [
        {
          name: 'Stato Nodi',
          type: 'pie',
          radius: ['48%', '74%'],
          center: ['50%', '42%'],
          itemStyle: { borderColor: '#0b1220', borderWidth: 2 },
          label: { show: false },
          data: [
            { value: counts.healthy, name: 'Sani', itemStyle: { color: '#10b981' } },
            { value: counts.compromised, name: 'Compromessi', itemStyle: { color: '#ef4444' } },
            { value: counts.encrypted, name: 'Cifrati', itemStyle: { color: '#f43f5e' } },
            { value: counts.down, name: 'Offline', itemStyle: { color: '#dc2626' } },
            {
              value: counts.degraded + counts.exposed,
              name: 'Degradati',
              itemStyle: { color: '#f59e0b' },
            },
            { value: counts.isolated, name: 'Isolati (SOC)', itemStyle: { color: '#8b5cf6' } },
          ].filter((x) => x.value > 0),
        },
      ],
    };
  }, [nonExtDevices]);

  const defenseBarOption = useMemo<EChartsOption>(() => {
    const catStats: Record<string, { enabled: number; total: number }> = {};
    defenses.forEach((d) => {
      if (!catStats[d.category]) catStats[d.category] = { enabled: 0, total: 0 };
      catStats[d.category].total += 1;
      if (d.enabled) catStats[d.category].enabled += 1;
    });
    const cats = Object.keys(catStats);
    return {
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#0f172a',
        borderColor: '#334155',
        textStyle: { color: '#e2e8f0', fontSize: 13 },
      },
      grid: { top: 20, right: 16, bottom: 34, left: 46 },
      xAxis: {
        type: 'category',
        data: cats,
        axisLabel: { color: '#cbd5e1', fontSize: 12 },
        axisLine: { lineStyle: { color: '#1e293b' } },
      },
      yAxis: {
        type: 'value',
        max: 100,
        axisLabel: { color: '#cbd5e1', fontSize: 12, formatter: '{value}%' },
        splitLine: { lineStyle: { color: '#1e293b' } },
      },
      series: [
        {
          name: 'Copertura %',
          type: 'bar',
          barWidth: '48%',
          itemStyle: { color: '#06b6d4', borderRadius: [6, 6, 0, 0] },
          data: cats.map((c) => Math.round((catStats[c].enabled / catStats[c].total) * 100)),
        },
      ],
    };
  }, [defenses]);

  if (!dashboard) {
    return (
      <div className="p-8 text-center text-base text-slate-300">
        Caricamento dati live dal Simulation Engine...
      </div>
    );
  }

  const compromisedTotal = dashboard.compromised_devices ?? 0;
  const estimatedCost = risk?.estimated_cost_eur ?? 0;

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Guided Hero Strip: "Da dove inizio?" */}
      {uiMode === 'guided' && (
        <div className="p-5 lg:p-6 rounded-2xl bg-gradient-to-r from-[#0d182d] via-[#0b1324] to-[#0f1d33] border border-cyan-500/30 space-y-4">
          {isBlindTrainee ? (
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-amber-300 font-semibold">
                  <ShieldAlert className="w-4 h-4" />
                  <span>Sessione Blind SOC Live — Aula {classroom?.room_code}</span>
                </div>
                <h2 className="text-xl font-bold text-white">
                  Incident Response Operativa in Corso
                </h2>
                <p className="text-sm text-slate-300 leading-relaxed max-w-2xl">
                  Controlla gli alert generati dai sensori SIEM/EDR nella SOC Console, isola i nodi compromessi ed evita danni collaterali ai tenant sani.
                </p>
              </div>
              <button
                onClick={() => setActiveTab('soc')}
                className="px-5 py-3 rounded-xl bg-amber-600 hover:bg-amber-500 text-white text-sm font-bold flex items-center gap-2 shadow-lg shadow-amber-950/40 transition"
              >
                <ShieldAlert className="w-5 h-5" />
                <span>Vai subito alla SOC Console</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-300 font-semibold">
                    <Compass className="w-4 h-4" />
                    <span>Da dove inizio?</span>
                  </div>
                  <h2 className="text-xl font-bold text-white mt-0.5">
                    3 passi per simulare e difendere l&apos;infrastruttura MSP
                  </h2>
                </div>
                <button
                  onClick={() => setActiveTab('tutorial')}
                  className="text-sm font-semibold text-cyan-300 hover:text-cyan-200 flex items-center gap-1"
                >
                  Guida completa <ArrowRight className="w-4 h-4" />
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {[
                  {
                    step: 'Passo 1',
                    title: '1. Guarda la rete',
                    desc: 'Esplora i server, le VLAN dei tenant e verifica i link L2/L3.',
                    icon: Network,
                    accent: 'hover:border-cyan-400/60',
                    iconColor: 'text-cyan-400',
                    tab: 'network-lab' as const,
                  },
                  {
                    step: 'Passo 2',
                    title: '2. Lancia uno scenario',
                    desc: 'Scegli un attacco consigliato e guardalo propagarsi step-by-step.',
                    icon: Crosshair,
                    accent: 'hover:border-rose-400/60',
                    iconColor: 'text-rose-400',
                    tab: 'simulator' as const,
                  },
                  {
                    step: 'Passo 3',
                    title: '3. Difendi nel SOC',
                    desc: 'Regola la postura con gli slider, gestisci gli alert e contieni gli host.',
                    icon: ShieldCheck,
                    accent: 'hover:border-emerald-400/60',
                    iconColor: 'text-emerald-400',
                    tab: 'soc' as const,
                  },
                ].map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.step}
                      onClick={() => setActiveTab(item.tab)}
                      className={`p-5 rounded-xl bg-[#09101f]/90 border border-slate-800 ${item.accent} text-left transition flex flex-col justify-between gap-3 group`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-mono uppercase text-slate-400">
                          {item.step}
                        </span>
                        <Icon className={`w-5 h-5 ${item.iconColor} group-hover:scale-110 transition`} />
                      </div>
                      <div>
                        <div className="text-base font-bold text-white flex items-center justify-between gap-2">
                          <span>{item.title}</span>
                          <ArrowRight className="w-4 h-4 text-slate-400 group-hover:text-white group-hover:translate-x-0.5 transition" />
                        </div>
                        <p className="text-sm text-slate-300 mt-1 leading-relaxed">{item.desc}</p>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Maximum 4 Large KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5">
        <button
          onClick={() => setActiveTab('network-lab')}
          className="text-left p-5 lg:p-6 rounded-2xl bg-[#0b1220] border border-slate-800 hover:border-cyan-500/45 transition group space-y-3"
        >
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-300">Salute Rete</span>
            <HeartPulse
              className={`w-5 h-5 ${
                networkHealthPct >= 85
                  ? 'text-emerald-400'
                  : networkHealthPct >= 60
                  ? 'text-amber-400'
                  : 'text-red-400'
              }`}
            />
          </div>
          <div
            className={`text-3xl lg:text-4xl font-bold font-mono ${
              networkHealthPct >= 85
                ? 'text-emerald-400'
                : networkHealthPct >= 60
                ? 'text-amber-300'
                : 'text-red-400'
            }`}
          >
            {networkHealthPct}%
          </div>
          <div className="text-sm text-slate-300">
            {dashboard.active_servers}/{dashboard.total_servers} server operativi · {dashboard.network_segments} VLAN
          </div>
        </button>

        <button
          onClick={() => setActiveTab('network-lab')}
          className="text-left p-5 lg:p-6 rounded-2xl bg-[#0b1220] border border-slate-800 hover:border-red-500/45 transition group space-y-3"
        >
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-300">Nodi Compromessi</span>
            <AlertTriangle
              className={`w-5 h-5 ${
                compromisedTotal > 0 ? 'text-red-400' : 'text-emerald-400'
              }`}
            />
          </div>
          <div
            className={`text-3xl lg:text-4xl font-bold font-mono ${
              compromisedTotal > 0 ? 'text-red-400' : 'text-white'
            }`}
          >
            {compromisedTotal}
          </div>
          <div className="text-sm text-slate-300">
            {dashboard.isolated_devices} isolati dal SOC su {dashboard.total_devices} asset
          </div>
        </button>

        <button
          onClick={() => setActiveTab('soc')}
          className="text-left p-5 lg:p-6 rounded-2xl bg-[#0b1220] border border-slate-800 hover:border-amber-500/45 transition group space-y-3"
        >
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-300">Alert Aperti</span>
            <ShieldAlert
              className={`w-5 h-5 ${
                dashboard.open_alerts_count > 0 ? 'text-amber-400' : 'text-cyan-400'
              }`}
            />
          </div>
          <div
            className={`text-3xl lg:text-4xl font-bold font-mono ${
              dashboard.open_alerts_count > 0 ? 'text-amber-300' : 'text-white'
            }`}
          >
            {dashboard.open_alerts_count}
          </div>
          <div className="text-sm text-slate-300">
            {dashboard.open_incidents_count} incidenti aperti · MTTD {dashboard.mttd_hours}h
          </div>
        </button>

        <button
          onClick={() => setActiveTab('risk')}
          className="text-left p-5 lg:p-6 rounded-2xl bg-[#0b1220] border border-slate-800 hover:border-emerald-500/45 transition group space-y-3"
        >
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-300">Impatto Stimato</span>
            <Euro
              className={`w-5 h-5 ${
                estimatedCost > 0 ? 'text-amber-400' : 'text-emerald-400'
              }`}
            />
          </div>
          <div
            className={`text-3xl lg:text-4xl font-bold font-mono ${
              estimatedCost > 50000
                ? 'text-red-400'
                : estimatedCost > 0
                ? 'text-amber-300'
                : 'text-emerald-400'
            }`}
          >
            {estimatedCost.toLocaleString('it-IT')} €
          </div>
          <div className="text-sm text-slate-300">
            Postura difensiva {dashboard.defense_posture_pct}% ({dashboard.enabled_defenses}/{dashboard.total_defenses})
          </div>
        </button>
      </div>

      {/* 2 Clean Main Blocks: Tenant Status + Primary Live Status Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Tenant Status Block */}
        <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-white">Stato dei 3 Tenant MSP</h2>
              <p className="text-sm text-slate-400">
                Continuità operativa e SLA per infrastruttura centrale e clienti gestiti
              </p>
            </div>
            <button
              onClick={() => setActiveTab('risk')}
              className="text-sm font-semibold text-cyan-300 hover:underline shrink-0"
            >
              Vedi SLA →
            </button>
          </div>

          <div className="space-y-3">
            {tenantSummaries.map((t) => (
              <div
                key={t.id}
                className={`p-4 rounded-xl border transition flex flex-wrap items-center justify-between gap-3 ${
                  !t.slaOk || t.compromised > 0
                    ? 'bg-red-950/15 border-red-500/40'
                    : t.collateralAffected || t.degraded > 0 || t.isolated > 0
                    ? 'bg-amber-950/15 border-amber-500/40'
                    : 'bg-slate-900/75 border-slate-800'
                }`}
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex items-center gap-2.5">
                    <span
                      className={`w-2.5 h-2.5 rounded-full shrink-0 ${
                        !t.slaOk || t.compromised > 0
                          ? 'bg-red-500'
                          : t.collateralAffected || t.degraded > 0 || t.isolated > 0
                          ? 'bg-amber-400'
                          : 'bg-emerald-400'
                      }`}
                    />
                    <span className="text-base font-bold text-white">{t.title}</span>
                    <span className="text-xs font-mono text-indigo-300">{t.id}</span>
                  </div>
                  <p className="text-sm text-slate-300 pl-5">{t.role}</p>
                </div>

                <div className="flex items-center gap-3 text-sm font-mono">
                  <div className="text-right">
                    <div className="font-bold text-white">{t.availability}%</div>
                    <div className="text-xs text-slate-400">
                      {t.compromised > 0
                        ? `${t.compromised} colpiti`
                        : t.isolated > 0
                        ? `${t.isolated} isolati`
                        : `${t.totalDevices} nodi OK`}
                    </div>
                  </div>
                  <span
                    className={`px-3 py-1 rounded-full text-xs font-bold border ${
                      t.slaOk
                        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                        : 'bg-red-500/20 text-red-300 border-red-500/40'
                    }`}
                  >
                    {t.slaOk ? 'SLA OK' : 'SLA VIOLATO'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Main Live Chart Block */}
        <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 flex flex-col justify-between space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-white">Stato Live Infrastruttura</h2>
              <p className="text-sm text-slate-400">
                Topologia attiva: <span className="text-slate-200">{dashboard.topology_name}</span>
              </p>
            </div>
            <span
              className={`px-3 py-1 rounded-full text-xs font-semibold border ${
                risk?.business_impact_level === 'Critico'
                  ? 'bg-red-500/20 text-red-300 border-red-500/40'
                  : risk?.business_impact_level === 'Alto'
                  ? 'bg-orange-500/20 text-orange-300 border-orange-500/40'
                  : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
              }`}
            >
              Impatto: {risk?.business_impact_level || 'Minimo'}
            </span>
          </div>

          <EChart option={statusChartOption} height={260} />

          <div className="pt-3 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3 text-sm">
            <span className="text-slate-300">
              Servizi down:{' '}
              <strong className="font-mono text-white">
                {risk?.unavailable_services ?? 0}/{risk?.total_services ?? 0}
              </strong>
            </span>
            <button
              onClick={() => setActiveTab('soc')}
              className="px-4 py-2 rounded-xl bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-200 font-semibold text-sm transition"
            >
              Apri Difesa &amp; SOC →
            </button>
          </div>
        </div>
      </div>

      {/* Expandable Secondary Details ("Dettagli operativi") */}
      <div className="rounded-2xl bg-[#0b1220] border border-slate-800 overflow-hidden">
        <button
          type="button"
          onClick={() => setDetailsOpen((o) => !o)}
          className="w-full px-6 py-4 flex items-center justify-between gap-4 text-left hover:bg-slate-900/50 transition"
        >
          <div>
            <h2 className="text-lg font-semibold text-white">Dettagli operativi</h2>
            <p className="text-sm text-slate-400">
              Copertura difese per categoria, ultime simulazioni salvate e coda alert recenti
            </p>
          </div>
          <div className="flex items-center gap-2 text-sm font-semibold text-cyan-300 shrink-0">
            <span>{detailsOpen ? 'Nascondi dettagli' : 'Mostra dettagli'}</span>
            {detailsOpen ? <ChevronUp className="w-5 h-5" /> : <ChevronDown className="w-5 h-5" />}
          </div>
        </button>

        {detailsOpen && (
          <div className="p-6 pt-2 border-t border-slate-800 space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800">
                <div className="flex items-center justify-between mb-3">
                  <h3 className="text-base font-semibold text-white">Copertura Controlli per Categoria</h3>
                  <button
                    onClick={() => setActiveTab('soc')}
                    className="text-sm text-cyan-300 hover:underline"
                  >
                    Regola slider difese →
                  </button>
                </div>
                <EChart option={defenseBarOption} height={240} />
              </div>

              <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 flex flex-col">
                <div className="flex items-center justify-between mb-3">
                  <h3 className="text-base font-semibold text-white">Alert SOC Recenti</h3>
                  <button
                    onClick={() => setActiveTab('soc')}
                    className="text-sm text-cyan-300 hover:underline"
                  >
                    Apri coda completa →
                  </button>
                </div>
                {dashboard.recent_alerts.length === 0 ? (
                  <div className="py-10 text-center text-sm text-slate-400 border border-dashed border-slate-800 rounded-xl">
                    Nessun alert attivo. I sensori SIEM, IDS ed EDR sono in ascolto.
                  </div>
                ) : (
                  <div className="space-y-2.5 max-h-[240px] overflow-y-auto pr-1">
                    {dashboard.recent_alerts.map((al) => (
                      <div
                        key={al.id}
                        className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 flex items-start justify-between gap-3"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span
                              className={`px-2 py-0.5 text-xs font-mono uppercase rounded border ${
                                al.severity === 'critical'
                                  ? 'bg-red-500/20 text-red-300 border-red-500/40'
                                  : al.severity === 'high'
                                  ? 'bg-orange-500/20 text-orange-300 border-orange-500/40'
                                  : 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'
                              }`}
                            >
                              {al.source_tool}
                            </span>
                            <span className="text-sm font-semibold text-white truncate">
                              {al.title}
                            </span>
                          </div>
                          <p className="text-xs text-slate-300 mt-1 line-clamp-1">
                            {al.description}
                          </p>
                        </div>
                        <span className="text-xs font-mono text-slate-400 shrink-0">
                          T+{al.tick}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800">
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-base font-semibold text-white">Ultime Simulazioni Eseguite</h3>
                {!isBlindTrainee && (
                  <button
                    onClick={() => setActiveTab('simulator')}
                    className="text-sm text-cyan-300 hover:underline"
                  >
                    Nuova Simulazione →
                  </button>
                )}
              </div>
              {dashboard.recent_simulations.length === 0 ? (
                <div className="py-8 text-center text-sm text-slate-400 border border-dashed border-slate-800 rounded-xl">
                  {isBlindTrainee
                    ? 'In attesa di eventi dalla sessione Blind SOC orchestrata dall’Instructor.'
                    : 'Nessuna simulazione completata ancora. Lancia uno scenario dal Simulatore.'}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="text-left text-slate-400 border-b border-slate-800">
                        <th className="pb-2.5">Scenario</th>
                        <th className="pb-2.5">Compromessi</th>
                        <th className="pb-2.5">Servizi Down</th>
                        <th className="pb-2.5 text-right">Impatto Stimato</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {dashboard.recent_simulations.map((run) => (
                        <tr key={run.id} className="hover:bg-slate-800/35">
                          <td className="py-3 font-medium text-slate-100 max-w-[260px] truncate">
                            {run.scenario_name}
                          </td>
                          <td className="py-3 font-mono text-red-400">{run.compromised_devices}</td>
                          <td className="py-3 font-mono text-amber-300">{run.unavailable_services}</td>
                          <td className="py-3 font-mono text-right text-slate-100">
                            {Number(run.estimated_cost_eur || 0).toLocaleString('it-IT')} €
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
