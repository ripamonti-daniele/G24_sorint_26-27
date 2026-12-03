import React, { useMemo } from 'react';
import type { EChartsOption } from 'echarts';
import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  Bug,
  Crosshair,
  Network,
  Server,
  ShieldCheck,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import { EChart } from '../../components/EChart';
import { useCyberStore } from '../../store/useCyberStore';

export const DashboardView: React.FC = () => {
  const { dashboard, simState, setActiveTab, classroom } = useCyberStore();
  const isBlindTrainee = Boolean(classroom?.role === 'trainee' && !classroom.revealed);

  const devices = simState?.topology.devices || [];
  const defenses = simState?.topology.defenses || [];
  const risk = simState?.risk_report || dashboard?.risk_report;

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
    devices.forEach((d) => {
      if (d.device_type !== 'internet') {
        counts[d.status] = (counts[d.status] || 0) + 1;
      }
    });
    return {
      tooltip: { trigger: 'item', backgroundColor: '#0f172a', borderColor: '#334155', textStyle: { color: '#e2e8f0' } },
      legend: { bottom: 0, textStyle: { color: '#94a3b8', fontSize: 11 } },
      series: [
        {
          name: 'Stato Nodi',
          type: 'pie',
          radius: ['46%', '72%'],
          center: ['50%', '43%'],
          itemStyle: { borderColor: '#0b1220', borderWidth: 2 },
          label: { show: false },
          data: [
            { value: counts.healthy, name: 'Healthy', itemStyle: { color: '#10b981' } },
            { value: counts.compromised, name: 'Compromised', itemStyle: { color: '#ef4444' } },
            { value: counts.encrypted, name: 'Encrypted', itemStyle: { color: '#f43f5e' } },
            { value: counts.down, name: 'Down', itemStyle: { color: '#dc2626' } },
            { value: counts.degraded + counts.exposed, name: 'Degraded/Exposed', itemStyle: { color: '#f59e0b' } },
            { value: counts.isolated, name: 'Isolated (SOC)', itemStyle: { color: '#8b5cf6' } },
          ].filter((x) => x.value > 0),
        },
      ],
    };
  }, [devices]);

  const defenseBarOption = useMemo<EChartsOption>(() => {
    const catStats: Record<string, { enabled: number; total: number }> = {};
    defenses.forEach((d) => {
      if (!catStats[d.category]) catStats[d.category] = { enabled: 0, total: 0 };
      catStats[d.category].total += 1;
      if (d.enabled) catStats[d.category].enabled += 1;
    });
    const cats = Object.keys(catStats);
    return {
      tooltip: { trigger: 'axis', backgroundColor: '#0f172a', borderColor: '#334155', textStyle: { color: '#e2e8f0' } },
      grid: { top: 18, right: 16, bottom: 30, left: 40 },
      xAxis: {
        type: 'category',
        data: cats,
        axisLabel: { color: '#94a3b8', fontSize: 10 },
        axisLine: { lineStyle: { color: '#1e293b' } },
      },
      yAxis: {
        type: 'value',
        max: 100,
        axisLabel: { color: '#94a3b8', fontSize: 10, formatter: '{value}%' },
        splitLine: { lineStyle: { color: '#1e293b' } },
      },
      series: [
        {
          name: 'Copertura %',
          type: 'bar',
          barWidth: '48%',
          itemStyle: { color: '#06b6d4', borderRadius: [4, 4, 0, 0] },
          data: cats.map((c) => Math.round((catStats[c].enabled / catStats[c].total) * 100)),
        },
      ],
    };
  }, [defenses]);

  if (!dashboard) {
    return (
      <div className="p-8 text-center text-slate-400">
        Caricamento dati live dal Simulation Engine...
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 bg-gradient-to-r from-[#0d172a] via-[#0b1324] to-[#0d1b2f] border border-slate-800 rounded-xl p-5">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 uppercase tracking-wider">
            <span>SORINT.lab MSP Cyber Range</span>
            <span>•</span>
            <span>Multi-Tenant Infrastructure Twin</span>
          </div>
          <h1 className="text-2xl font-bold text-white mt-1">
            Security & Infrastructure Command Dashboard
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl">
            Metriche in tempo reale generate dal Simulation Engine su topologia{' '}
            <span className="text-slate-200 font-medium">{dashboard.topology_name}</span> ({dashboard.tenants.join(', ')}).
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => setActiveTab('network-lab')}
            className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-100"
          >
            <Network className="w-4 h-4 text-cyan-400" />
            Apri Network Lab
          </button>
          {isBlindTrainee ? (
            <button
              onClick={() => setActiveTab('soc')}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-xs font-semibold text-white shadow-lg shadow-amber-950/50"
            >
              <ShieldAlert className="w-4 h-4" />
              Apri SOC Console (Blind Mode)
            </button>
          ) : (
            <button
              onClick={() => setActiveTab('simulator')}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white shadow-lg shadow-cyan-950/50"
            >
              <Crosshair className="w-4 h-4" />
              Avvia Simulazione Attacco
            </button>
          )}
        </div>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-3">
        {[
          {
            label: 'Dispositivi Rete',
            val: dashboard.total_devices,
            sub: `${dashboard.active_links}/${dashboard.total_links} link attivi`,
            icon: Network,
            color: 'text-cyan-400',
            onClick: () => setActiveTab('network-lab'),
          },
          {
            label: 'Server Attivi',
            val: `${dashboard.active_servers}/${dashboard.total_servers}`,
            sub: 'DC, App, DB, K8s, Storage',
            icon: Server,
            color: 'text-emerald-400',
            onClick: () => setActiveTab('network-lab'),
          },
          {
            label: 'Segmenti VLAN',
            val: dashboard.network_segments,
            sub: `${dashboard.tenants.length} tenant isolabili`,
            icon: Network,
            color: 'text-blue-400',
            onClick: () => setActiveTab('network-lab'),
          },
          {
            label: 'Stato Difese',
            val: `${dashboard.enabled_defenses}/${dashboard.total_defenses}`,
            sub: `Posture ${dashboard.defense_posture_pct}%`,
            icon: ShieldCheck,
            color: dashboard.defense_posture_pct >= 65 ? 'text-emerald-400' : 'text-amber-400',
            onClick: () => setActiveTab('soc'),
          },
          {
            label: 'Vulnerabilità Sim.',
            val: dashboard.simulated_vulnerabilities,
            sub: 'CVE & servizi esposti',
            icon: Bug,
            color: dashboard.simulated_vulnerabilities > 0 ? 'text-amber-400' : 'text-emerald-400',
            onClick: () => setActiveTab('soc'),
          },
          {
            label: 'Attacchi Disponibili',
            val: dashboard.available_attacks,
            sub: `${dashboard.available_chains} Attack Chain`,
            icon: Crosshair,
            color: 'text-rose-400',
            onClick: () => setActiveTab('simulator'),
          },
          {
            label: 'Incidenti / Alert',
            val: `${dashboard.open_incidents_count} / ${dashboard.open_alerts_count}`,
            sub: `MTTD stimato ${dashboard.mttd_hours}h`,
            icon: AlertTriangle,
            color: dashboard.open_alerts_count > 0 ? 'text-red-400' : 'text-slate-300',
            onClick: () => setActiveTab('soc'),
          },
        ].map((kpi, idx) => {
          const Icon = kpi.icon;
          return (
            <button
              key={idx}
              onClick={kpi.onClick}
              className="text-left p-3.5 rounded-xl bg-[#0b1220] border border-slate-800 hover:border-cyan-500/40 transition group"
            >
              <div className="flex items-center justify-between">
                <span className="text-[11px] text-slate-400 font-medium">{kpi.label}</span>
                <Icon className={`w-4 h-4 ${kpi.color} group-hover:scale-110 transition`} />
              </div>
              <div className="text-xl font-bold font-mono text-white mt-1.5">{kpi.val}</div>
              <div className="text-[10px] text-slate-500 mt-0.5 truncate">{kpi.sub}</div>
            </button>
          );
        })}
      </div>

      {/* Charts + Quick Navigation */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800">
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-sm font-semibold text-white">Stato Live Infrastruttura</h2>
            <span className="text-[11px] font-mono text-slate-400">
              {dashboard.compromised_devices} colpiti • {dashboard.isolated_devices} isolati
            </span>
          </div>
          <EChart option={statusChartOption} height={240} />
        </div>

        <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800">
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-sm font-semibold text-white">Copertura Controlli di Difesa</h2>
            <button
              onClick={() => setActiveTab('soc')}
              className="text-[11px] text-cyan-400 hover:underline flex items-center gap-1"
            >
              Configura <ArrowRight className="w-3 h-3" />
            </button>
          </div>
          <EChart option={defenseBarOption} height={240} />
        </div>

        <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-semibold text-white">Impatto & Resilienza Corrente</h2>
              <TrendingUp className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="space-y-2.5 text-xs">
              <div className="flex justify-between py-1.5 border-b border-slate-800/70">
                <span className="text-slate-400">Livello Impatto Business</span>
                <span
                  className={`font-semibold ${
                    risk?.business_impact_level === 'Critico'
                      ? 'text-red-400'
                      : risk?.business_impact_level === 'Alto'
                      ? 'text-orange-400'
                      : 'text-emerald-400'
                  }`}
                >
                  {risk?.business_impact_level || 'Minimo / Contenuto'}
                </span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-slate-800/70">
                <span className="text-slate-400">Servizi Indisponibili</span>
                <span className="font-mono text-white">
                  {risk?.unavailable_services ?? 0} / {risk?.total_services ?? 0}
                </span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-slate-800/70">
                <span className="text-slate-400">Costo Stimato Incidente</span>
                <span className="font-mono font-bold text-amber-300">
                  {(risk?.estimated_cost_eur ?? 0).toLocaleString('it-IT')} €
                </span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-slate-800/70">
                <span className="text-slate-400">Efficacia Difese</span>
                <span className="font-mono text-cyan-400">
                  {risk?.defense_effectiveness_pct ?? 100}%
                </span>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 mt-4">
            <button
              onClick={() => setActiveTab('risk')}
              className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700"
            >
              Report Risk & Monte Carlo
            </button>
            <button
              onClick={() => setActiveTab('academy')}
              className="px-3 py-2 rounded-lg bg-indigo-600/20 hover:bg-indigo-600/30 text-xs font-medium text-indigo-300 border border-indigo-500/30 flex items-center justify-center gap-1"
            >
              <BookOpen className="w-3.5 h-3.5" /> Academy & Quiz
            </button>
          </div>
        </div>
      </div>

      {/* Bottom Tables: Latest Simulations & SOC Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Recent Simulations */}
        <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-white">Ultime Simulazioni Eseguite</h2>
            {!isBlindTrainee && (
              <button
                onClick={() => setActiveTab('simulator')}
                className="text-xs text-cyan-400 hover:underline"
              >
                Nuova Simulazione →
              </button>
            )}
          </div>
          {dashboard.recent_simulations.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-lg">
              {isBlindTrainee
                ? 'In attesa di eventi dalla sessione Blind SOC orchestrata dall’Instructor.'
                : 'Nessuna simulazione completata ancora salvata nel database. Avvia un attacco o una catena dal Simulatore.'}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="text-left text-slate-400 border-b border-slate-800">
                    <th className="pb-2">Scenario</th>
                    <th className="pb-2">Compromessi</th>
                    <th className="pb-2">Servizi Down</th>
                    <th className="pb-2 text-right">Impatto Stimato</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {dashboard.recent_simulations.map((run) => (
                    <tr key={run.id} className="hover:bg-slate-800/30">
                      <td className="py-2 font-medium text-slate-200 max-w-[210px] truncate">
                        {run.scenario_name}
                      </td>
                      <td className="py-2 font-mono text-red-400">{run.compromised_devices}</td>
                      <td className="py-2 font-mono text-amber-300">{run.unavailable_services}</td>
                      <td className="py-2 font-mono text-right text-slate-200">
                        {Number(run.estimated_cost_eur || 0).toLocaleString('it-IT')} €
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Live SOC Alerts */}
        <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-orange-400" />
              <h2 className="text-sm font-semibold text-white">Alert SOC Recenti (SIEM / EDR / NDR)</h2>
            </div>
            <button onClick={() => setActiveTab('soc')} className="text-xs text-cyan-400 hover:underline">
              Apri SOC Console →
            </button>
          </div>
          {dashboard.recent_alerts.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-lg">
              Nessun alert attivo. I sensori SIEM, IDS ed EDR sono in ascolto sulla topologia.
            </div>
          ) : (
            <div className="space-y-2 max-h-[250px] overflow-y-auto pr-1">
              {dashboard.recent_alerts.map((al) => (
                <div
                  key={al.id}
                  className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800 flex items-start justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span
                        className={`px-1.5 py-0.5 text-[10px] font-mono uppercase rounded border ${
                          al.severity === 'critical'
                            ? 'bg-red-500/20 text-red-300 border-red-500/40'
                            : al.severity === 'high'
                            ? 'bg-orange-500/20 text-orange-300 border-orange-500/40'
                            : 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'
                        }`}
                      >
                        {al.source_tool}
                      </span>
                      <span className="text-xs font-semibold text-slate-100 truncate">{al.title}</span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-1 line-clamp-1">{al.description}</p>
                  </div>
                  <span className="text-[10px] font-mono text-slate-500 shrink-0">T+{al.tick}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
