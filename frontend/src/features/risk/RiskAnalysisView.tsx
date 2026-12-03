import React, { useMemo } from 'react';
import type { EChartsOption } from 'echarts';
import {
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  Clock,
  Database,
  Download,
  Euro,
  FileText,
  ServerCrash,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { api } from '../../api/client';
import { EChart } from '../../components/EChart';
import { useCyberStore } from '../../store/useCyberStore';

export const RiskAnalysisView: React.FC = () => {
  const { simState, dashboard, classroom, setActiveTab, setToast, setError } = useCyberStore();
  const isBlindTrainee = Boolean(classroom?.role === 'trainee' && !classroom.revealed);
  const report = simState?.risk_report || dashboard?.risk_report;
  const recentRuns = dashboard?.recent_simulations || [];

  const handleExport = async (fmt: 'md' | 'json') => {
    try {
      await api.exportSimulationReport(fmt);
      setToast(`Report post-incidente esportato in formato ${fmt.toUpperCase()}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore export report');
    }
  };

  const monteCarloOption = useMemo<EChartsOption>(() => {
    const bins = report?.monte_carlo.histogram_bins || [];
    return {
      tooltip: { trigger: 'axis', backgroundColor: '#0f172a', borderColor: '#334155', textStyle: { color: '#e2e8f0' } },
      grid: { top: 20, right: 16, bottom: 52, left: 48 },
      xAxis: {
        type: 'category',
        data: bins.map((b) => b.range),
        axisLabel: { color: '#94a3b8', fontSize: 10, rotate: 24 },
      },
      yAxis: {
        type: 'value',
        name: 'Run',
        nameTextStyle: { color: '#64748b', fontSize: 10 },
        axisLabel: { color: '#94a3b8', fontSize: 10 },
        splitLine: { lineStyle: { color: '#1e293b' } },
      },
      series: [
        {
          name: 'Frequenza Simulazioni',
          type: 'bar',
          itemStyle: { color: '#f59e0b', borderRadius: [4, 4, 0, 0] },
          data: bins.map((b) => b.count),
        },
      ],
    };
  }, [report]);

  const serviceRtoOption = useMemo<EChartsOption>(() => {
    const rows = report?.service_rows || [];
    return {
      tooltip: { trigger: 'axis', backgroundColor: '#0f172a', borderColor: '#334155', textStyle: { color: '#e2e8f0' } },
      legend: { data: ['Downtime Simulato (h)', 'Target RTO (h)'], textStyle: { color: '#cbd5e1', fontSize: 11 } },
      grid: { top: 32, right: 16, bottom: 52, left: 44 },
      xAxis: {
        type: 'category',
        data: rows.map((r) => r.service_name.slice(0, 18)),
        axisLabel: { color: '#94a3b8', fontSize: 10, rotate: 18 },
      },
      yAxis: {
        type: 'value',
        axisLabel: { color: '#94a3b8', fontSize: 10, formatter: '{value}h' },
        splitLine: { lineStyle: { color: '#1e293b' } },
      },
      series: [
        {
          name: 'Downtime Simulato (h)',
          type: 'bar',
          itemStyle: { color: '#ef4444' },
          data: rows.map((r) => r.downtime_hours),
        },
        {
          name: 'Target RTO (h)',
          type: 'line',
          itemStyle: { color: '#06b6d4' },
          data: rows.map((r) => r.rto_hours),
        },
      ],
    };
  }, [report]);

  if (!report) {
    return <div className="p-8 text-slate-400">Calcolo analisi del rischio...</div>;
  }

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-white flex items-center gap-2">
            <BarChart3 className="w-5 h-5 text-cyan-400" />
            Risk & Business Impact Analysis (Dati Live da Simulation Engine)
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Calcolo deterministico basato su asset compromessi, grafo delle dipendenze (DAG), tempi di ripristino e simulazione Monte Carlo a {report.monte_carlo.iterations} iterazioni.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {!isBlindTrainee && (
            <>
              <button
                onClick={() => handleExport('md')}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300 text-xs font-semibold flex items-center gap-1.5"
              >
                <FileText className="w-3.5 h-3.5" /> Esporta .MD
              </button>
              <button
                onClick={() => handleExport('json')}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" /> JSON
              </button>
              <button
                onClick={() => setActiveTab('soc')}
                className="px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 text-xs font-semibold"
              >
                Confronta Config A vs B nel SOC →
              </button>
            </>
          )}
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-3">
        {[
          { label: 'Dispositivi Compromessi', val: report.compromised_devices, icon: AlertTriangle, color: 'text-red-400' },
          { label: 'Server Coinvolti', val: report.impacted_servers, icon: ServerCrash, color: 'text-orange-400' },
          { label: 'Servizi Indisponibili', val: `${report.unavailable_services}/${report.total_services}`, icon: ServerCrash, color: 'text-rose-400' },
          { label: 'Dati Interessati', val: report.affected_data_records.toLocaleString('it-IT'), icon: Database, color: 'text-amber-300' },
          { label: 'Durata Interruzione', val: `${report.outage_duration_hours} h`, icon: Clock, color: 'text-cyan-300' },
          { label: 'MTTD / MTTR', val: `${report.mttd_hours}h / ${report.mttr_hours}h`, icon: Clock, color: 'text-blue-300' },
          { label: 'Costo Stimato', val: `${report.estimated_cost_eur.toLocaleString('it-IT')} €`, icon: Euro, color: 'text-amber-400' },
          { label: 'Efficacia Difese', val: `${report.defense_effectiveness_pct}%`, icon: ShieldCheck, color: 'text-emerald-400' },
        ].map((k, idx) => {
          const Icon = k.icon;
          return (
            <div key={idx} className="p-3 rounded-xl bg-[#0b1220] border border-slate-800">
              <div className="flex items-center justify-between text-[10px] text-slate-400">
                <span>{k.label}</span>
                <Icon className={`w-3.5 h-3.5 ${k.color}`} />
              </div>
              <div className="text-base font-bold font-mono text-white mt-1">{k.val}</div>
            </div>
          );
        })}
      </div>

      {/* Collateral Damage Cost & Tenant SLA Status */}
      {(Object.keys(report.tenant_sla_status || {}).length > 0 || (report.collateral_events || []).length > 0) && (
        <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-bold text-white">Tenant SLA Status &amp; Costo Danni Collaterali</h2>
            <div className="px-2.5 py-1 rounded-lg bg-amber-500/15 border border-amber-500/40 text-xs font-mono text-amber-300 font-bold">
              Costo Downtime Collaterale: {(report.collateral_downtime_cost_eur ?? 0).toLocaleString('it-IT')} €
            </div>
          </div>

          {Object.keys(report.tenant_sla_status || {}).length > 0 && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {Object.entries(report.tenant_sla_status || {}).map(([tenantId, sla]) => (
                <div
                  key={tenantId}
                  className={`p-3 rounded-lg border text-xs ${
                    !sla.sla_ok
                      ? 'bg-red-950/15 border-red-500/35'
                      : sla.collateral_affected
                      ? 'bg-amber-950/15 border-amber-500/35'
                      : 'bg-emerald-950/10 border-emerald-500/30'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-indigo-300">{tenantId}</span>
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-bold flex items-center gap-1 ${
                        sla.sla_ok
                          ? 'bg-emerald-500/20 text-emerald-300'
                          : 'bg-red-500/20 text-red-300'
                      }`}
                    >
                      {sla.sla_ok ? <CheckCircle2 className="w-3 h-3" /> : <XCircle className="w-3 h-3" />}
                      {sla.sla_ok ? 'SLA OK' : 'SLA VIOLATO'}
                    </span>
                  </div>
                  <div className="mt-2 grid grid-cols-2 gap-1 text-[11px] font-mono text-slate-300">
                    <span>Avail: {sla.availability_pct}%</span>
                    <span>Down/Deg: {sla.unavailable_services}/{sla.degraded_services}</span>
                  </div>
                  {sla.collateral_affected && (
                    <div className="mt-1.5 text-[10px] font-semibold text-amber-300">
                      ⚠ Impattato da contenimento collaterale
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          {(report.collateral_events || []).length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="text-left text-slate-400 border-b border-slate-800">
                    <th className="pb-1.5">Azione</th>
                    <th className="pb-1.5">Target</th>
                    <th className="pb-1.5">Tenant Impattati</th>
                    <th className="pb-1.5">Dettaglio</th>
                    <th className="pb-1.5 text-right">Stato</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {(report.collateral_events || []).map((ce) => (
                    <tr key={ce.id}>
                      <td className="py-1.5 font-mono text-amber-300 uppercase">{ce.action_type}</td>
                      <td className="py-1.5 text-white font-semibold">{ce.target_name}</td>
                      <td className="py-1.5 font-mono text-indigo-300">{ce.affected_tenants.join(', ') || '—'}</td>
                      <td className="py-1.5 text-slate-400">{ce.summary}</td>
                      <td className="py-1.5 text-right font-mono">
                        {ce.reverted ? (
                          <span className="text-emerald-400">ROLLBACK OK</span>
                        ) : (
                          <span className="text-red-400">ATTIVO</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
            <h2 className="text-sm font-bold text-white">Distribuzione Costi Monte Carlo (1.000 Run)</h2>
            <div className="text-[11px] font-mono text-amber-300">
              Media: {report.monte_carlo.mean_cost_eur.toLocaleString('it-IT')} € • P90:{' '}
              {report.monte_carlo.p90_cost_eur.toLocaleString('it-IT')} €
            </div>
          </div>
          <EChart option={monteCarloOption} height={260} />
          <div className="mt-2 text-xs text-slate-400 flex justify-between font-mono">
            <span>Probabilità Violazione RTO: {report.monte_carlo.rto_breach_probability_pct}%</span>
            <span>Worst Case: {report.monte_carlo.max_cost_eur.toLocaleString('it-IT')} €</span>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800">
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-sm font-bold text-white">Downtime vs Target RTO per Servizio Business</h2>
            <span className="text-[11px] font-mono text-cyan-400">
              Impatto: {report.business_impact_level}
            </span>
          </div>
          <EChart option={serviceRtoOption} height={260} />
        </div>
      </div>

      {/* Service Breakdown Table */}
      <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800">
        <h2 className="text-sm font-bold text-white mb-3">Impatto sui Servizi Aziendali & Tenant Clienti</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-slate-400 border-b border-slate-800">
                <th className="pb-2">Servizio Business</th>
                <th className="pb-2">Tenant</th>
                <th className="pb-2">Stato</th>
                <th className="pb-2">Downtime</th>
                <th className="pb-2">RTO</th>
                <th className="pb-2">SLA / RTO</th>
                <th className="pb-2">Dipendenze Colpite</th>
                <th className="pb-2 text-right">Costo Stimato</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {report.service_rows.map((row) => (
                <tr key={row.service_id} className="hover:bg-slate-800/30">
                  <td className="py-2 font-semibold text-white">
                    {row.service_name}
                    {(row.impact_source === 'collateral' || row.impact_source === 'mixed') && (
                      <span className="ml-1.5 px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/35 text-[9px] font-mono uppercase">
                        {row.impact_source}
                      </span>
                    )}
                  </td>
                  <td className="py-2 font-mono text-indigo-300">{row.tenant_id}</td>
                  <td className="py-2">
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase ${
                        row.status === 'operational'
                          ? 'bg-emerald-500/20 text-emerald-300'
                          : row.status === 'degraded'
                          ? 'bg-amber-500/20 text-amber-300'
                          : 'bg-red-500/20 text-red-300'
                      }`}
                    >
                      {row.status}
                    </span>
                  </td>
                  <td className="py-2 font-mono text-slate-200">{row.downtime_hours} h</td>
                  <td className="py-2 font-mono text-slate-400">{row.rto_hours} h</td>
                  <td className="py-2">
                    {row.rto_breached ? (
                      <span className="text-red-400 font-bold">RTO VIOLATO</span>
                    ) : (
                      <span className="text-emerald-400">OK</span>
                    )}
                  </td>
                  <td className="py-2 text-slate-400 max-w-[220px] truncate">
                    {row.impacted_dependencies.join(', ') || '—'}
                  </td>
                  <td className="py-2 font-mono text-right text-amber-300 font-bold">
                    {row.estimated_cost_eur.toLocaleString('it-IT')} €
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Saved Simulations History Comparison */}
      {recentRuns.length > 0 && (
        <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800">
          <h2 className="text-sm font-bold text-white mb-3">Confronto Storico Simulazioni Eseguite</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-slate-400 border-b border-slate-800">
                  <th className="pb-2">ID</th>
                  <th className="pb-2">Scenario</th>
                  <th className="pb-2">Topologia</th>
                  <th className="pb-2">Compromessi</th>
                  <th className="pb-2">Servizi Down</th>
                  <th className="pb-2 text-right">Costo Stimato</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {recentRuns.map((run) => (
                  <tr key={run.id} className="hover:bg-slate-800/30">
                    <td className="py-2 font-mono text-cyan-400">{run.id}</td>
                    <td className="py-2 text-slate-100 font-medium">{run.scenario_name}</td>
                    <td className="py-2 font-mono text-slate-400">{run.topology_id}</td>
                    <td className="py-2 font-mono text-red-400">{run.compromised_devices}</td>
                    <td className="py-2 font-mono text-amber-300">{run.unavailable_services}</td>
                    <td className="py-2 font-mono text-right text-slate-100">
                      {Number(run.estimated_cost_eur).toLocaleString('it-IT')} €
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
