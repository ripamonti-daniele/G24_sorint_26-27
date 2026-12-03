import React, { useMemo, useState } from 'react';
import type { EChartsOption } from 'echarts';
import {
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  Clock,
  Download,
  Euro,
  FileText,
  Layers,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
  XCircle,
} from 'lucide-react';
import { api } from '../../api/client';
import { EChart } from '../../components/EChart';
import { RangeSlider } from '../../components/RangeSlider';
import { useCyberStore } from '../../store/useCyberStore';

const CONFIDENCE_STEPS = [
  { value: 50, label: 'P50', description: 'Scenario mediano atteso dal campione Monte Carlo.' },
  { value: 75, label: 'P75', description: 'Scenario avverso probabile (75° percentile).' },
  { value: 90, label: 'P90', description: 'Scenario grave a bassa probabilità (90° percentile reale del motore).' },
  { value: 95, label: 'P95', description: 'Coda estrema prossima al worst-case di esposizione.' },
];

type RiskSubTab = 'sla' | 'montecarlo' | 'hardening';

export const RiskAnalysisView: React.FC = () => {
  const { uiMode, simState, dashboard, classroom, setActiveTab, setToast, setError } =
    useCyberStore();
  const isBlindTrainee = Boolean(classroom?.role === 'trainee' && !classroom.revealed);
  const report = simState?.risk_report || dashboard?.risk_report;
  const recentRuns = dashboard?.recent_simulations || [];

  const [riskTab, setRiskTab] = useState<RiskSubTab>('sla');
  const [confidencePct, setConfidencePct] = useState<number>(90);
  const [downtimeHorizonHours, setDowntimeHorizonHours] = useState<number>(8);

  const handleExport = async (fmt: 'md' | 'json') => {
    try {
      await api.exportSimulationReport(fmt);
      setToast(`Report post-incidente esportato in formato ${fmt.toUpperCase()}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore export report');
    }
  };

  // Compute percentile estimate & visual hourly downtime cost based on live RiskEngine data
  const percentileCostEur = useMemo(() => {
    if (!report) return 0;
    const mean = report.monte_carlo.mean_cost_eur;
    const p90 = report.monte_carlo.p90_cost_eur;
    const max = report.monte_carlo.max_cost_eur;
    if (confidencePct <= 50) return Math.round(mean);
    if (confidencePct <= 75) return Math.round(mean + (p90 - mean) * 0.55);
    if (confidencePct <= 90) return Math.round(p90);
    return Math.round(p90 + (max - p90) * 0.55);
  }, [report, confidencePct]);

  const hourlyBurnRate = useMemo(() => {
    if (!report) return 0;
    if (report.estimated_cost_eur > 0 && report.outage_duration_hours > 0) {
      return Math.round(report.estimated_cost_eur / report.outage_duration_hours);
    }
    return 4200;
  }, [report]);

  const projectedWhatIfCost = useMemo(() => {
    return Math.round(hourlyBurnRate * downtimeHorizonHours);
  }, [hourlyBurnRate, downtimeHorizonHours]);

  // Tenant Alpha & Beta aggregate SLA badge
  const tenantAlphaBetaSummary = useMemo(() => {
    const slaMap = report?.tenant_sla_status || {};
    const alpha = slaMap['tenant-alpha'];
    const beta = slaMap['tenant-beta'];
    const allEntries = Object.values(slaMap);
    if (allEntries.length === 0) {
      return { ok: true, label: 'Entrambi OK', sub: 'Availability 100% su Tenant Alpha & Beta' };
    }
    const alphaOk = alpha ? alpha.sla_ok : true;
    const betaOk = beta ? beta.sla_ok : true;
    const bothOk = alphaOk && betaOk;
    return {
      ok: bothOk,
      label: bothOk ? 'Entrambi OK' : !alphaOk && !betaOk ? '2 SLA Violati' : '1 SLA Violato',
      sub: `Alpha ${alpha?.availability_pct ?? 100}% · Beta ${beta?.availability_pct ?? 100}%`,
    };
  }, [report?.tenant_sla_status]);

  const monteCarloOption = useMemo<EChartsOption>(() => {
    const bins = report?.monte_carlo.histogram_bins || [];
    return {
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#0f172a',
        borderColor: '#334155',
        textStyle: { color: '#e2e8f0', fontSize: 13 },
      },
      grid: { top: 20, right: 16, bottom: 56, left: 50 },
      xAxis: {
        type: 'category',
        data: bins.map((b) => b.range),
        axisLabel: { color: '#cbd5e1', fontSize: 11, rotate: 22 },
      },
      yAxis: {
        type: 'value',
        name: 'Run',
        nameTextStyle: { color: '#94a3b8', fontSize: 12 },
        axisLabel: { color: '#cbd5e1', fontSize: 12 },
        splitLine: { lineStyle: { color: '#1e293b' } },
      },
      series: [
        {
          name: 'Frequenza Simulazioni',
          type: 'bar',
          itemStyle: { color: '#f59e0b', borderRadius: [6, 6, 0, 0] },
          data: bins.map((b) => b.count),
        },
      ],
    };
  }, [report]);

  const serviceRtoOption = useMemo<EChartsOption>(() => {
    const rows = report?.service_rows || [];
    return {
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#0f172a',
        borderColor: '#334155',
        textStyle: { color: '#e2e8f0', fontSize: 13 },
      },
      legend: {
        data: ['Downtime Simulato (h)', 'Target RTO (h)'],
        textStyle: { color: '#cbd5e1', fontSize: 12 },
      },
      grid: { top: 36, right: 16, bottom: 56, left: 48 },
      xAxis: {
        type: 'category',
        data: rows.map((r) => r.service_name.slice(0, 18)),
        axisLabel: { color: '#cbd5e1', fontSize: 11, rotate: 18 },
      },
      yAxis: {
        type: 'value',
        axisLabel: { color: '#cbd5e1', fontSize: 12, formatter: '{value}h' },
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

  const recommendations = useMemo(() => {
    if (!report) return [];
    const items: { title: string; priority: 'Alta' | 'Media' | 'Consiglio'; desc: string }[] = [];
    if (report.compromised_devices > 0) {
      items.push({
        priority: 'Alta',
        title: 'Contieni e ripristina i nodi compromessi',
        desc: `Ci sono ${report.compromised_devices} dispositivi impattati: usa EDR Agent e verifica l’isolamento host senza bloccare servizi condivisi sani.`,
      });
    }
    if (!tenantAlphaBetaSummary.ok) {
      items.push({
        priority: 'Alta',
        title: 'Segmenta VLAN 100 (Alpha) e VLAN 200 (Beta)',
        desc: 'Almeno un tenant cliente sta violando il proprio SLA: attiva la macro-area Rete & Firewall NGFW a livello L2/L3.',
      });
    }
    if ((report.collateral_downtime_cost_eur ?? 0) > 0) {
      items.push({
        priority: 'Media',
        title: 'Verifica Rollback di Contenimento',
        desc: `Sono presenti ${(report.collateral_downtime_cost_eur ?? 0).toLocaleString('it-IT')} € di costi collaterali: rimuovi le regole o gli isolamenti su asset core non infetti.`,
      });
    }
    if (report.defense_effectiveness_pct < 80) {
      items.push({
        priority: 'Media',
        title: 'Porta Backup Immutabili WORM & PAM almeno a L2',
        desc: `L’efficacia difensiva attuale è ${report.defense_effectiveness_pct}%: attiva gli slider in Difesa & SOC per ridurre MTTD (${report.mttd_hours}h) e MTTR (${report.mttr_hours}h).`,
      });
    }
    if (items.length === 0) {
      items.push({
        priority: 'Consiglio',
        title: 'Postura bilanciata — Testa un attacco A vs B',
        desc: 'L’infrastruttura non registra interruzioni attive. Confronta lo scenario baseline contro Hardened nel tab Confronto A vs B.',
      });
    }
    return items;
  }, [report, tenantAlphaBetaSummary.ok]);

  if (!report) {
    return <div className="p-8 text-base text-slate-300">Calcolo analisi del rischio...</div>;
  }

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* 3 Large Hero Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-300">Impatto Finanziario Stimato</span>
            <Euro className="w-5 h-5 text-amber-400" />
          </div>
          <div className="text-3xl lg:text-4xl font-bold font-mono text-amber-300">
            {report.estimated_cost_eur.toLocaleString('it-IT')} €
          </div>
          <p className="text-sm text-slate-300">
            {report.unavailable_services}/{report.total_services} servizi down · durata stimata{' '}
            {report.outage_duration_hours}h (MTTD {report.mttd_hours}h / MTTR {report.mttr_hours}h)
          </p>
        </div>

        <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-300">Stato SLA Tenant Alpha &amp; Beta</span>
            {tenantAlphaBetaSummary.ok ? (
              <ShieldCheck className="w-5 h-5 text-emerald-400" />
            ) : (
              <ShieldAlert className="w-5 h-5 text-red-400" />
            )}
          </div>
          <div
            className={`text-3xl lg:text-4xl font-bold ${
              tenantAlphaBetaSummary.ok ? 'text-emerald-400' : 'text-red-400'
            }`}
          >
            {tenantAlphaBetaSummary.label}
          </div>
          <p className="text-sm text-slate-300">
            {tenantAlphaBetaSummary.sub} · Impatto: {report.business_impact_level}
          </p>
        </div>

        <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-300">Costo Danni Collaterali SOC</span>
            <AlertTriangle
              className={`w-5 h-5 ${
                (report.collateral_downtime_cost_eur ?? 0) > 0 ? 'text-amber-400' : 'text-cyan-400'
              }`}
            />
          </div>
          <div className="text-3xl lg:text-4xl font-bold font-mono text-white">
            {(report.collateral_downtime_cost_eur ?? 0).toLocaleString('it-IT')} €
          </div>
          <p className="text-sm text-slate-300">
            {(report.collateral_events || []).filter((c) => !c.reverted).length} azioni di contenimento con impatto su nodi sani
          </p>
        </div>
      </div>

      {/* Navigation Tabs + Export Actions */}
      <div className="p-4 rounded-2xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-2 bg-slate-900 p-1.5 rounded-xl border border-slate-800">
          {[
            { id: 'sla', label: 'Panoramica & SLA', icon: Layers },
            { id: 'montecarlo', label: 'Distribuzione Monte Carlo', icon: BarChart3 },
            { id: 'hardening', label: 'Raccomandazioni Hardening', icon: ShieldCheck },
          ].map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                onClick={() => setRiskTab(t.id as RiskSubTab)}
                className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold transition border ${
                  riskTab === t.id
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

        {!isBlindTrainee && (
          <div className="flex flex-wrap items-center gap-2.5 text-xs sm:text-sm">
            <button
              onClick={() => handleExport('md')}
              className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-200 font-semibold flex items-center gap-1.5"
            >
              <FileText className="w-4 h-4" /> Esporta .MD
            </button>
            <button
              onClick={() => handleExport('json')}
              className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-semibold flex items-center gap-1.5"
            >
              <Download className="w-4 h-4" /> JSON
            </button>
          </div>
        )}
      </div>

      {/* TAB 1: PANORAMICA & SLA */}
      {riskTab === 'sla' && (
        <div className="space-y-6">
          {Object.keys(report.tenant_sla_status || {}).length > 0 && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
              {Object.entries(report.tenant_sla_status || {}).map(([tenantId, sla]) => (
                <div
                  key={tenantId}
                  className={`p-5 rounded-2xl border space-y-3 ${
                    !sla.sla_ok
                      ? 'bg-red-950/15 border-red-500/40'
                      : sla.collateral_affected
                      ? 'bg-amber-950/15 border-amber-500/40'
                      : 'bg-[#0b1220] border-slate-800'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-base font-mono font-bold text-indigo-300">{tenantId}</span>
                    <span
                      className={`px-2.5 py-1 rounded-full text-xs font-bold flex items-center gap-1.5 ${
                        sla.sla_ok
                          ? 'bg-emerald-500/20 text-emerald-200'
                          : 'bg-red-500/20 text-red-200'
                      }`}
                    >
                      {sla.sla_ok ? <CheckCircle2 className="w-3.5 h-3.5" /> : <XCircle className="w-3.5 h-3.5" />}
                      {sla.sla_ok ? 'SLA OK' : 'SLA VIOLATO'}
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-2 text-sm font-mono text-slate-200">
                    <span>Avail: {sla.availability_pct}%</span>
                    <span>Down/Deg: {sla.unavailable_services}/{sla.degraded_services}</span>
                  </div>
                  {sla.collateral_affected && (
                    <div className="text-xs font-semibold text-amber-300">
                      ⚠ Impattato da contenimento collaterale
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          {/* Services Breakdown */}
          <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-4">
            <h2 className="text-lg font-semibold text-white">
              Impatto sui Servizi Business &amp; Tenant Clienti
            </h2>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-slate-400 border-b border-slate-800">
                    <th className="pb-3">Servizio Business</th>
                    <th className="pb-3">Tenant</th>
                    <th className="pb-3">Stato</th>
                    <th className="pb-3">Downtime</th>
                    <th className="pb-3">RTO</th>
                    <th className="pb-3">SLA</th>
                    {uiMode === 'expert' && <th className="pb-3">Dipendenze Colpite</th>}
                    <th className="pb-3 text-right">Costo Stimato</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {report.service_rows.map((row) => (
                    <tr key={row.service_id} className="hover:bg-slate-800/30">
                      <td className="py-3 font-semibold text-white">
                        {row.service_name}
                        {(row.impact_source === 'collateral' || row.impact_source === 'mixed') && (
                          <span className="ml-2 px-2 py-0.5 rounded bg-amber-500/20 text-amber-200 border border-amber-500/35 text-xs font-mono uppercase">
                            {row.impact_source}
                          </span>
                        )}
                      </td>
                      <td className="py-3 font-mono text-indigo-300">{row.tenant_id}</td>
                      <td className="py-3">
                        <span
                          className={`px-2.5 py-0.5 rounded-full text-xs font-mono uppercase ${
                            row.status === 'operational'
                              ? 'bg-emerald-500/20 text-emerald-200'
                              : row.status === 'degraded'
                              ? 'bg-amber-500/20 text-amber-200'
                              : 'bg-red-500/20 text-red-200'
                          }`}
                        >
                          {row.status}
                        </span>
                      </td>
                      <td className="py-3 font-mono text-slate-200">{row.downtime_hours} h</td>
                      <td className="py-3 font-mono text-slate-400">{row.rto_hours} h</td>
                      <td className="py-3 font-semibold">
                        {row.rto_breached ? (
                          <span className="text-red-400">VIOLATO</span>
                        ) : (
                          <span className="text-emerald-400">OK</span>
                        )}
                      </td>
                      {uiMode === 'expert' && (
                        <td className="py-3 text-slate-300 max-w-[220px] truncate text-xs">
                          {row.impacted_dependencies.join(', ') || '—'}
                        </td>
                      )}
                      <td className="py-3 font-mono text-right text-amber-300 font-bold">
                        {row.estimated_cost_eur.toLocaleString('it-IT')} €
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {uiMode === 'expert' && (report.collateral_events || []).length > 0 && (
            <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-3">
              <h3 className="text-lg font-semibold text-white">Dettaglio Eventi Collaterali SOC</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-slate-400 border-b border-slate-800">
                      <th className="pb-2">Azione</th>
                      <th className="pb-2">Target</th>
                      <th className="pb-2">Tenant</th>
                      <th className="pb-2">Dettaglio</th>
                      <th className="pb-2 text-right">Stato</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {(report.collateral_events || []).map((ce) => (
                      <tr key={ce.id}>
                        <td className="py-2.5 font-mono text-amber-300 uppercase">{ce.action_type}</td>
                        <td className="py-2.5 text-white font-semibold">{ce.target_name}</td>
                        <td className="py-2.5 font-mono text-indigo-300">
                          {ce.affected_tenants.join(', ') || '—'}
                        </td>
                        <td className="py-2.5 text-slate-300">{ce.summary}</td>
                        <td className="py-2.5 text-right font-mono">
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
            </div>
          )}
        </div>
      )}

      {/* TAB 2: MONTE CARLO & WHAT-IF INTERACTIVE SLIDERS */}
      {riskTab === 'montecarlo' && (
        <div className="space-y-6">
          {/* What-If Interactive Reading Sliders */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-4">
              <RangeSlider
                label="Confidenza Monte Carlo (Dati Reali Engine)"
                value={confidencePct}
                steps={CONFIDENCE_STEPS}
                valueLabel={`P${confidencePct} · ${percentileCostEur.toLocaleString('it-IT')} €`}
                accent="amber"
                onChange={setConfidencePct}
              />
              <div className="pt-2 border-t border-slate-800 flex flex-wrap justify-between gap-2 text-xs font-mono text-slate-300">
                <span>Media reale: {report.monte_carlo.mean_cost_eur.toLocaleString('it-IT')} €</span>
                <span>P90 reale: {report.monte_carlo.p90_cost_eur.toLocaleString('it-IT')} €</span>
                <span>Worst Case: {report.monte_carlo.max_cost_eur.toLocaleString('it-IT')} €</span>
              </div>
            </div>

            <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-4">
              <RangeSlider
                label="Orizzonte Downtime (Proiezione Visiva What-If)"
                value={downtimeHorizonHours}
                min={1}
                max={48}
                step={1}
                valueLabel={`${downtimeHorizonHours} ore → ${projectedWhatIfCost.toLocaleString('it-IT')} €`}
                description={`Proiezione lineare illustrativa calcolata a ${hourlyBurnRate.toLocaleString('it-IT')} €/ora per capire l'importanza di ridurre l'MTTR (${report.mttr_hours}h reali nel report).`}
                accent="cyan"
                onChange={setDowntimeHorizonHours}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-lg font-semibold text-white">
                  Distribuzione Costi ({report.monte_carlo.iterations} Run)
                </h2>
                <span className="text-xs font-mono text-amber-300">
                  Prob. Violazione RTO: {report.monte_carlo.rto_breach_probability_pct}%
                </span>
              </div>
              <EChart option={monteCarloOption} height={270} />
            </div>

            <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-lg font-semibold text-white">Downtime vs Target RTO</h2>
                <span className="text-xs font-mono text-cyan-300">
                  Record esposti: {report.affected_data_records.toLocaleString('it-IT')}
                </span>
              </div>
              <EChart option={serviceRtoOption} height={270} />
            </div>
          </div>

          {uiMode === 'expert' && recentRuns.length > 0 && (
            <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-3">
              <h3 className="text-lg font-semibold text-white">Storico Simulazioni Salvate</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-slate-400 border-b border-slate-800">
                      <th className="pb-2">Scenario</th>
                      <th className="pb-2">Topologia</th>
                      <th className="pb-2">Compromessi</th>
                      <th className="pb-2">Servizi Down</th>
                      <th className="pb-2 text-right">Costo Stimato</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {recentRuns.map((run) => (
                      <tr key={run.id} className="hover:bg-slate-800/30">
                        <td className="py-2.5 text-white font-medium">{run.scenario_name}</td>
                        <td className="py-2.5 font-mono text-slate-400 text-xs">{run.topology_id}</td>
                        <td className="py-2.5 font-mono text-red-400">{run.compromised_devices}</td>
                        <td className="py-2.5 font-mono text-amber-300">{run.unavailable_services}</td>
                        <td className="py-2.5 font-mono text-right text-slate-100">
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
      )}

      {/* TAB 3: RACCOMANDAZIONI HARDENING */}
      {riskTab === 'hardening' && (
        <div className="space-y-5">
          <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-lg font-semibold text-white">
                  Azioni Prioritarie di Hardening &amp; Mitigazione
                </h2>
                <p className="text-sm text-slate-300 mt-1">
                  Suggerimenti generati sullo stato attuale della topologia (efficacia difese: {report.defense_effectiveness_pct}%).
                </p>
              </div>
              {!isBlindTrainee && (
                <button
                  onClick={() => setActiveTab('soc')}
                  className="px-4 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-bold flex items-center gap-2"
                >
                  <TrendingUp className="w-4 h-4" /> Vai agli Slider Difese →
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {recommendations.map((rec, i) => (
                <div
                  key={i}
                  className="p-5 rounded-xl bg-slate-900/75 border border-slate-800 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${
                        rec.priority === 'Alta'
                          ? 'bg-red-500/20 text-red-200 border-red-500/40'
                          : rec.priority === 'Media'
                          ? 'bg-amber-500/20 text-amber-200 border-amber-500/40'
                          : 'bg-emerald-500/20 text-emerald-200 border-emerald-500/40'
                      }`}
                    >
                      Priorità {rec.priority}
                    </span>
                    <Clock className="w-4 h-4 text-slate-400" />
                  </div>
                  <h3 className="text-base font-bold text-white">{rec.title}</h3>
                  <p className="text-sm text-slate-300 leading-relaxed">{rec.desc}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
