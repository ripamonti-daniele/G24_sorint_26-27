import React from 'react';
import {
  AlertTriangle,
  Award,
  CheckCircle2,
  Download,
  FileText,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { api } from '../../api/client';
import type { ClassroomScorecard, ClassroomStatus } from '../../types/cyber';

interface DebriefPanelProps {
  scorecard: ClassroomScorecard;
  classroom?: ClassroomStatus | null;
  onError: (msg: string) => void;
  onToast: (msg: string) => void;
}

export const DebriefPanel: React.FC<DebriefPanelProps> = ({
  scorecard,
  classroom,
  onError,
  onToast,
}) => {
  const handleExport = async (fmt: 'md' | 'json') => {
    try {
      await api.exportSimulationReport(fmt);
      onToast(`Report post-incidente esportato in formato ${fmt.toUpperCase()}`);
    } catch (e) {
      onError(e instanceof Error ? e.message : 'Errore export report');
    }
  };

  const gradeBadge =
    scorecard.score >= 85
      ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
      : scorecard.score >= 70
      ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
      : scorecard.score >= 50
      ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
      : 'bg-red-500/20 text-red-300 border-red-500/40';

  return (
    <div className="p-4 rounded-xl bg-gradient-to-br from-[#0b1528] via-[#0b1220] to-[#0a1426] border border-emerald-500/40 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded-lg bg-emerald-500/15 border border-emerald-500/30">
            <Award className="w-5 h-5 text-emerald-400" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-bold text-white">Debriefing Post-Incidente &amp; Scorecard SOC</h2>
              <span className={`px-2 py-0.5 rounded-full text-[11px] font-mono font-bold border ${gradeBadge}`}>
                {scorecard.score}/100 • {scorecard.grade}
              </span>
            </div>
            <p className="text-xs text-slate-300 mt-0.5">{scorecard.summary}</p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => handleExport('md')}
            className="px-3 py-1.5 rounded-lg bg-cyan-600/25 hover:bg-cyan-600/35 border border-cyan-500/40 text-cyan-200 text-xs font-semibold flex items-center gap-1.5"
          >
            <FileText className="w-3.5 h-3.5" /> Esporta Report .MD
          </button>
          <button
            onClick={() => handleExport('json')}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> JSON
          </button>
        </div>
      </div>

      {classroom?.revealed_truth?.scenario_name && (
        <div className="px-3 py-2 rounded-lg bg-slate-900/90 border border-slate-800 text-xs flex flex-wrap items-center gap-3">
          <span className="text-slate-400 font-semibold">Scenario Reale Orchestrato:</span>
          <span className="text-cyan-300 font-bold">{classroom.revealed_truth.scenario_name}</span>
          {classroom.revealed_truth.attack_id && (
            <span className="font-mono text-[11px] text-rose-300">
              [{classroom.revealed_truth.attack_id}]
            </span>
          )}
          {classroom.revealed_truth.chain_id && (
            <span className="font-mono text-[11px] text-amber-300">
              [{classroom.revealed_truth.chain_id}]
            </span>
          )}
          {classroom.revealed_truth.noise_level && (
            <span className="font-mono text-[11px] text-slate-400">
              Alert Fatigue: {classroom.revealed_truth.noise_level.toUpperCase()}
            </span>
          )}
        </div>
      )}

      <div className="grid grid-cols-2 md:grid-cols-5 gap-2.5 text-xs">
        <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800">
          <div className="text-[10px] text-slate-400">True Positive Gestiti</div>
          <div className="text-base font-bold font-mono text-emerald-400 flex items-center gap-1 mt-0.5">
            <CheckCircle2 className="w-3.5 h-3.5" />
            {scorecard.tp_escalated_or_contained} / {scorecard.true_positives_total}
          </div>
        </div>
        <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800">
          <div className="text-[10px] text-slate-400">Falsi Positivi Archiviati</div>
          <div className="text-base font-bold font-mono text-cyan-400 flex items-center gap-1 mt-0.5">
            <ShieldCheck className="w-3.5 h-3.5" />
            {scorecard.fp_dismissed_correctly} / {scorecard.false_positives_total}
          </div>
        </div>
        <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800">
          <div className="text-[10px] text-slate-400">Errori Triage (TP/FP)</div>
          <div className="text-base font-bold font-mono text-amber-300 flex items-center gap-1 mt-0.5">
            <XCircle className="w-3.5 h-3.5" />
            {scorecard.tp_dismissed_missed} / {scorecard.fp_contained_erroneously}
          </div>
        </div>
        <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800">
          <div className="text-[10px] text-slate-400">Danni Collaterali</div>
          <div className="text-base font-bold font-mono text-rose-400 flex items-center gap-1 mt-0.5">
            <AlertTriangle className="w-3.5 h-3.5" />
            {scorecard.healthy_isolated_collateral_count} ({scorecard.collateral_downtime_cost_eur.toLocaleString('it-IT')} €)
          </div>
        </div>
        <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800">
          <div className="text-[10px] text-slate-400">MTTD / MTTR</div>
          <div className="text-base font-bold font-mono text-white mt-0.5">
            {scorecard.mttd_hours}h / {scorecard.mttr_hours}h
          </div>
        </div>
      </div>

      {scorecard.timeline_highlights.length > 0 && (
        <div className="space-y-1 text-[11px] text-slate-300">
          {scorecard.timeline_highlights.map((h, i) => (
            <div key={i} className="flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 shrink-0" />
              <span>{h}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
