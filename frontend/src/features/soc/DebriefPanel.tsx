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
      ? 'bg-emerald-500/20 text-emerald-200 border-emerald-500/40'
      : scorecard.score >= 70
      ? 'bg-cyan-500/20 text-cyan-200 border-cyan-500/40'
      : scorecard.score >= 50
      ? 'bg-amber-500/20 text-amber-200 border-amber-500/40'
      : 'bg-red-500/20 text-red-200 border-red-500/40';

  return (
    <div className="p-5 lg:p-6 rounded-2xl bg-gradient-to-br from-[#0b1528] via-[#0b1220] to-[#0a1426] border border-emerald-500/40 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-emerald-500/15 border border-emerald-500/35">
            <Award className="w-6 h-6 text-emerald-400" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-lg font-bold text-white">Debriefing Post-Incidente &amp; Scorecard SOC</h2>
              <span className={`px-3 py-0.5 rounded-full text-xs font-mono font-bold border ${gradeBadge}`}>
                {scorecard.score}/100 · {scorecard.grade}
              </span>
            </div>
            <p className="text-sm text-slate-300 mt-1">{scorecard.summary}</p>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => handleExport('md')}
            className="px-3.5 py-2 rounded-xl bg-cyan-600/25 hover:bg-cyan-600/35 border border-cyan-500/40 text-cyan-200 text-xs sm:text-sm font-semibold flex items-center gap-1.5"
          >
            <FileText className="w-4 h-4" /> Esporta .MD
          </button>
          <button
            onClick={() => handleExport('json')}
            className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs sm:text-sm font-semibold flex items-center gap-1.5"
          >
            <Download className="w-4 h-4" /> JSON
          </button>
        </div>
      </div>

      {classroom?.revealed_truth?.scenario_name && (
        <div className="px-4 py-3 rounded-xl bg-slate-900/90 border border-slate-800 text-sm flex flex-wrap items-center gap-3">
          <span className="text-slate-300 font-semibold">Scenario Reale Orchestrato:</span>
          <span className="text-cyan-300 font-bold">{classroom.revealed_truth.scenario_name}</span>
          {classroom.revealed_truth.attack_id && (
            <span className="font-mono text-xs text-rose-300">
              [{classroom.revealed_truth.attack_id}]
            </span>
          )}
          {classroom.revealed_truth.chain_id && (
            <span className="font-mono text-xs text-amber-300">
              [{classroom.revealed_truth.chain_id}]
            </span>
          )}
          {classroom.revealed_truth.noise_level && (
            <span className="font-mono text-xs text-slate-300">
              Alert Fatigue: {classroom.revealed_truth.noise_level.toUpperCase()}
            </span>
          )}
        </div>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
        <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800">
          <div className="text-xs text-slate-400">True Positive Gestiti</div>
          <div className="text-2xl font-bold font-mono text-emerald-400 flex items-center gap-2 mt-1">
            <CheckCircle2 className="w-5 h-5" />
            {scorecard.tp_escalated_or_contained} / {scorecard.true_positives_total}
          </div>
        </div>
        <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800">
          <div className="text-xs text-slate-400">Falsi Positivi Archiviati</div>
          <div className="text-2xl font-bold font-mono text-cyan-400 flex items-center gap-2 mt-1">
            <ShieldCheck className="w-5 h-5" />
            {scorecard.fp_dismissed_correctly} / {scorecard.false_positives_total}
          </div>
        </div>
        <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800">
          <div className="text-xs text-slate-400">Errori Triage (TP/FP)</div>
          <div className="text-2xl font-bold font-mono text-amber-300 flex items-center gap-2 mt-1">
            <XCircle className="w-5 h-5" />
            {scorecard.tp_dismissed_missed} / {scorecard.fp_contained_erroneously}
          </div>
        </div>
        <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800">
          <div className="text-xs text-slate-400">Danni Collaterali / MTTD</div>
          <div className="text-xl font-bold font-mono text-rose-300 flex items-center gap-2 mt-1">
            <AlertTriangle className="w-5 h-5 shrink-0" />
            <span>
              {scorecard.healthy_isolated_collateral_count} ({scorecard.mttd_hours}h)
            </span>
          </div>
        </div>
      </div>

      {scorecard.timeline_highlights.length > 0 && (
        <div className="space-y-1.5 text-sm text-slate-200">
          {scorecard.timeline_highlights.map((h, i) => (
            <div key={i} className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-cyan-400 shrink-0" />
              <span>{h}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
