import React, { useEffect, useMemo, useState } from 'react';
import {
  Award,
  BookOpen,
  CheckCircle2,
  Crosshair,
  FileSearch,
  HelpCircle,
  RotateCcw,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { api } from '../../api/client';
import { useCyberStore } from '../../store/useCyberStore';
import type {
  AcademyModule,
  InvestigationDrill,
  QuizGradeResult,
  QuizProgressEntry,
  QuizQuestion,
} from '../../types/cyber';

export const AcademyView: React.FC = () => {
  const { setActiveTab, setPreselectedAttackId, setError, user } = useCyberStore();
  const activeUserId = user?.id || 'analyst-default';
  const [subTab, setSubTab] = useState<'modules' | 'drill' | 'quiz'>('modules');

  // Modules state
  const [modules, setModules] = useState<AcademyModule[]>([]);
  const [selectedModId, setSelectedModId] = useState<string>('');

  // Drill state
  const [drill, setDrill] = useState<InvestigationDrill | null>(null);
  const [drillPhase, setDrillPhase] = useState(0);
  const [drillRisk, setDrillRisk] = useState(25);
  const [drillTrust, setDrillTrust] = useState(65);
  const [drillSourceFilter, setDrillSourceFilter] = useState('all');
  const [triageGuesses, setTriageGuesses] = useState<Record<string, boolean>>({});
  const [phaseFeedback, setPhaseFeedback] = useState<string | null>(null);
  const [drillFinished, setDrillFinished] = useState(false);

  // Quiz state
  const [quizLevel, setQuizLevel] = useState<'Tutti' | 'Base' | 'Intermedio' | 'Avanzato'>('Base');
  const [questions, setQuestions] = useState<QuizQuestion[]>([]);
  const [answers, setAnswers] = useState<Record<string, number>>({});
  const [gradeResult, setGradeResult] = useState<QuizGradeResult | null>(null);
  const [progressHistory, setProgressHistory] = useState<QuizProgressEntry[]>([]);

  useEffect(() => {
    Promise.all([api.getAcademyModules(), api.getAcademyDrill(), api.getQuizProgress(activeUserId)])
      .then(([mRes, dRes, pRes]) => {
        setModules(mRes.modules);
        if (mRes.modules[0]) setSelectedModId(mRes.modules[0].id);
        setDrill(dRes);
        setProgressHistory(pRes.history);
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Errore caricamento Academy'));
  }, [setError, activeUserId]);

  useEffect(() => {
    api
      .getQuizQuestions(quizLevel)
      .then((res) => {
        setQuestions(res.questions);
        setAnswers({});
        setGradeResult(null);
      })
      .catch(() => {});
  }, [quizLevel]);

  const selectedMod = useMemo(
    () => modules.find((m) => m.id === selectedModId) || modules[0],
    [modules, selectedModId]
  );

  const handleChooseDrillOption = (opt: {
    risk_delta: number;
    trust_delta: number;
    feedback: string;
    outcome?: string;
  }) => {
    setDrillRisk((r) => Math.max(0, Math.min(100, r + opt.risk_delta)));
    setDrillTrust((t) => Math.max(0, Math.min(100, t + opt.trust_delta)));
    setPhaseFeedback(opt.feedback);
    if (drill && drillPhase + 1 < drill.phases.length) {
      setDrillPhase((p) => p + 1);
    } else {
      setDrillFinished(true);
    }
  };

  const resetDrill = () => {
    setDrillPhase(0);
    setDrillRisk(25);
    setDrillTrust(65);
    setTriageGuesses({});
    setPhaseFeedback(null);
    setDrillFinished(false);
  };

  const handleSubmitQuiz = async () => {
    try {
      const res = await api.submitQuiz({
        user_id: activeUserId,
        level: quizLevel,
        answers,
      });
      setGradeResult(res);
      const pRes = await api.getQuizProgress(activeUserId);
      setProgressHistory(pRes.history);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore invio quiz');
    }
  };

  const visibleClues = useMemo(() => {
    if (!drill) return [];
    return drill.clues.filter(
      (c) => c.phase <= drillPhase && (drillSourceFilter === 'all' || c.source === drillSourceFilter)
    );
  }, [drill, drillPhase, drillSourceFilter]);

  return (
    <div className="space-y-4">
      {/* Sub-navigation */}
      <div className="p-3 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1.5 bg-slate-900 p-1 rounded-lg border border-slate-800">
          {[
            { id: 'modules', label: `Moduli Didattici (${modules.length})`, icon: BookOpen },
            { id: 'drill', label: 'SOC Drill: Il Collaboratore Paziente', icon: FileSearch },
            { id: 'quiz', label: 'Quiz Interattivo (3 Livelli)', icon: HelpCircle },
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
        <div className="text-xs text-slate-400">
          Formazione tecnica integrata con collegamento diretto agli scenari del simulatore
        </div>
      </div>

      {/* SUBTAB 1: 14 MODULES */}
      {subTab === 'modules' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-4 rounded-xl bg-[#0b1220] border border-slate-800 p-2.5 space-y-1.5 max-h-[660px] overflow-y-auto">
            {modules.map((m) => (
              <button
                key={m.id}
                onClick={() => setSelectedModId(m.id)}
                className={`w-full text-left p-2.5 rounded-lg border transition ${
                  selectedMod?.id === m.id
                    ? 'bg-cyan-500/15 border-cyan-500/50 text-white'
                    : 'bg-slate-900/60 border-slate-800 text-slate-300 hover:bg-slate-800'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold">
                    {m.order}. {m.title}
                  </span>
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-950 text-cyan-400 shrink-0">
                    {m.level}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 mt-0.5 line-clamp-1">{m.summary}</p>
              </button>
            ))}
          </div>

          {selectedMod && (
            <div className="lg:col-span-8 rounded-xl bg-[#0b1220] border border-slate-800 p-5 space-y-4 max-h-[660px] overflow-y-auto">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <div>
                  <span className="text-[11px] font-mono text-cyan-400 uppercase">
                    Modulo {selectedMod.order} • Livello {selectedMod.level}
                  </span>
                  <h2 className="text-xl font-bold text-white mt-0.5">{selectedMod.title}</h2>
                </div>
              </div>

              <div className="space-y-3 text-xs leading-relaxed">
                <div className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800">
                  <h3 className="text-cyan-300 font-bold mb-1">Spiegazione Teorica</h3>
                  <p className="text-slate-200">{selectedMod.theory}</p>
                </div>

                <div className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800">
                  <h3 className="text-indigo-300 font-bold mb-1">Approfondimento Tecnico</h3>
                  <p className="text-slate-200">{selectedMod.deep_dive}</p>
                </div>

                <div className="p-3.5 rounded-lg bg-emerald-950/20 border border-emerald-500/30">
                  <h3 className="text-emerald-300 font-bold mb-1">Esempio Applicativo</h3>
                  <p className="text-slate-200">{selectedMod.example}</p>
                </div>

                <div className="p-3.5 rounded-lg bg-black/50 border border-slate-800">
                  <h3 className="text-amber-300 font-bold mb-1.5">Schema Architetturale</h3>
                  <pre className="font-mono text-[11px] text-cyan-300 whitespace-pre-wrap">
                    {selectedMod.schematic}
                  </pre>
                </div>

                <div>
                  <h3 className="font-bold text-white mb-2">Glossario Essenziale</h3>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {selectedMod.glossary.map((g) => (
                      <div key={g.term} className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                        <div className="font-mono font-bold text-cyan-300">{g.term}</div>
                        <div className="text-slate-400 text-[11px] mt-0.5">{g.def}</div>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <h3 className="font-bold text-white mb-2">Sperimenta nel Simulatore</h3>
                  <div className="flex flex-wrap gap-2">
                    {selectedMod.linked_attacks.map((atkId) => (
                      <button
                        key={atkId}
                        onClick={() => {
                          setPreselectedAttackId(atkId);
                          setActiveTab('simulator');
                        }}
                        className="px-3 py-1.5 rounded-lg bg-rose-600/20 hover:bg-rose-600/35 border border-rose-500/40 text-rose-200 text-xs font-mono font-semibold flex items-center gap-1.5"
                      >
                        <Crosshair className="w-3.5 h-3.5" /> Simula: {atkId}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* SUBTAB 2: INVESTIGATION DRILL */}
      {subTab === 'drill' && drill && (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="text-[11px] font-mono text-cyan-400">{drill.origin_note}</div>
              <h2 className="text-lg font-bold text-white mt-0.5">{drill.title}</h2>
              <p className="text-xs text-slate-400 mt-1 max-w-3xl">{drill.intro}</p>
            </div>
            <button
              onClick={resetDrill}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold flex items-center gap-1.5"
            >
              <RotateCcw className="w-3.5 h-3.5" /> Riavvia Indagine
            </button>
          </div>

          {/* Risk & Trust Bars */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="p-3.5 rounded-xl bg-[#0b1220] border border-slate-800">
              <div className="flex justify-between text-xs mb-1.5">
                <span className="text-slate-300 font-semibold">Rischio Compromissione Supply Chain</span>
                <span className="font-mono font-bold text-red-400">{drillRisk}%</span>
              </div>
              <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-amber-500 to-red-500 transition-all"
                  style={{ width: `${drillRisk}%` }}
                />
              </div>
            </div>
            <div className="p-3.5 rounded-xl bg-[#0b1220] border border-slate-800">
              <div className="flex justify-between text-xs mb-1.5">
                <span className="text-slate-300 font-semibold">Affidabilità & Fiducia Team Dev/SOC</span>
                <span className="font-mono font-bold text-emerald-400">{drillTrust}%</span>
              </div>
              <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all"
                  style={{ width: `${drillTrust}%` }}
                />
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Phase & Decision Panel */}
            <div className="lg:col-span-6 p-4 rounded-xl bg-[#0b1220] border border-slate-800 space-y-4">
              {phaseFeedback && (
                <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-xs text-cyan-200">
                  <strong>Esito Decisione Precedente:</strong> {phaseFeedback}
                </div>
              )}

              {!drillFinished ? (
                (() => {
                  const phase = drill.phases[drillPhase];
                  return (
                    <div className="space-y-3">
                      <span className="px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 text-[10px] font-mono">
                        Fase {drillPhase + 1} di {drill.phases.length}
                      </span>
                      <h3 className="text-base font-bold text-white">{phase.title}</h3>
                      <p className="text-xs text-slate-300 leading-relaxed">{phase.text}</p>

                      {phase.decision ? (
                        <div className="space-y-2 pt-2">
                          <div className="text-xs font-bold text-amber-300">{phase.decision.question}</div>
                          {phase.decision.options.map((opt, idx) => (
                            <button
                              key={idx}
                              onClick={() => handleChooseDrillOption(opt)}
                              className="w-full text-left p-3 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 hover:border-cyan-500/50 text-xs text-slate-200 transition"
                            >
                              {opt.text}
                            </button>
                          ))}
                        </div>
                      ) : (
                        <button
                          onClick={() => setDrillPhase((p) => p + 1)}
                          className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold"
                        >
                          Avanza alla Fase Successiva →
                        </button>
                      )}
                    </div>
                  );
                })()
              ) : (
                <div className="p-4 rounded-xl bg-slate-900 border border-slate-700 space-y-3">
                  <div className="flex items-center gap-2 text-base font-bold text-white">
                    <Award className="w-5 h-5 text-cyan-400" />
                    Indagine Completata
                  </div>
                  <p className="text-xs text-slate-300">
                    Rischio Finale: <strong className="text-red-400">{drillRisk}%</strong> • Fiducia Team:{' '}
                    <strong className="text-emerald-400">{drillTrust}%</strong>
                  </p>
                  <p className="text-xs text-slate-400">
                    {drillRisk <= 20
                      ? 'Eccellente: hai applicato principi DevSecOps, correlato i segnali deboli e contenuto la compromissione supply chain preservando le evidenze forensi.'
                      : 'Alcune decisioni hanno aumentato l’esposizione della pipeline CI/CD. Rivedi gli indizi reali a destra e riprova l’indagine.'}
                  </p>
                </div>
              )}
            </div>

            {/* Clues Triage Panel */}
            <div className="lg:col-span-6 p-4 rounded-xl bg-[#0b1220] border border-slate-800 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-bold text-white">
                  Triage Indizi (Segnali Reali vs Falsi Positivi)
                </h3>
                <select
                  value={drillSourceFilter}
                  onChange={(e) => setDrillSourceFilter(e.target.value)}
                  className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-xs"
                >
                  <option value="all">Tutte le fonti</option>
                  {Object.entries(drill.sources).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-2 max-h-[380px] overflow-y-auto pr-1">
                {visibleClues.map((clue) => {
                  const guessed = triageGuesses[clue.id];
                  const hasGuess = guessed !== undefined;
                  const correct = hasGuess && guessed === clue.is_real;
                  return (
                    <div
                      key={clue.id}
                      className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 text-xs space-y-2"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="px-1.5 py-0.5 rounded bg-slate-950 text-cyan-400 font-mono text-[10px]">
                          {drill.sources[clue.source] || clue.source}
                        </span>
                        <div className="flex gap-1.5">
                          <button
                            onClick={() => setTriageGuesses({ ...triageGuesses, [clue.id]: true })}
                            className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${
                              guessed === true
                                ? 'bg-red-500/25 border-red-500 text-red-200'
                                : 'bg-slate-950 border-slate-700 text-slate-400'
                            }`}
                          >
                            Segnale Reale
                          </button>
                          <button
                            onClick={() => setTriageGuesses({ ...triageGuesses, [clue.id]: false })}
                            className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${
                              guessed === false
                                ? 'bg-emerald-500/25 border-emerald-500 text-emerald-200'
                                : 'bg-slate-950 border-slate-700 text-slate-400'
                            }`}
                          >
                            Falso Positivo
                          </button>
                        </div>
                      </div>
                      <p className="text-slate-200">{clue.text}</p>
                      {hasGuess && (
                        <div
                          className={`p-2 rounded text-[11px] border ${
                            correct
                              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                              : 'bg-amber-500/10 border-amber-500/30 text-amber-200'
                          }`}
                        >
                          <strong>{correct ? 'Valutazione Corretta:' : 'Attenzione:'}</strong> {clue.why}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* SUBTAB 3: INTERACTIVE QUIZ ENGINE */}
      {subTab === 'quiz' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-8 space-y-4">
            <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-bold text-white">Quiz Tecnico Certificato</h2>
                <p className="text-xs text-slate-400">
                  Domande a risposta multipla, Vero/Falso, analisi log SIEM/AD, scenari e contromisure.
                </p>
              </div>
              <div className="flex gap-1.5">
                {(['Base', 'Intermedio', 'Avanzato', 'Tutti'] as const).map((lvl) => (
                  <button
                    key={lvl}
                    onClick={() => setQuizLevel(lvl)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold border ${
                      quizLevel === lvl
                        ? 'bg-cyan-500/20 border-cyan-500/50 text-cyan-300'
                        : 'bg-slate-900 border-slate-800 text-slate-400'
                    }`}
                  >
                    {lvl}
                  </button>
                ))}
              </div>
            </div>

            {!gradeResult ? (
              <div className="space-y-3">
                {questions.map((q, idx) => (
                  <div key={q.id} className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 space-y-2.5">
                    <div className="flex items-center justify-between gap-2 text-[10px] font-mono">
                      <span className="text-cyan-400">
                        Domanda {idx + 1}/{questions.length} • {q.level}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300 uppercase">
                        {q.type}
                      </span>
                    </div>
                    <div className="text-sm font-semibold text-white">{q.question}</div>
                    <div className="space-y-1.5">
                      {q.options.map((opt, oIdx) => {
                        const chosen = answers[q.id] === oIdx;
                        return (
                          <button
                            key={oIdx}
                            onClick={() => setAnswers({ ...answers, [q.id]: oIdx })}
                            className={`w-full text-left p-2.5 rounded-lg border text-xs transition ${
                              chosen
                                ? 'bg-cyan-500/20 border-cyan-400 text-white'
                                : 'bg-slate-900/70 border-slate-800 text-slate-300 hover:bg-slate-800'
                            }`}
                          >
                            {opt}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ))}

                <button
                  onClick={handleSubmitQuiz}
                  disabled={Object.keys(answers).length === 0}
                  className="w-full py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 text-white text-sm font-bold"
                >
                  Verifica Risposte e Registra Punteggio ({Object.keys(answers).length}/{questions.length})
                </button>
              </div>
            ) : (
              <div className="space-y-3">
                <div
                  className={`p-5 rounded-xl border flex flex-wrap items-center justify-between gap-4 ${
                    gradeResult.passed
                      ? 'bg-emerald-950/25 border-emerald-500/40'
                      : 'bg-red-950/25 border-red-500/40'
                  }`}
                >
                  <div>
                    <div className="text-xs font-mono uppercase text-slate-300">
                      Risultato Quiz ({gradeResult.level})
                    </div>
                    <div className="text-3xl font-bold font-mono text-white mt-1">
                      {gradeResult.score_pct}% ({gradeResult.correct_count}/{gradeResult.total_questions})
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <span
                      className={`px-3 py-1 rounded-full text-xs font-bold border ${
                        gradeResult.passed
                          ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                          : 'bg-red-500/20 text-red-300 border-red-500/40'
                      }`}
                    >
                      {gradeResult.passed ? 'SUPERATO (≥70%)' : 'NON SUPERATO (<70%)'}
                    </span>
                    <button
                      onClick={() => {
                        setGradeResult(null);
                        setAnswers({});
                      }}
                      className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-white"
                    >
                      Ripeti Quiz
                    </button>
                  </div>
                </div>

                {gradeResult.results.map((r) => (
                  <div
                    key={r.question_id}
                    className={`p-4 rounded-xl border text-xs space-y-1.5 ${
                      r.is_correct
                        ? 'bg-emerald-950/15 border-emerald-500/30'
                        : 'bg-red-950/15 border-red-500/30'
                    }`}
                  >
                    <div className="flex items-center gap-2 font-bold text-white">
                      {r.is_correct ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                      ) : (
                        <XCircle className="w-4 h-4 text-red-400 shrink-0" />
                      )}
                      <span>{r.question}</span>
                    </div>
                    <div className="pl-6 text-slate-300">
                      Tua risposta: <span className="font-semibold">{r.selected_text}</span>
                    </div>
                    {!r.is_correct && (
                      <div className="pl-6 text-emerald-300">
                        Risposta corretta: <span className="font-semibold">{r.correct_text}</span>
                      </div>
                    )}
                    <div className="pl-6 text-slate-400 italic">{r.explanation}</div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Quiz Progress History */}
          <div className="lg:col-span-4 p-4 rounded-xl bg-[#0b1220] border border-slate-800 h-fit space-y-3">
            <div className="flex items-center gap-2 text-sm font-bold text-white">
              <ShieldAlert className="w-4 h-4 text-cyan-400" />
              <span>Progressi Registrati</span>
            </div>
            {progressHistory.length === 0 ? (
              <div className="text-xs text-slate-500 py-6 text-center">
                Completa un quiz per salvare il punteggio nello storico.
              </div>
            ) : (
              <div className="space-y-2 max-h-[500px] overflow-y-auto">
                {progressHistory.map((h) => (
                  <div
                    key={h.id}
                    className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-between text-xs"
                  >
                    <div>
                      <div className="font-semibold text-white">Livello {h.level}</div>
                      <div className="text-[10px] text-slate-500">
                        {h.correct_count}/{h.total_questions} corrette
                      </div>
                    </div>
                    <span
                      className={`font-mono font-bold px-2 py-0.5 rounded ${
                        h.passed ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'
                      }`}
                    >
                      {h.score_pct}%
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
