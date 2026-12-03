import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Award,
  BookOpen,
  CheckCircle2,
  Compass,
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

const LAST_MODULE_KEY = 'ecr_last_academy_module';

export const AcademyView: React.FC = () => {
  const { setActiveTab, setPreselectedAttackId, setError, user, classroom } = useCyberStore();
  const isBlindTrainee = Boolean(classroom?.role === 'trainee' && !classroom.revealed);
  const activeUserId = user?.id || 'analyst-default';
  const [subTab, setSubTab] = useState<'modules' | 'drill' | 'quiz'>('modules');

  // Modules state
  const [modules, setModules] = useState<AcademyModule[]>([]);
  const [selectedModId, setSelectedModId] = useState<string>('');
  const [savedModId, setSavedModId] = useState<string>(() => {
    try {
      return localStorage.getItem(LAST_MODULE_KEY) || '';
    } catch {
      return '';
    }
  });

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
        const restored =
          savedModId && mRes.modules.some((m) => m.id === savedModId)
            ? savedModId
            : mRes.modules[0]?.id || '';
        setSelectedModId(restored);
        setDrill(dRes);
        setProgressHistory(pRes.history);
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Errore caricamento Academy'));
  }, [setError, activeUserId, savedModId]);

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

  const handleSelectModule = (modId: string) => {
    setSelectedModId(modId);
    setSavedModId(modId);
    try {
      localStorage.setItem(LAST_MODULE_KEY, modId);
    } catch {
      // ignore storage errors
    }
  };

  const selectedMod = useMemo(
    () => modules.find((m) => m.id === selectedModId) || modules[0],
    [modules, selectedModId]
  );

  const resumeModule = useMemo(
    () => (savedModId ? modules.find((m) => m.id === savedModId) : undefined),
    [modules, savedModId]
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
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Resume Progress Strip */}
      {(resumeModule || progressHistory.length > 0) && (
        <div className="p-5 rounded-2xl bg-gradient-to-r from-[#0d182d] via-[#0b1324] to-[#0e1b30] border border-cyan-500/35 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-cyan-500/15 border border-cyan-500/35 shrink-0">
              <Compass className="w-5 h-5 text-cyan-300" />
            </div>
            <div>
              <div className="text-xs font-mono uppercase text-cyan-300 font-semibold">
                Riprendi da dove eri rimasto
              </div>
              <div className="text-base font-bold text-white">
                {resumeModule
                  ? `Modulo ${resumeModule.order}: ${resumeModule.title}`
                  : 'Percorso Didattico SORINT.lab'}
              </div>
              {progressHistory[0] && (
                <div className="text-sm text-slate-300">
                  Ultimo Quiz ({progressHistory[0].level}):{' '}
                  <strong className="text-emerald-300">{progressHistory[0].score_pct}%</strong>
                </div>
              )}
            </div>
          </div>

          {resumeModule && (
            <button
              onClick={() => {
                setSubTab('modules');
                handleSelectModule(resumeModule.id);
              }}
              className="px-4 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-bold flex items-center gap-2 transition"
            >
              <span>Riprendi Modulo</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          )}
        </div>
      )}

      {/* Sub-navigation */}
      <div className="p-4 rounded-2xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-2 bg-slate-900 p-1.5 rounded-xl border border-slate-800">
          {[
            { id: 'modules', label: `Moduli Didattici (${modules.length})`, icon: BookOpen },
            { id: 'drill', label: 'SOC Drill: Il Collaboratore Paziente', icon: FileSearch },
            { id: 'quiz', label: 'Quiz Certificati (3 Livelli)', icon: HelpCircle },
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
      </div>

      {/* SUBTAB 1: 14 MODULES */}
      {subTab === 'modules' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-4 rounded-2xl bg-[#0b1220] border border-slate-800 p-4 space-y-2.5 max-h-[720px] overflow-y-auto">
            {modules.map((m) => (
              <button
                key={m.id}
                onClick={() => handleSelectModule(m.id)}
                className={`w-full text-left p-4 rounded-xl border transition ${
                  selectedMod?.id === m.id
                    ? 'bg-cyan-500/15 border-cyan-500/50 text-white'
                    : 'bg-slate-900/60 border-slate-800 text-slate-200 hover:bg-slate-800'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-bold">
                    {m.order}. {m.title}
                  </span>
                  <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-slate-950 text-cyan-300 shrink-0">
                    {m.level}
                  </span>
                </div>
                <p className="text-xs text-slate-300 mt-1.5 line-clamp-2 leading-relaxed">
                  {m.summary}
                </p>
              </button>
            ))}
          </div>

          {selectedMod && (
            <div className="lg:col-span-8 rounded-2xl bg-[#0b1220] border border-slate-800 p-6 lg:p-7 space-y-6 max-h-[720px] overflow-y-auto">
              <div className="border-b border-slate-800 pb-4">
                <span className="text-xs font-mono text-cyan-300 uppercase">
                  Modulo {selectedMod.order} · Livello {selectedMod.level}
                </span>
                <h2 className="text-2xl font-bold text-white mt-1">{selectedMod.title}</h2>
              </div>

              <div className="space-y-5">
                <div className="p-5 rounded-xl bg-slate-900/75 border border-slate-800 space-y-2">
                  <h3 className="text-lg font-semibold text-cyan-300">Spiegazione Teorica</h3>
                  <p className="text-base leading-7 text-slate-200">{selectedMod.theory}</p>
                </div>

                <div className="p-5 rounded-xl bg-slate-900/75 border border-slate-800 space-y-2">
                  <h3 className="text-lg font-semibold text-indigo-300">Approfondimento Tecnico</h3>
                  <p className="text-base leading-7 text-slate-200">{selectedMod.deep_dive}</p>
                </div>

                <div className="p-5 rounded-xl bg-emerald-950/20 border border-emerald-500/35 space-y-2">
                  <h3 className="text-lg font-semibold text-emerald-300">Esempio Applicativo</h3>
                  <p className="text-base leading-7 text-slate-100">{selectedMod.example}</p>
                </div>

                <div className="p-5 rounded-xl bg-black/50 border border-slate-800 space-y-2">
                  <h3 className="text-lg font-semibold text-amber-300">Schema Architetturale</h3>
                  <pre className="font-mono text-xs sm:text-sm text-cyan-300 whitespace-pre-wrap leading-relaxed">
                    {selectedMod.schematic}
                  </pre>
                </div>

                <div className="space-y-3">
                  <h3 className="text-lg font-semibold text-white">Glossario Essenziale</h3>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    {selectedMod.glossary.map((g) => (
                      <div
                        key={g.term}
                        className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-1"
                      >
                        <div className="font-mono text-sm font-bold text-cyan-300">{g.term}</div>
                        <div className="text-sm text-slate-300 leading-relaxed">{g.def}</div>
                      </div>
                    ))}
                  </div>
                </div>

                {!isBlindTrainee && (
                  <div className="space-y-3 pt-2">
                    <h3 className="text-lg font-semibold text-white">Sperimenta nel Simulatore</h3>
                    <div className="flex flex-wrap gap-3">
                      {selectedMod.linked_attacks.map((atkId) => (
                        <button
                          key={atkId}
                          onClick={() => {
                            setPreselectedAttackId(atkId);
                            setActiveTab('simulator');
                          }}
                          className="px-4 py-2.5 rounded-xl bg-rose-600/20 hover:bg-rose-600/35 border border-rose-500/40 text-rose-100 text-sm font-mono font-semibold flex items-center gap-2 transition"
                        >
                          <Crosshair className="w-4 h-4" /> Simula: {atkId}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* SUBTAB 2: INVESTIGATION DRILL */}
      {subTab === 'drill' && drill && (
        <div className="space-y-5">
          <div className="p-6 rounded-2xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="text-xs font-mono text-cyan-300">{drill.origin_note}</div>
              <h2 className="text-xl font-bold text-white mt-1">{drill.title}</h2>
              <p className="text-base text-slate-300 mt-1 leading-relaxed max-w-3xl">
                {drill.intro}
              </p>
            </div>
            <button
              onClick={resetDrill}
              className="px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm font-semibold flex items-center gap-2"
            >
              <RotateCcw className="w-4 h-4" /> Riavvia Indagine
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <div className="p-5 rounded-2xl bg-[#0b1220] border border-slate-800">
              <div className="flex justify-between text-sm mb-2">
                <span className="text-slate-200 font-semibold">Rischio Supply Chain</span>
                <span className="font-mono font-bold text-red-400">{drillRisk}%</span>
              </div>
              <div className="w-full h-2.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-amber-500 to-red-500 transition-all"
                  style={{ width: `${drillRisk}%` }}
                />
              </div>
            </div>
            <div className="p-5 rounded-2xl bg-[#0b1220] border border-slate-800">
              <div className="flex justify-between text-sm mb-2">
                <span className="text-slate-200 font-semibold">Affidabilità Team Dev/SOC</span>
                <span className="font-mono font-bold text-emerald-400">{drillTrust}%</span>
              </div>
              <div className="w-full h-2.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all"
                  style={{ width: `${drillTrust}%` }}
                />
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-6 p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-4">
              {phaseFeedback && (
                <div className="p-4 rounded-xl bg-cyan-500/10 border border-cyan-500/35 text-sm text-cyan-100 leading-relaxed">
                  <strong>Esito Decisione:</strong> {phaseFeedback}
                </div>
              )}

              {!drillFinished ? (
                (() => {
                  const phase = drill.phases[drillPhase];
                  return (
                    <div className="space-y-4">
                      <span className="px-3 py-1 rounded-full bg-indigo-500/20 text-indigo-200 text-xs font-mono">
                        Fase {drillPhase + 1} di {drill.phases.length}
                      </span>
                      <h3 className="text-xl font-bold text-white">{phase.title}</h3>
                      <p className="text-base leading-7 text-slate-200">{phase.text}</p>

                      {phase.decision ? (
                        <div className="space-y-2.5 pt-2">
                          <div className="text-sm font-bold text-amber-300">
                            {phase.decision.question}
                          </div>
                          {phase.decision.options.map((opt, idx) => (
                            <button
                              key={idx}
                              onClick={() => handleChooseDrillOption(opt)}
                              className="w-full text-left p-4 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 hover:border-cyan-500/50 text-sm text-slate-100 transition"
                            >
                              {opt.text}
                            </button>
                          ))}
                        </div>
                      ) : (
                        <button
                          onClick={() => setDrillPhase((p) => p + 1)}
                          className="px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-bold"
                        >
                          Avanza alla Fase Successiva →
                        </button>
                      )}
                    </div>
                  );
                })()
              ) : (
                <div className="p-5 rounded-xl bg-slate-900 border border-slate-700 space-y-3">
                  <div className="flex items-center gap-2 text-lg font-bold text-white">
                    <Award className="w-6 h-6 text-cyan-400" />
                    Indagine Completata
                  </div>
                  <p className="text-base text-slate-200">
                    Rischio Finale: <strong className="text-red-400">{drillRisk}%</strong> · Fiducia Team:{' '}
                    <strong className="text-emerald-400">{drillTrust}%</strong>
                  </p>
                  <p className="text-sm text-slate-300 leading-relaxed">
                    {drillRisk <= 20
                      ? 'Eccellente: hai correlato i segnali deboli e contenuto la compromissione supply chain.'
                      : 'Alcune decisioni hanno aumentato il rischio CI/CD. Rivedi gli indizi reali a destra e riprova.'}
                  </p>
                </div>
              )}
            </div>

            <div className="lg:col-span-6 p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-lg font-semibold text-white">Triage Indizi</h3>
                <select
                  value={drillSourceFilter}
                  onChange={(e) => setDrillSourceFilter(e.target.value)}
                  className="px-3 py-1.5 rounded-xl bg-slate-900 border border-slate-700 text-xs text-slate-200"
                >
                  <option value="all">Tutte le fonti</option>
                  {Object.entries(drill.sources).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-3 max-h-[440px] overflow-y-auto pr-1">
                {visibleClues.map((clue) => {
                  const guessed = triageGuesses[clue.id];
                  const hasGuess = guessed !== undefined;
                  const correct = hasGuess && guessed === clue.is_real;
                  return (
                    <div
                      key={clue.id}
                      className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 text-sm space-y-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="px-2.5 py-0.5 rounded bg-slate-950 text-cyan-300 font-mono text-xs">
                          {drill.sources[clue.source] || clue.source}
                        </span>
                        <div className="flex gap-2">
                          <button
                            onClick={() => setTriageGuesses({ ...triageGuesses, [clue.id]: true })}
                            className={`px-3 py-1 rounded-lg text-xs font-semibold border ${
                              guessed === true
                                ? 'bg-red-500/25 border-red-500 text-red-100'
                                : 'bg-slate-950 border-slate-700 text-slate-300'
                            }`}
                          >
                            Segnale Reale
                          </button>
                          <button
                            onClick={() => setTriageGuesses({ ...triageGuesses, [clue.id]: false })}
                            className={`px-3 py-1 rounded-lg text-xs font-semibold border ${
                              guessed === false
                                ? 'bg-emerald-500/25 border-emerald-500 text-emerald-100'
                                : 'bg-slate-950 border-slate-700 text-slate-300'
                            }`}
                          >
                            Falso Positivo
                          </button>
                        </div>
                      </div>
                      <p className="text-slate-100 leading-relaxed">{clue.text}</p>
                      {hasGuess && (
                        <div
                          className={`p-3 rounded-lg text-xs border ${
                            correct
                              ? 'bg-emerald-500/10 border-emerald-500/35 text-emerald-200'
                              : 'bg-amber-500/10 border-amber-500/35 text-amber-100'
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

      {/* SUBTAB 3: QUIZ */}
      {subTab === 'quiz' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-8 space-y-5">
            <div className="p-5 rounded-2xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="text-lg font-bold text-white">Quiz Tecnico Certificato</h2>
                <p className="text-sm text-slate-300 mt-0.5">
                  Domande su log SIEM/AD, difesa perimetrale, ransomware e architettura Zero Trust.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {(['Base', 'Intermedio', 'Avanzato', 'Tutti'] as const).map((lvl) => (
                  <button
                    key={lvl}
                    onClick={() => setQuizLevel(lvl)}
                    className={`px-3.5 py-2 rounded-xl text-sm font-semibold border ${
                      quizLevel === lvl
                        ? 'bg-cyan-500/20 border-cyan-500/50 text-cyan-200'
                        : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-white'
                    }`}
                  >
                    {lvl}
                  </button>
                ))}
              </div>
            </div>

            {!gradeResult ? (
              <div className="space-y-4">
                {questions.map((q, idx) => (
                  <div
                    key={q.id}
                    className="p-5 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-3"
                  >
                    <div className="flex items-center justify-between gap-2 text-xs font-mono">
                      <span className="text-cyan-300">
                        Domanda {idx + 1}/{questions.length} · {q.level}
                      </span>
                      <span className="px-2.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-200 uppercase">
                        {q.type}
                      </span>
                    </div>
                    <div className="text-base font-semibold text-white leading-relaxed">
                      {q.question}
                    </div>
                    <div className="space-y-2">
                      {q.options.map((opt, oIdx) => {
                        const chosen = answers[q.id] === oIdx;
                        return (
                          <button
                            key={oIdx}
                            onClick={() => setAnswers({ ...answers, [q.id]: oIdx })}
                            className={`w-full text-left p-3.5 rounded-xl border text-sm transition ${
                              chosen
                                ? 'bg-cyan-500/20 border-cyan-400 text-white'
                                : 'bg-slate-900/70 border-slate-800 text-slate-200 hover:bg-slate-800'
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
                  className="w-full py-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 text-white text-base font-bold transition"
                >
                  Verifica Risposte ({Object.keys(answers).length}/{questions.length})
                </button>
              </div>
            ) : (
              <div className="space-y-4">
                <div
                  className={`p-6 rounded-2xl border flex flex-wrap items-center justify-between gap-4 ${
                    gradeResult.passed
                      ? 'bg-emerald-950/25 border-emerald-500/40'
                      : 'bg-red-950/25 border-red-500/40'
                  }`}
                >
                  <div>
                    <div className="text-xs font-mono uppercase text-slate-200">
                      Risultato Quiz ({gradeResult.level})
                    </div>
                    <div className="text-3xl font-bold font-mono text-white mt-1">
                      {gradeResult.score_pct}% ({gradeResult.correct_count}/{gradeResult.total_questions})
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <span
                      className={`px-3.5 py-1.5 rounded-full text-xs font-bold border ${
                        gradeResult.passed
                          ? 'bg-emerald-500/20 text-emerald-200 border-emerald-500/40'
                          : 'bg-red-500/20 text-red-200 border-red-500/40'
                      }`}
                    >
                      {gradeResult.passed ? 'SUPERATO (≥70%)' : 'NON SUPERATO (<70%)'}
                    </span>
                    <button
                      onClick={() => {
                        setGradeResult(null);
                        setAnswers({});
                      }}
                      className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-sm font-semibold text-white"
                    >
                      Ripeti Quiz
                    </button>
                  </div>
                </div>

                {gradeResult.results.map((r) => (
                  <div
                    key={r.question_id}
                    className={`p-5 rounded-2xl border text-sm space-y-2 ${
                      r.is_correct
                        ? 'bg-emerald-950/15 border-emerald-500/35'
                        : 'bg-red-950/15 border-red-500/35'
                    }`}
                  >
                    <div className="flex items-center gap-2 font-bold text-white">
                      {r.is_correct ? (
                        <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
                      ) : (
                        <XCircle className="w-5 h-5 text-red-400 shrink-0" />
                      )}
                      <span>{r.question}</span>
                    </div>
                    <div className="pl-7 text-slate-200">
                      Tua risposta: <span className="font-semibold">{r.selected_text}</span>
                    </div>
                    {!r.is_correct && (
                      <div className="pl-7 text-emerald-300">
                        Risposta corretta: <span className="font-semibold">{r.correct_text}</span>
                      </div>
                    )}
                    <div className="pl-7 text-slate-300 italic">{r.explanation}</div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Quiz Progress History */}
          <div className="lg:col-span-4 p-5 rounded-2xl bg-[#0b1220] border border-slate-800 h-fit space-y-4">
            <div className="flex items-center gap-2 text-lg font-semibold text-white">
              <ShieldAlert className="w-5 h-5 text-cyan-400" />
              <span>Progressi Registrati</span>
            </div>
            {progressHistory.length === 0 ? (
              <div className="text-sm text-slate-400 py-8 text-center">
                Completa un quiz per salvare il punteggio nello storico.
              </div>
            ) : (
              <div className="space-y-2.5 max-h-[520px] overflow-y-auto">
                {progressHistory.map((h) => (
                  <div
                    key={h.id}
                    className="p-3.5 rounded-xl bg-slate-900 border border-slate-800 flex items-center justify-between text-sm"
                  >
                    <div>
                      <div className="font-semibold text-white">Livello {h.level}</div>
                      <div className="text-xs text-slate-400">
                        {h.correct_count}/{h.total_questions} corrette
                      </div>
                    </div>
                    <span
                      className={`font-mono font-bold px-2.5 py-1 rounded-lg ${
                        h.passed ? 'bg-emerald-500/20 text-emerald-200' : 'bg-red-500/20 text-red-200'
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
