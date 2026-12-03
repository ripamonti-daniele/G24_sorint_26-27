import React, { useEffect, useState } from 'react';
import {
  Activity,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Compass,
  Crosshair,
  EyeOff,
  GraduationCap,
  HelpCircle,
  Layers,
  Lock,
  Network,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Users,
} from 'lucide-react';
import { STATUS_STYLES } from '../../components/DeviceIcon';
import { useCyberStore } from '../../store/useCyberStore';
import type { ActiveTab } from '../../types/cyber';
import {
  BLIND_TRAINEE_GUIDE_STEPS,
  GUIDED_MISSIONS,
  MSP_VLANS_TABLE,
  NODE_STATUS_LEGEND,
  QUICKSTART_STEPS,
  ROLE_MATRIX,
  SOC_ACTIONS_MATRIX,
  TUTORIAL_FAQS,
  TUTORIAL_PROGRESS_KEY,
} from './tutorialData';

type TutorialSubTab = 'quickstart' | 'missions' | 'network' | 'roles';

function loadChecklistProgress(): string[] {
  try {
    const raw = localStorage.getItem(TUTORIAL_PROGRESS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

function saveChecklistProgress(ids: string[]): void {
  try {
    localStorage.setItem(TUTORIAL_PROGRESS_KEY, JSON.stringify(ids));
    window.dispatchEvent(new CustomEvent('ecr-tutorial-progress', { detail: ids.length }));
  } catch {
    // ignore storage quota errors
  }
}

export const TutorialView: React.FC = () => {
  const { classroom, setActiveTab, setToast } = useCyberStore();
  const isBlindTrainee = Boolean(classroom?.role === 'trainee' && !classroom.revealed);

  const [subTab, setSubTab] = useState<TutorialSubTab>('quickstart');
  const [completedIds, setCompletedIds] = useState<string[]>(() => loadChecklistProgress());
  const [expandedMission, setExpandedMission] = useState<string>('mission-1');
  const [difficultyFilter, setDifficultyFilter] = useState<'Tutte' | 'Base' | 'Intermedio' | 'Avanzato' | 'Docente'>('Tutte');
  const [vlanTenantFilter, setVlanTenantFilter] = useState<'Tutti' | 'sorint-core' | 'tenant-alpha' | 'tenant-beta'>('Tutti');
  const [openFaqId, setOpenFaqId] = useState<string>('faq-reset');

  useEffect(() => {
    saveChecklistProgress(completedIds);
  }, [completedIds]);

  useEffect(() => {
    if (isBlindTrainee && subTab === 'missions') {
      setExpandedMission('mission-3');
    }
  }, [isBlindTrainee, subTab]);

  const toggleStep = (stepId: string) => {
    setCompletedIds((prev) =>
      prev.includes(stepId) ? prev.filter((id) => id !== stepId) : [...prev, stepId]
    );
  };

  const resetProgress = () => {
    setCompletedIds([]);
    setToast('Checklist Tutorial azzerata');
  };

  const handleNavigate = (tab: ActiveTab) => {
    if (isBlindTrainee && tab === 'simulator') {
      setActiveTab('soc');
      return;
    }
    setActiveTab(tab);
  };

  const totalSteps = QUICKSTART_STEPS.length;
  const completedCount = completedIds.filter((id) => QUICKSTART_STEPS.some((s) => s.id === id)).length;
  const progressPct = Math.round((completedCount / totalSteps) * 100);

  const visibleMissions = GUIDED_MISSIONS.filter((m) => {
    if (isBlindTrainee && (m.instructorOnly || m.hasOffensiveActions)) return false;
    if (difficultyFilter !== 'Tutte' && m.difficulty !== difficultyFilter) return false;
    return true;
  });

  const visibleVlans = MSP_VLANS_TABLE.filter(
    (v) => vlanTenantFilter === 'Tutti' || v.tenant === vlanTenantFilter
  );

  const diffBadge = (diff: string) => {
    if (diff === 'Docente') return 'bg-indigo-500/20 text-indigo-300 border-indigo-500/40';
    if (diff === 'Avanzato') return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
    if (diff === 'Intermedio') return 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40';
    return 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';
  };

  return (
    <div className="space-y-4 max-w-7xl mx-auto">
      {/* Header Banner */}
      <div className="p-5 rounded-xl bg-gradient-to-r from-[#0d172a] via-[#0b1324] to-[#0e1b30] border border-slate-800 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 uppercase tracking-wider">
            <Compass className="w-4 h-4" />
            <span>
              {isBlindTrainee
                ? 'Guida Rapida Analista SOC — Blind Mode Attivo'
                : 'Enterprise Cyber Range v3.1 · Guida Operativa Interattiva'}
            </span>
          </div>
          <h1 className="text-xl md:text-2xl font-bold text-white">
            {isBlindTrainee
              ? 'Guida Difensiva SOC Console (Modalità Trainee)'
              : 'Tutorial Interattivo, Missioni Guidate & Reference Rete MSP'}
          </h1>
          <p className="text-xs text-slate-400 max-w-2xl">
            {isBlindTrainee
              ? 'Concentrati sull’analisi degli alert, correlazione evidenze e contenimento senza impatto collaterale. Le viste e i percorsi offensivi restano bloccati fino al Debriefing.'
              : 'Impara in 5 minuti il flusso completo: esplorazione VLAN nel Network Lab, simulazioni multi-stadio, triage SOC con Alert Fatigue, Rollback collaterali e stanza d’aula Blind SOC.'}
          </p>
        </div>

        {/* Checklist Mini Counter */}
        {!isBlindTrainee && (
          <div className="px-4 py-2.5 rounded-xl bg-slate-900/90 border border-slate-700/80 min-w-[200px]">
              <div className="flex items-center justify-between text-xs mb-1.5">
              <span className="text-slate-400 font-medium">Avanzamento Primi 5 Min</span>
              <span className="font-mono font-bold text-cyan-300">
                {completedCount}/{totalSteps} ({progressPct}%)
              </span>
            </div>
            <div className="w-full h-2 rounded-full bg-slate-800 overflow-hidden">
              <div
                className="h-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all duration-300"
                style={{ width: `${progressPct}%` }}
              />
            </div>
          </div>
        )}
      </div>

      {/* Blind SOC Active Anti-Spoiler Alert + Quick Blue-Team Operational Guide (WP3) */}
      {isBlindTrainee && (
        <div className="p-4 rounded-xl bg-amber-950/20 border border-amber-500/40 space-y-4">
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-lg bg-amber-500/20 border border-amber-500/40 shrink-0">
              <EyeOff className="w-5 h-5 text-amber-300" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-amber-200">
                Sei in una sessione Blind SOC attiva ({classroom?.room_code})
              </h2>
              <p className="text-xs text-amber-100/80 mt-0.5">
                I percorsi offensivi, la guida al Simulator e i controlli Docente sono nascosti fino al Debriefing dell’Instructor. Qui trovi esattamente come investigare e contenere l’incidente lato Blue Team.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {BLIND_TRAINEE_GUIDE_STEPS.map((item) => (
              <div
                key={item.step}
                className="p-3.5 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-col justify-between gap-3"
              >
                <div className="space-y-2">
                  <h3 className="text-sm font-bold text-white">{item.title}</h3>
                  <p className="text-xs text-slate-300 leading-relaxed">{item.summary}</p>
                  <ul className="space-y-1 text-xs text-slate-300 list-disc list-inside leading-relaxed">
                    {item.details.map((d, i) => (
                      <li key={i}>{d}</li>
                    ))}
                  </ul>
                </div>
                <button
                  onClick={() => handleNavigate(item.targetTab)}
                  className="self-start px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 text-xs font-semibold flex items-center gap-1.5"
                >
                  <span>{item.ctaLabel}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="p-2 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-1.5">
          {[
            { id: 'quickstart', label: 'Primi 5 Minuti', icon: Sparkles },
            { id: 'missions', label: isBlindTrainee ? 'Lab Difensivo (SOC)' : '4 Missioni Guidate', icon: Crosshair },
            { id: 'network', label: 'Mappa Rete MSP & Legenda', icon: Network },
            { id: 'roles', label: 'Ruoli & FAQ Operative', icon: HelpCircle },
          ].map((t) => {
            const Icon = t.icon;
            const active = subTab === t.id;
            return (
              <button
                key={t.id}
                onClick={() => setSubTab(t.id as TutorialSubTab)}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition border ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
                    : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{t.label}</span>
              </button>
            );
          })}
        </div>

        {subTab === 'quickstart' && !isBlindTrainee && completedCount > 0 && (
          <button
            onClick={resetProgress}
            className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-slate-200 flex items-center gap-1"
          >
            <RotateCcw className="w-3 h-3" /> Azzera progressi
          </button>
        )}
      </div>

      {/* TAB 1: QUICKSTART CHECKLIST */}
      {subTab === 'quickstart' && (
        <div className="space-y-4">
          {/* Linear Workflow Visual Diagram */}
          <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                Ciclo Operativo Completo (6 Step)
              </h2>
              <span className="text-xs font-mono text-slate-300">Spunta i passaggi completati</span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
              {QUICKSTART_STEPS.map((st, idx) => {
                const done = completedIds.includes(st.id);
                const blockedInBlind = isBlindTrainee && st.targetTab === 'simulator';
                return (
                  <button
                    key={st.id}
                    onClick={() => !blockedInBlind && toggleStep(st.id)}
                    disabled={blockedInBlind}
                    className={`p-2.5 rounded-lg border text-left transition flex flex-col justify-between gap-1.5 ${
                      blockedInBlind
                        ? 'bg-slate-950/60 border-slate-800 opacity-50 cursor-not-allowed'
                        : done
                        ? 'bg-emerald-950/25 border-emerald-500/45 text-emerald-200'
                        : 'bg-slate-900/90 border-slate-800 hover:border-cyan-500/40 text-slate-200'
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className={done ? 'text-emerald-400 font-bold' : 'text-cyan-400'}>
                        STEP {idx + 1}
                      </span>
                      {blockedInBlind ? (
                        <Lock className="w-3.5 h-3.5 text-amber-400" />
                      ) : done ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                      ) : (
                        <span className="w-3.5 h-3.5 rounded-full border border-slate-600" />
                      )}
                    </div>
                    <div className="text-xs font-semibold leading-snug">{st.shortTitle}</div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Detailed 6 Checklist Cards */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {QUICKSTART_STEPS.map((st) => {
              const done = completedIds.includes(st.id);
              const blockedInBlind = isBlindTrainee && st.targetTab === 'simulator';
              return (
                <div
                  key={st.id}
                  className={`p-4 rounded-xl border transition flex flex-col justify-between gap-3 ${
                    done
                      ? 'bg-emerald-950/10 border-emerald-500/40'
                      : 'bg-[#0b1220] border-slate-800'
                  }`}
                >
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <label className="flex items-start gap-2.5 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={done}
                          disabled={blockedInBlind}
                          onChange={() => toggleStep(st.id)}
                          className="mt-1 accent-cyan-500"
                        />
                        <div>
                          <h3
                            className={`text-sm font-bold ${
                              done ? 'text-emerald-300 line-through decoration-emerald-500/50' : 'text-white'
                            }`}
                          >
                            {st.title}
                          </h3>
                          <p className="text-xs text-slate-300 mt-1">{st.objective}</p>
                        </div>
                      </label>
                    </div>

                    <div className="px-3.5 py-2.5 rounded-lg bg-slate-900/90 border border-slate-800 text-xs text-cyan-200 leading-relaxed">
                      <span className="font-bold text-cyan-400">Pro Tip:</span> {st.proTip}
                    </div>
                  </div>

                  <div className="flex items-center justify-between pt-2 border-t border-slate-800/80">
                    <button
                      onClick={() => toggleStep(st.id)}
                      disabled={blockedInBlind}
                      className="text-xs font-semibold text-slate-300 hover:text-white disabled:opacity-40"
                    >
                      {done ? 'Segna da completare' : 'Segna completato'}
                    </button>

                    {blockedInBlind ? (
                      <span className="px-3 py-1 rounded-lg bg-amber-500/15 border border-amber-500/35 text-amber-200 text-xs font-semibold flex items-center gap-1">
                        <Lock className="w-3 h-3" /> Bloccato in Blind Mode
                      </span>
                    ) : (
                      <button
                        onClick={() => handleNavigate(st.targetTab)}
                        className="px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 text-xs font-semibold flex items-center gap-1"
                      >
                        <span>Vai alla sezione →</span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* TAB 2: HANDS-ON MISSIONS */}
      {subTab === 'missions' && (
        <div className="space-y-3">
          {!isBlindTrainee && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              {(['Tutte', 'Base', 'Intermedio', 'Avanzato', 'Docente'] as const).map((lvl) => (
                <button
                  key={lvl}
                  onClick={() => setDifficultyFilter(lvl)}
                  className={`px-3 py-1 rounded-lg border font-semibold ${
                    difficultyFilter === lvl
                      ? 'bg-cyan-500/20 border-cyan-500/40 text-cyan-300'
                      : 'bg-[#0b1220] border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {lvl}
                </button>
              ))}
            </div>
          )}

          <div className="space-y-3">
            {visibleMissions.map((m) => {
              const isOpen = expandedMission === m.id;
              return (
                <div
                  key={m.id}
                  className="rounded-xl bg-[#0b1220] border border-slate-800 overflow-hidden"
                >
                  <button
                    onClick={() => setExpandedMission(isOpen ? '' : m.id)}
                    className="w-full p-4 text-left flex flex-wrap items-center justify-between gap-3 hover:bg-slate-900/40 transition"
                  >
                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`px-2.5 py-0.5 rounded text-xs font-bold border ${diffBadge(m.difficulty)}`}>
                          {m.difficulty}
                        </span>
                        <span className="px-2.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-xs font-mono text-slate-300 flex items-center gap-1">
                          <Clock className="w-3.5 h-3.5 text-cyan-400" /> {m.duration}
                        </span>
                      </div>
                      <h3 className="text-base font-bold text-white">{m.title}</h3>
                      <p className="text-sm text-slate-300 leading-relaxed">{m.summary}</p>
                    </div>
                    <div className="text-slate-400 shrink-0">
                      {isOpen ? <ChevronUp className="w-5 h-5" /> : <ChevronDown className="w-5 h-5" />}
                    </div>
                  </button>

                  {isOpen && (
                    <div className="px-4 pb-4 pt-2 border-t border-slate-800/80 space-y-3 bg-[#090f1d]">
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        {m.steps.map((s, idx) => (
                          <div key={idx} className="p-3 rounded-lg bg-slate-900/90 border border-slate-800 space-y-1">
                            <div className="text-xs font-mono font-bold text-cyan-400">PASSO {idx + 1}</div>
                            <div className="text-sm font-bold text-white">{s.title}</div>
                            <p className="text-xs text-slate-300 leading-relaxed">{s.detail}</p>
                          </div>
                        ))}
                      </div>

                      <div className="p-3 rounded-lg bg-emerald-950/15 border border-emerald-500/30 flex flex-wrap items-center justify-between gap-3">
                        <div className="text-xs text-emerald-200 max-w-2xl">
                          <span className="font-bold text-emerald-400">Risultato Atteso:</span> {m.expectedOutcome}
                        </div>
                        <button
                          onClick={() => handleNavigate(m.ctaTab)}
                          className="px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold shrink-0 flex items-center gap-1.5"
                        >
                          <span>{m.ctaLabel}</span>
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* TAB 3: MSP NETWORK MAP & LEGEND */}
      {subTab === 'network' && (
        <div className="space-y-4">
          {/* Status Legend + Key Engine Mechanics */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="lg:col-span-7 p-4 rounded-xl bg-[#0b1220] border border-slate-800 space-y-3">
              <h2 className="text-sm font-bold text-white flex items-center gap-2">
                <Shield className="w-4 h-4 text-cyan-400" /> Legenda Stati Dispositivi (Network Lab &amp; Dashboard)
              </h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {NODE_STATUS_LEGEND.map((item) => {
                  const st = STATUS_STYLES[item.status];
                  return (
                    <div key={item.status} className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800 space-y-1">
                      <div className="flex items-center gap-2">
                        <span className={`w-2 h-2 rounded-full ${st.dot}`} />
                        <span className={`px-2 py-0.5 rounded text-xs font-mono border ${st.badge}`}>
                          {item.label}
                        </span>
                      </div>
                      <p className="text-xs text-slate-300 leading-relaxed">{item.meaning}</p>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="lg:col-span-5 p-4 rounded-xl bg-[#0b1220] border border-slate-800 space-y-3">
              <h2 className="text-sm font-bold text-white flex items-center gap-2">
                <Layers className="w-4 h-4 text-emerald-400" /> Come Ragiona il Motore L2/L3 &amp; Protezioni Chiave
              </h2>
              <div className="space-y-2 text-xs text-slate-300">
                <div className="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800">
                  <span className="font-bold text-cyan-300">1. Raggiungibilità &amp; L2/L3:</span> ogni pacchetto verifica appartenenza IP/CIDR alla subnet, Default Gateway, trunk VLAN sugli switch, routing L3 e isolamento delle VLAN (`isolated=true`).
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800">
                  <span className="font-bold text-cyan-300">2. Regole Firewall / NGFW per Priorità:</span> le regole di emergenza SOC (`SOC-BLK-*`, Priority 1) vengono valutate prima di `FW-01..FW-99`; in assenza di match scatta implicit deny.
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800">
                  <span className="font-bold text-emerald-300">3. Dipendenze &amp; WORM:</span> `depends_on` e `hosted_on` propagano i disservizi a cascata (anche collaterali su nodi sani), mentre `immutable_backup` (su `vault-imm`) resiste ai ransomware.
                </div>
              </div>
            </div>
          </div>

          {/* 10 VLAN Reference Table */}
          <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold text-white">Architettura MSP a 10 VLAN (Topologia SORINT.lab)</h2>
                <p className="text-xs sm:text-sm text-slate-300">
                  Confronto tra preset iniziale Lab Baseline e preset Hardened MSP (con segmentazione inter-tenant attiva).
                </p>
              </div>
              <div className="flex flex-wrap gap-1.5 text-xs">
                {(['Tutti', 'sorint-core', 'tenant-alpha', 'tenant-beta'] as const).map((t) => (
                  <button
                    key={t}
                    onClick={() => setVlanTenantFilter(t)}
                    className={`px-2.5 py-1 rounded border font-mono ${
                      vlanTenantFilter === t
                        ? 'bg-cyan-500/20 border-cyan-500/40 text-cyan-300 font-bold'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {t}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="text-left text-slate-400 border-b border-slate-800">
                    <th className="pb-2">VLAN</th>
                    <th className="pb-2">Nome &amp; Zona</th>
                    <th className="pb-2">Tenant</th>
                    <th className="pb-2">Subnet / Gateway</th>
                    <th className="pb-2">Lab Baseline</th>
                    <th className="pb-2">Hardened MSP</th>
                    <th className="pb-2">Ruolo Operativo</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {visibleVlans.map((v) => (
                    <tr key={v.vlanId} className="hover:bg-slate-900/50">
                      <td className="py-2 font-mono font-bold text-cyan-400">V{v.vlanId}</td>
                      <td className="py-2">
                        <div className="font-semibold text-white">{v.name}</div>
                        <div className="text-xs text-slate-400">{v.zone}</div>
                      </td>
                      <td className="py-2 font-mono text-indigo-300">{v.tenant}</td>
                      <td className="py-2 font-mono text-slate-300">
                        {v.subnet} <span className="text-slate-400">(GW {v.gateway})</span>
                      </td>
                      <td className="py-2">
                        <span
                          className={`px-2.5 py-0.5 rounded text-xs font-semibold ${
                            v.basePreset === 'Isolata'
                              ? 'bg-emerald-500/15 text-emerald-300'
                              : 'bg-amber-500/15 text-amber-300'
                          }`}
                        >
                          {v.basePreset}
                        </span>
                      </td>
                      <td className="py-2">
                        <span
                          className={`px-2.5 py-0.5 rounded text-xs font-semibold ${
                            v.hardenedPreset === 'Isolata'
                              ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/35'
                              : 'bg-slate-800 text-slate-300'
                          }`}
                        >
                          {v.hardenedPreset}
                        </span>
                      </td>
                      <td className="py-2 text-slate-400">{v.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* SOC Actions & Rollback Matrix */}
          <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 space-y-3">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-400" /> Azioni SOC, Rischi Collaterali &amp; Rollback Reversibile
            </h2>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="text-left text-slate-400 border-b border-slate-800">
                    <th className="pb-2">Azione Contenimento</th>
                    <th className="pb-2">Effetto Deterministico</th>
                    <th className="pb-2">Rischio Collaterale</th>
                    <th className="pb-2">Come Fare Rollback</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {SOC_ACTIONS_MATRIX.map((row) => (
                    <tr key={row.action} className="hover:bg-slate-900/50">
                      <td className="py-2.5 pr-3 font-bold text-white whitespace-nowrap">{row.action}</td>
                      <td className="py-2.5 pr-3 text-slate-300">{row.effect}</td>
                      <td className="py-2.5 pr-3 text-amber-200/90">{row.collateralRisk}</td>
                      <td className="py-2.5 text-emerald-300">{row.rollback}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: ROLES MATRIX & OPERATIONAL FAQ */}
      {subTab === 'roles' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {ROLE_MATRIX.map((r) => (
              <div key={r.role} className={`p-4 rounded-xl border space-y-3 ${r.accent}`}>
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                      <Users className="w-4 h-4" /> {r.role}
                    </h3>
                  </div>
                  <span className="inline-block mt-1 px-2.5 py-0.5 rounded bg-slate-950/70 border border-slate-800 text-xs font-mono">
                    {r.badge}
                  </span>
                </div>
                <ul className="space-y-1.5 text-xs text-slate-200 list-disc list-inside">
                  {r.permissions.map((p, idx) => (
                    <li key={idx} className="leading-snug">{p}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>

          <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 space-y-2.5">
            <h2 className="text-sm font-bold text-white flex items-center gap-2 mb-2">
              <GraduationCap className="w-4 h-4 text-cyan-400" /> FAQ Operative &amp; Best Practice
            </h2>
            {TUTORIAL_FAQS.map((faq) => {
              const open = openFaqId === faq.id;
              return (
                <div key={faq.id} className="rounded-lg bg-slate-900/80 border border-slate-800 overflow-hidden">
                  <button
                    onClick={() => setOpenFaqId(open ? '' : faq.id)}
                    className="w-full px-3.5 py-2.5 text-left flex items-center justify-between gap-3 hover:bg-slate-800/40"
                  >
                    <span className="text-xs font-bold text-white">{faq.question}</span>
                    {open ? (
                      <ChevronUp className="w-4 h-4 text-slate-400 shrink-0" />
                    ) : (
                      <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
                    )}
                  </button>
                  {open && (
                    <div className="px-3.5 pb-3 pt-1 text-xs text-slate-300 border-t border-slate-800/70 leading-relaxed">
                      {faq.answer}
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          {!isBlindTrainee && (
            <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-2.5 text-slate-300">
                <BookOpen className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>
                  Vuoi approfondire teoria su Kill Chain, Multi-Tenancy e Zero Trust? Apri i 14 moduli della{' '}
                  <strong className="text-white">Cybersecurity Academy</strong>.
                </span>
              </div>
              <button
                onClick={() => handleNavigate('academy')}
                className="px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 font-semibold flex items-center gap-1"
              >
                <ShieldCheck className="w-3.5 h-3.5" /> Apri Academy (14 Moduli)
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
