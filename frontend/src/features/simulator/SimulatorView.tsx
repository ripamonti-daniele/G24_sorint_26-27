import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertOctagon,
  ArrowRight,
  CheckCircle2,
  Crosshair,
  GitBranch,
  Layers,
  Pause,
  Play,
  Plus,
  RotateCcw,
  Save,
  Search,
  ShieldAlert,
  Sparkles,
  StepForward,
  Trash2,
  Zap,
} from 'lucide-react';
import { api } from '../../api/client';
import { STATUS_STYLES } from '../../components/DeviceIcon';
import { RangeSlider } from '../../components/RangeSlider';
import { useCyberStore } from '../../store/useCyberStore';
import type { AttackChain, AttackChainStep, AttackDefinition } from '../../types/cyber';

type SimModeTab = 'recommended' | 'single' | 'chain' | 'builder';

const SPEED_STEPS = [
  { value: 0.5, label: '0.5x Lento', description: 'Ritmo didattico ideale per commentare ogni singolo passaggio in aula.' },
  { value: 1, label: '1x Normale', description: 'Velocità standard del motore di simulazione (1 tick ogni ~1.2s).' },
  { value: 2, label: '2x Veloce', description: 'Accelerazione 2x per osservare rapidamente propagazione e alert.' },
  { value: 4, label: '4x Rapido', description: 'Massima velocità per test immediati di impatto e resilienza.' },
];

interface RecommendedCardDef {
  id: string;
  title: string;
  difficulty: string;
  summary: string;
  kind: 'chain' | 'attack';
  chainId?: string;
  attackId?: string;
  defaultSrc?: string;
  defaultDst?: string;
}

const RECOMMENDED_SCENARIOS: RecommendedCardDef[] = [
  {
    id: 'rec-msp',
    title: 'Compromissione MSP Cross-Tenant',
    difficulty: 'Avanzato',
    summary: 'Dal laptop DevOps al Bastion RMM fino al movimento trasversale verso i tenant gestiti.',
    kind: 'chain',
    chainId: 'chain_msp_compromise',
  },
  {
    id: 'rec-ransomware',
    title: 'Ransomware Enterprise',
    difficulty: 'Intermedio',
    summary: 'Cifratura file server condiviso e verifica tenuta di EDR e Immutable Backup WORM.',
    kind: 'attack',
    attackId: 'ransomware',
    defaultSrc: 'ws-admin',
    defaultDst: 'srv-file',
  },
  {
    id: 'rec-sqli',
    title: 'SQL Injection su DMZ',
    difficulty: 'Base',
    summary: 'Attacco applicativo da Internet verso il portale Web in DMZ per esfiltrare dati dal DB.',
    kind: 'attack',
    attackId: 'sqli',
    defaultSrc: 'internet',
    defaultDst: 'web-dmz',
  },
  {
    id: 'rec-kerb',
    title: 'Active Directory Kerberoasting',
    difficulty: 'Avanzato',
    summary: 'Estrazione ticket di servizio SPN da postazione interna verso il Domain Controller AD.',
    kind: 'attack',
    attackId: 'kerberoasting',
    defaultSrc: 'pc-corp-01',
    defaultDst: 'dc-01',
  },
];

export const SimulatorView: React.FC = () => {
  const {
    uiMode,
    attacks,
    attackCategories,
    chains,
    simState,
    preselectedAttackId,
    setPreselectedAttackId,
    applySimState,
    refreshChains,
    resetSimulation,
    isResetting,
    setToast,
    setError,
  } = useCyberStore();

  const devices = simState?.topology.devices || [];

  const [modeTab, setModeTab] = useState<SimModeTab>(uiMode === 'expert' ? 'single' : 'recommended');
  const [catFilter, setCatFilter] = useState('Tutte');
  const [diffFilter, setDiffFilter] = useState('Tutte');
  const [search, setSearch] = useState('');
  const [selectedAttackId, setSelectedAttackId] = useState<string>('ransomware');

  const [srcDevId, setSrcDevId] = useState<string>('ws-admin');
  const [dstDevId, setDstDevId] = useState<string>('srv-file');
  const [speed, setSpeed] = useState<number>(1.0);

  const [selectedChainId, setSelectedChainId] = useState<string>('chain_msp_compromise');

  // Custom Chain Builder state
  const [builderName, setBuilderName] = useState('Custom Multi-Stage Scenario');
  const [builderDesc, setBuilderDesc] = useState('Scenario combinato personalizzato nel Cyber Range');
  const [builderSteps, setBuilderSteps] = useState<AttackChainStep[]>([
    {
      step_order: 1,
      attack_id: 'rce',
      source_device_id: 'internet',
      target_device_id: 'web-dmz',
      objective: 'Exploit perimetrale DMZ',
    },
    {
      step_order: 2,
      attack_id: 'credential_theft',
      source_device_id: 'web-dmz',
      target_device_id: 'srv-app',
      objective: 'Furto credenziali applicative',
    },
  ]);

  useEffect(() => {
    if (simState?.speed !== undefined) {
      setSpeed(simState.speed);
    }
  }, [simState?.state_epoch, simState?.speed]);

  useEffect(() => {
    if (preselectedAttackId) {
      setSelectedAttackId(preselectedAttackId);
      setModeTab('single');
      setPreselectedAttackId(null);
    }
  }, [preselectedAttackId, setPreselectedAttackId]);

  useEffect(() => {
    if (uiMode === 'expert' && modeTab === 'recommended') {
      setModeTab('single');
    } else if (uiMode === 'guided' && modeTab !== 'recommended' && !preselectedAttackId) {
      // Keep user's explicit tab choice when navigating within view unless coming fresh
    }
  }, [uiMode]);

  const selectedAttack: AttackDefinition | undefined = useMemo(
    () => attacks.find((a) => a.id === selectedAttackId) || attacks[0],
    [attacks, selectedAttackId]
  );

  const handleSelectAttack = (atk: AttackDefinition) => {
    setSelectedAttackId(atk.id);
    const matchingSrc = devices.find((d) => atk.entry_point_types.includes(d.device_type));
    const matchingDst = devices.find(
      (d) => atk.target_types.includes(d.device_type) && d.id !== matchingSrc?.id
    );
    if (matchingSrc) setSrcDevId(matchingSrc.id);
    if (matchingDst) setDstDevId(matchingDst.id);
  };

  const filteredAttacks = useMemo(() => {
    return attacks.filter((a) => {
      if (catFilter !== 'Tutte' && a.category !== catFilter) return false;
      if (diffFilter !== 'Tutte' && a.difficulty !== diffFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          a.name.toLowerCase().includes(q) ||
          a.description.toLowerCase().includes(q) ||
          a.mitre_techniques.some((m) => m.toLowerCase().includes(q))
        );
      }
      return true;
    });
  }, [attacks, catFilter, diffFilter, search]);

  const selectedChain = useMemo(
    () => chains.find((c) => c.id === selectedChainId) || chains[0],
    [chains, selectedChainId]
  );

  const runSingle = async (
    execMode: 'run' | 'step' | 'stream',
    overrideAttackId?: string,
    overrideSrc?: string,
    overrideDst?: string
  ) => {
    const atkId = overrideAttackId || selectedAttack?.id;
    if (!atkId) return;
    const chosenAtk = attacks.find((a) => a.id === atkId) || selectedAttack;
    const sId = overrideSrc || srcDevId;
    const dId = overrideDst || dstDevId;
    const validSrc = devices.some((d) => d.id === sId) ? sId : devices[0]?.id || 'internet';
    const validDst = devices.some((d) => d.id === dId)
      ? dId
      : devices.find((d) => d.device_type !== 'internet')?.id || 'srv-file';

    try {
      const st = await api.startAttack({
        attack_id: atkId,
        source_device_id: validSrc,
        target_device_id: validDst,
        mode: execMode,
        reset_first: true,
        speed,
      });
      applySimState(st);
      setToast(`Simulazione "${chosenAtk?.name || atkId}" avviata`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore avvio attacco');
    }
  };

  const runChain = async (
    execMode: 'run' | 'step' | 'stream',
    chainObj?: AttackChain,
    overrideChainId?: string
  ) => {
    try {
      const cid = overrideChainId || selectedChain?.id;
      const st = await api.startChain({
        chain_id: chainObj ? undefined : cid,
        custom_chain: chainObj,
        mode: execMode,
        reset_first: true,
        speed,
      });
      applySimState(st);
      setToast(`Attack Chain avviata (${execMode})`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore avvio chain');
    }
  };

  const handleLaunchRecommended = async (
    rec: RecommendedCardDef,
    execMode: 'stream' | 'run' | 'step' = 'stream'
  ) => {
    if (rec.kind === 'chain') {
      const chainMatch = chains.find((c) => c.id === rec.chainId) || chains[0];
      if (chainMatch) {
        setSelectedChainId(chainMatch.id);
        await runChain(execMode, undefined, chainMatch.id);
        return;
      }
    }
    if (rec.attackId) {
      setSelectedAttackId(rec.attackId);
      if (rec.defaultSrc) setSrcDevId(rec.defaultSrc);
      if (rec.defaultDst) setDstDevId(rec.defaultDst);
      await runSingle(execMode, rec.attackId, rec.defaultSrc, rec.defaultDst);
    }
  };

  const handleSaveCustomChain = async () => {
    if (!builderName.trim() || builderSteps.length === 0) return;
    const chain: AttackChain = {
      id: `custom-${Date.now().toString(36)}`,
      name: builderName.trim(),
      description: builderDesc,
      difficulty: 'Avanzato',
      steps: builderSteps.map((s, idx) => ({ ...s, step_order: idx + 1 })),
    };
    try {
      await api.saveChain(chain);
      await refreshChains();
      setSelectedChainId(chain.id);
      setModeTab('chain');
      setToast(`Attack Chain "${chain.name}" salvata nel catalogo`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore salvataggio chain');
    }
  };

  const events = simState?.events || [];
  const impactedDevices = devices.filter(
    (d) => d.status !== 'healthy' && d.device_type !== 'internet'
  );

  // Kill Chain Progress Computation
  const pendingSteps = simState?.pending_steps ?? 0;
  const totalChainSteps = useMemo(() => {
    if (simState?.current_chain_id) {
      const ch = chains.find((c) => c.id === simState.current_chain_id);
      if (ch) return ch.steps.length;
    }
    const maxFromTicks = Math.max(simState?.tick ?? 0, (simState?.tick ?? 0) + pendingSteps);
    return maxFromTicks;
  }, [simState?.current_chain_id, simState?.tick, pendingSteps, chains]);

  const currentStepNum = useMemo(() => {
    if (!simState || (simState.tick === 0 && pendingSteps === 0)) return 0;
    if (pendingSteps === 0) return totalChainSteps;
    return Math.min(totalChainSteps, Math.max(1, totalChainSteps - pendingSteps + 1));
  }, [simState, pendingSteps, totalChainSteps]);

  const progressPct =
    totalChainSteps > 0 ? Math.round((currentStepNum / totalChainSteps) * 100) : 0;

  const latestEvent = events.length > 0 ? events[events.length - 1] : null;

  const handlePrimaryPlayPause = async () => {
    try {
      if (simState?.status === 'running') {
        applySimState(await api.pauseSimulation());
      } else if (pendingSteps > 0) {
        applySimState(await api.playSimulation());
      } else if (modeTab === 'chain' && selectedChain) {
        await runChain('stream');
      } else if (modeTab === 'single' && selectedAttack) {
        await runSingle('stream');
      } else {
        await handleLaunchRecommended(RECOMMENDED_SCENARIOS[0], 'stream');
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore controllo simulazione');
    }
  };

  const handleStepForward = async () => {
    try {
      if (pendingSteps > 0) {
        applySimState(await api.stepSimulation());
      } else if (modeTab === 'chain' && selectedChain) {
        await runChain('step');
      } else if (modeTab === 'single' && selectedAttack) {
        await runSingle('step');
      } else {
        await handleLaunchRecommended(RECOMMENDED_SCENARIOS[0], 'step');
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore avanzamento step');
    }
  };

  const diffBadge = (diff: string) => {
    if (diff === 'Esperto') return 'bg-rose-500/20 text-rose-200 border-rose-500/40';
    if (diff === 'Avanzato') return 'bg-orange-500/20 text-orange-200 border-orange-500/40';
    if (diff === 'Intermedio') return 'bg-amber-500/20 text-amber-200 border-amber-500/40';
    return 'bg-emerald-500/20 text-emerald-200 border-emerald-500/40';
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Top Bar: Speed Slider + Visual Kill Chain Progress + 3 Clear Transport Controls */}
      <div className="p-5 lg:p-6 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-5">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
          {/* Visual Kill Chain Progress Bar (7 cols) */}
          <div className="lg:col-span-7 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="text-sm font-semibold text-cyan-300 font-mono">
                  {totalChainSteps > 0
                    ? `Step ${currentStepNum} di ${totalChainSteps}`
                    : 'Pronto per avviare'}
                </span>
                <span
                  className={`px-2.5 py-0.5 rounded-full text-xs font-semibold uppercase border ${
                    simState?.status === 'running'
                      ? 'bg-amber-500/20 text-amber-200 border-amber-500/40'
                      : simState?.status === 'completed'
                      ? 'bg-emerald-500/20 text-emerald-200 border-emerald-500/40'
                      : 'bg-slate-800 text-slate-300 border-slate-700'
                  }`}
                >
                  {simState?.status === 'running'
                    ? 'In esecuzione'
                    : simState?.status === 'completed'
                    ? 'Completata'
                    : simState?.status === 'paused'
                    ? 'In pausa'
                    : 'In attesa'}
                </span>
              </div>

              <span className="text-sm font-mono font-bold text-white">{progressPct}%</span>
            </div>

            <div className="w-full h-3 rounded-full bg-slate-800 border border-slate-700/70 overflow-hidden">
              <div
                className="h-full bg-gradient-to-r from-cyan-500 via-sky-400 to-emerald-400 transition-all duration-300"
                style={{ width: `${progressPct}%` }}
              />
            </div>

            <p className="text-sm text-slate-200 leading-relaxed">
              {latestEvent
                ? latestEvent.message
                : 'Scegli uno scenario consigliato qui sotto oppure premi Avvia per vedere cosa accade alla rete passo dopo passo.'}
            </p>
          </div>

          {/* Speed Slider (5 cols) */}
          <div className="lg:col-span-5 p-4 rounded-xl bg-slate-900/75 border border-slate-800">
            <RangeSlider
              label="Velocità Simulazione"
              value={speed}
              steps={SPEED_STEPS}
              accent="cyan"
              compact
              onChange={async (nextSpeed) => {
                setSpeed(nextSpeed);
                await api.setSpeed(nextSpeed).catch(() => {});
              }}
            />
          </div>
        </div>

        {/* Navigation Sub-tabs + Only 3 Distinct Transport Buttons */}
        <div className="pt-4 border-t border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-2 bg-slate-900 p-1.5 rounded-xl border border-slate-800">
            {[
              { id: 'recommended', label: 'Scenari Consigliati', icon: Sparkles },
              { id: 'single', label: `Catalogo Completo (${attacks.length})`, icon: Crosshair },
              { id: 'chain', label: `Attack Chain (${chains.length})`, icon: GitBranch },
              { id: 'builder', label: 'Crea Chain', icon: Layers },
            ].map((t) => {
              const Icon = t.icon;
              const active = modeTab === t.id;
              return (
                <button
                  key={t.id}
                  onClick={() => setModeTab(t.id as SimModeTab)}
                  className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-sm font-semibold transition border ${
                    active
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

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              onClick={handlePrimaryPlayPause}
              className="px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-bold flex items-center gap-2 shadow-lg shadow-cyan-950/50 transition"
            >
              {simState?.status === 'running' ? (
                <>
                  <Pause className="w-4 h-4" /> Pausa
                </>
              ) : (
                <>
                  <Play className="w-4 h-4" /> Avvia / Riprendi
                </>
              )}
            </button>

            <button
              onClick={handleStepForward}
              className="px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-sm font-semibold flex items-center gap-2 transition"
            >
              <StepForward className="w-4 h-4 text-cyan-300" /> Prossimo Step
            </button>

            <button
              onClick={() => void resetSimulation()}
              disabled={isResetting}
              className="px-4 py-2.5 rounded-xl bg-slate-900 hover:bg-slate-800 disabled:opacity-50 border border-slate-700 text-slate-300 hover:text-white text-sm font-semibold flex items-center gap-2 transition"
            >
              <RotateCcw className={`w-4 h-4 ${isResetting ? 'animate-spin' : ''}`} />
              <span>{isResetting ? 'Reset...' : 'Reset'}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Main Layout: Scenario Selector + Live Event Timeline */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* LEFT 7 COLS */}
        <div className="xl:col-span-7 space-y-5">
          {/* RECOMMENDED SCENARIOS (Default Guided View) */}
          {modeTab === 'recommended' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-lg font-semibold text-white">4 Scenari Consigliati</h2>
                  <p className="text-sm text-slate-300">
                    Comincia da qui: ogni scenario resetta la rete allo stato pulito e mostra passo dopo passo cosa accade.
                  </p>
                </div>
                <button
                  onClick={() => setModeTab('single')}
                  className="text-sm font-semibold text-cyan-300 hover:underline flex items-center gap-1"
                >
                  Catalogo Completo ({attacks.length}) <ArrowRight className="w-4 h-4" />
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                {RECOMMENDED_SCENARIOS.map((rec) => (
                  <div
                    key={rec.id}
                    className="p-5 lg:p-6 rounded-2xl bg-[#0b1220] border border-slate-800 hover:border-cyan-500/45 transition flex flex-col justify-between gap-4"
                  >
                    <div className="space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${diffBadge(
                            rec.difficulty
                          )}`}
                        >
                          {rec.difficulty}
                        </span>
                        <span className="text-xs font-mono text-slate-400">
                          {rec.kind === 'chain' ? 'Multi-Stage Chain' : 'Attacco Mirato'}
                        </span>
                      </div>
                      <h3 className="text-lg font-semibold text-white">{rec.title}</h3>
                      <p className="text-sm text-slate-300 leading-relaxed">{rec.summary}</p>
                    </div>

                    <div className="pt-3 border-t border-slate-800/80 flex items-center gap-2.5">
                      <button
                        onClick={() => void handleLaunchRecommended(rec, 'stream')}
                        className="flex-1 py-2.5 px-4 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-sm font-bold flex items-center justify-center gap-2 transition"
                      >
                        <Zap className="w-4 h-4" /> Avvia Scenario
                      </button>
                      <button
                        onClick={() => void handleLaunchRecommended(rec, 'step')}
                        className="py-2.5 px-3.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-sm font-semibold"
                        title="Esegui passo-passo"
                      >
                        Step
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* FULL CATALOG (89 ATTACKS) */}
          {modeTab === 'single' && (
            <div className="grid grid-cols-1 md:grid-cols-12 gap-5">
              {/* Attack Catalog List */}
              <div className="md:col-span-5 rounded-2xl bg-[#0b1220] border border-slate-800 flex flex-col h-[640px]">
                <div className="p-4 border-b border-slate-800 space-y-3">
                  <div className="relative">
                    <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
                    <input
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="Cerca attacco o MITRE (es. T1486)..."
                      className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-sm text-slate-100"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <select
                      value={catFilter}
                      onChange={(e) => setCatFilter(e.target.value)}
                      className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200"
                    >
                      <option value="Tutte">Tutte le Categorie</option>
                      {attackCategories.map((c) => (
                        <option key={c} value={c}>
                          {c}
                        </option>
                      ))}
                    </select>
                    <select
                      value={diffFilter}
                      onChange={(e) => setDiffFilter(e.target.value)}
                      className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200"
                    >
                      <option value="Tutte">Ogni Difficoltà</option>
                      <option value="Base">Base</option>
                      <option value="Intermedio">Intermedio</option>
                      <option value="Avanzato">Avanzato</option>
                      <option value="Esperto">Esperto</option>
                    </select>
                  </div>
                  <div className="text-xs text-slate-400 font-mono">
                    {filteredAttacks.length} attacchi disponibili
                  </div>
                </div>

                <div className="flex-1 overflow-y-auto p-3 space-y-2">
                  {filteredAttacks.map((atk) => {
                    const active = selectedAttack?.id === atk.id;
                    return (
                      <button
                        key={atk.id}
                        onClick={() => handleSelectAttack(atk)}
                        className={`w-full text-left p-3.5 rounded-xl border transition ${
                          active
                            ? 'bg-cyan-500/15 border-cyan-500/50 text-white'
                            : 'bg-slate-900/60 border-slate-800/80 text-slate-200 hover:bg-slate-800/70'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-sm font-semibold truncate">{atk.name}</span>
                          <span
                            className={`px-2 py-0.5 rounded-full text-xs font-mono border shrink-0 ${diffBadge(
                              atk.difficulty
                            )}`}
                          >
                            {atk.difficulty}
                          </span>
                        </div>
                        <div className="flex items-center justify-between text-xs text-slate-400 mt-1.5">
                          <span className="truncate">{atk.category}</span>
                          <span className="font-mono text-cyan-300">{atk.mitre_techniques[0]}</span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Attack Details & Launch Form */}
              {selectedAttack && (
                <div className="md:col-span-7 rounded-2xl bg-[#0b1220] border border-slate-800 p-5 flex flex-col justify-between h-[640px] overflow-y-auto space-y-4">
                  <div className="space-y-4">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="px-2.5 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/35 text-cyan-200 text-xs font-semibold">
                          {selectedAttack.category}
                        </span>
                        <span className="px-2.5 py-0.5 rounded-full bg-slate-800 text-slate-200 text-xs font-mono">
                          Impact Score: {selectedAttack.base_impact_score}/100
                        </span>
                        {selectedAttack.mitre_techniques.slice(0, 3).map((m) => (
                          <span
                            key={m}
                            className="px-2 py-0.5 rounded-full bg-rose-500/15 border border-rose-500/35 text-rose-200 text-xs font-mono"
                          >
                            {m}
                          </span>
                        ))}
                      </div>
                      <h2 className="text-xl font-bold text-white mt-2.5">{selectedAttack.name}</h2>
                      <p className="text-sm text-slate-300 mt-1.5 leading-relaxed">
                        {selectedAttack.description}
                      </p>
                    </div>

                    {/* Launch Targets */}
                    <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 space-y-3">
                      <div className="text-sm font-bold text-cyan-300 flex items-center gap-2">
                        <Zap className="w-4 h-4" /> Parametri Simulazione
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
                        <div>
                          <label className="text-xs font-semibold text-slate-300 block mb-1">
                            Nodo Sorgente (Attacker)
                          </label>
                          <select
                            value={srcDevId}
                            onChange={(e) => setSrcDevId(e.target.value)}
                            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 text-sm"
                          >
                            {devices.map((d) => (
                              <option key={d.id} value={d.id}>
                                {d.name} ({d.ip || d.id} · V{d.vlan_id})
                              </option>
                            ))}
                          </select>
                        </div>
                        <div>
                          <label className="text-xs font-semibold text-slate-300 block mb-1">
                            Nodo Bersaglio (Target)
                          </label>
                          <select
                            value={dstDevId}
                            onChange={(e) => setDstDevId(e.target.value)}
                            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 text-sm"
                          >
                            {devices
                              .filter((d) => d.device_type !== 'internet')
                              .map((d) => (
                                <option key={d.id} value={d.id}>
                                  {d.name} ({d.ip || d.id} · V{d.vlan_id})
                                </option>
                              ))}
                          </select>
                        </div>
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-1">
                        <button
                          onClick={() => runSingle('stream')}
                          className="py-2.5 px-4 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-sm font-bold flex items-center justify-center gap-1.5"
                        >
                          <Play className="w-4 h-4" /> Avvia Live
                        </button>
                        <button
                          onClick={() => runSingle('run')}
                          className="py-2.5 px-4 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-bold flex items-center justify-center gap-1.5"
                        >
                          <Zap className="w-4 h-4" /> Esegui Tutto
                        </button>
                        <button
                          onClick={() => runSingle('step')}
                          className="py-2.5 px-4 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 text-sm font-bold flex items-center justify-center gap-1.5"
                        >
                          <StepForward className="w-4 h-4" /> Passo-Passo
                        </button>
                      </div>
                    </div>

                    {/* Technical Details */}
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                      <div className="p-3.5 rounded-xl bg-slate-900/60 border border-slate-800 space-y-1.5">
                        <div className="text-sm font-semibold text-white">Prerequisiti &amp; Porte</div>
                        <ul className="list-disc list-inside text-slate-300 space-y-1 leading-relaxed">
                          {selectedAttack.prerequisites.map((p, i) => (
                            <li key={i}>{p}</li>
                          ))}
                        </ul>
                        <div className="font-mono text-cyan-300 pt-1">
                          Porte: {selectedAttack.required_ports.length ? selectedAttack.required_ports.join(', ') : 'ANY'} ({selectedAttack.required_protocol})
                        </div>
                      </div>

                      <div className="p-3.5 rounded-xl bg-slate-900/60 border border-slate-800 space-y-1.5">
                        <div className="text-sm font-semibold text-emerald-300">Contromisure</div>
                        <ul className="list-disc list-inside text-slate-300 space-y-1 leading-relaxed">
                          {selectedAttack.countermeasures.map((c, i) => (
                            <li key={i}>{c}</li>
                          ))}
                        </ul>
                        <div className="pt-1 text-amber-300 font-mono">
                          Sensori: {selectedAttack.detection_sources.join(', ')}
                        </div>
                      </div>
                    </div>

                    {uiMode === 'expert' && (
                      <div className="p-3.5 rounded-xl bg-slate-900/60 border border-slate-800 text-xs">
                        <div className="text-sm font-semibold text-rose-300 mb-1.5">
                          Indicatori di Compromissione (IOC)
                        </div>
                        <ul className="list-disc list-inside text-slate-300 space-y-1 font-mono">
                          {selectedAttack.iocs.map((ioc, i) => (
                            <li key={i}>{ioc}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ATTACK CHAINS */}
          {modeTab === 'chain' && (
            <div className="rounded-2xl bg-[#0b1220] border border-slate-800 p-5 space-y-5">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {chains.map((ch) => (
                  <button
                    key={ch.id}
                    onClick={() => setSelectedChainId(ch.id)}
                    className={`p-4 rounded-xl border text-left transition ${
                      selectedChain?.id === ch.id
                        ? 'bg-cyan-500/15 border-cyan-500/50 text-white'
                        : 'bg-slate-900/70 border-slate-800 text-slate-200 hover:bg-slate-800'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-base font-bold">{ch.name}</span>
                      <span className="text-xs font-mono px-2.5 py-0.5 rounded-full bg-slate-950 text-cyan-300 shrink-0">
                        {ch.steps.length} fasi
                      </span>
                    </div>
                    <p className="text-sm text-slate-300 mt-1.5 line-clamp-2 leading-relaxed">
                      {ch.description}
                    </p>
                  </button>
                ))}
              </div>

              {selectedChain && (
                <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h3 className="text-lg font-bold text-white">{selectedChain.name}</h3>
                      <p className="text-sm text-slate-300 mt-0.5">{selectedChain.description}</p>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        onClick={() => runChain('stream')}
                        className="px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-sm font-bold"
                      >
                        Avvia Live
                      </button>
                      <button
                        onClick={() => runChain('run')}
                        className="px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-bold"
                      >
                        Esegui Tutto
                      </button>
                      <button
                        onClick={() => runChain('step')}
                        className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 text-sm font-bold"
                      >
                        Step
                      </button>
                    </div>
                  </div>

                  <div className="space-y-2">
                    {selectedChain.steps.map((st) => (
                      <div
                        key={st.step_order}
                        className="p-3 rounded-xl bg-slate-950 border border-slate-800 flex items-center gap-3 text-sm"
                      >
                        <span className="w-7 h-7 rounded-full bg-cyan-500/20 text-cyan-300 font-mono font-bold flex items-center justify-center text-xs shrink-0">
                          {st.step_order}
                        </span>
                        <div>
                          <div className="font-semibold text-white">{st.objective}</div>
                          <div className="text-xs font-mono text-slate-400">
                            Tecnica: <span className="text-rose-300">{st.attack_id}</span> ·{' '}
                            {st.source_device_id} → {st.target_device_id}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* CUSTOM CHAIN BUILDER */}
          {modeTab === 'builder' && (
            <div className="rounded-2xl bg-[#0b1220] border border-slate-800 p-5 space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
                <div>
                  <label className="text-xs font-semibold text-slate-300 block mb-1">
                    Nome Attack Chain
                  </label>
                  <input
                    value={builderName}
                    onChange={(e) => setBuilderName(e.target.value)}
                    className="w-full px-3.5 py-2 rounded-xl bg-slate-900 border border-slate-700 text-white"
                  />
                </div>
                <div>
                  <label className="text-xs font-semibold text-slate-300 block mb-1">
                    Descrizione Scenario
                  </label>
                  <input
                    value={builderDesc}
                    onChange={(e) => setBuilderDesc(e.target.value)}
                    className="w-full px-3.5 py-2 rounded-xl bg-slate-900 border border-slate-700 text-white"
                  />
                </div>
              </div>

              <div className="space-y-2.5">
                {builderSteps.map((step, idx) => (
                  <div
                    key={idx}
                    className="p-3 rounded-xl bg-slate-900 border border-slate-800 grid grid-cols-1 md:grid-cols-12 gap-2.5 items-center text-sm"
                  >
                    <span className="md:col-span-1 font-mono font-bold text-cyan-400">
                      #{idx + 1}
                    </span>
                    <select
                      value={step.attack_id}
                      onChange={(e) => {
                        const next = [...builderSteps];
                        next[idx] = { ...step, attack_id: e.target.value };
                        setBuilderSteps(next);
                      }}
                      className="md:col-span-3 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs"
                    >
                      {attacks.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name}
                        </option>
                      ))}
                    </select>
                    <select
                      value={step.source_device_id || ''}
                      onChange={(e) => {
                        const next = [...builderSteps];
                        next[idx] = { ...step, source_device_id: e.target.value };
                        setBuilderSteps(next);
                      }}
                      className="md:col-span-2 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs"
                    >
                      {devices.map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.id}
                        </option>
                      ))}
                    </select>
                    <select
                      value={step.target_device_id || ''}
                      onChange={(e) => {
                        const next = [...builderSteps];
                        next[idx] = { ...step, target_device_id: e.target.value };
                        setBuilderSteps(next);
                      }}
                      className="md:col-span-2 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs"
                    >
                      {devices
                        .filter((d) => d.device_type !== 'internet')
                        .map((d) => (
                          <option key={d.id} value={d.id}>
                            {d.id}
                          </option>
                        ))}
                    </select>
                    <input
                      value={step.objective}
                      onChange={(e) => {
                        const next = [...builderSteps];
                        next[idx] = { ...step, objective: e.target.value };
                        setBuilderSteps(next);
                      }}
                      placeholder="Obiettivo fase"
                      className="md:col-span-3 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs"
                    />
                    <button
                      onClick={() => setBuilderSteps(builderSteps.filter((_, i) => i !== idx))}
                      className="md:col-span-1 text-slate-400 hover:text-red-400 flex justify-center"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap gap-3">
                <button
                  onClick={() =>
                    setBuilderSteps([
                      ...builderSteps,
                      {
                        step_order: builderSteps.length + 1,
                        attack_id: 'ransomware',
                        source_device_id: devices[1]?.id || 'ws-admin',
                        target_device_id: devices[2]?.id || 'srv-file',
                        objective: 'Fase successiva',
                      },
                    ])
                  }
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-sm font-semibold flex items-center gap-1.5"
                >
                  <Plus className="w-4 h-4" /> Aggiungi Fase
                </button>
                <button
                  onClick={handleSaveCustomChain}
                  className="px-4 py-2 rounded-xl bg-emerald-600/25 hover:bg-emerald-600/35 border border-emerald-500/40 text-emerald-200 text-sm font-semibold flex items-center gap-1.5"
                >
                  <Save className="w-4 h-4" /> Salva Chain
                </button>
                <button
                  onClick={() =>
                    runChain('stream', {
                      id: 'adhoc-chain',
                      name: builderName,
                      description: builderDesc,
                      difficulty: 'Avanzato',
                      steps: builderSteps.map((s, i) => ({ ...s, step_order: i + 1 })),
                    })
                  }
                  className="px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-sm font-bold flex items-center gap-1.5"
                >
                  <Zap className="w-4 h-4" /> Esegui Subito
                </button>
              </div>
            </div>
          )}
        </div>

        {/* RIGHT 5 COLS: LIVE TIMELINE & IMPACTED ASSETS */}
        <div className="xl:col-span-5 space-y-5">
          {/* Affected Devices Status */}
          <div className="p-5 rounded-2xl bg-[#0b1220] border border-slate-800 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white">
                Nodi Impattati ({impactedDevices.length})
              </h3>
              <span className="text-sm font-mono text-slate-300">
                Costo Live:{' '}
                <strong className="text-amber-300">
                  {(simState?.risk_report.estimated_cost_eur ?? 0).toLocaleString('it-IT')} €
                </strong>
              </span>
            </div>
            {impactedDevices.length === 0 ? (
              <div className="py-5 text-center text-sm text-slate-400 border border-dashed border-slate-800 rounded-xl">
                Tutti i dispositivi sono operativi (Sani).
              </div>
            ) : (
              <div className="flex flex-wrap gap-2 max-h-40 overflow-y-auto">
                {impactedDevices.map((d) => {
                  const st = STATUS_STYLES[d.status];
                  return (
                    <div
                      key={d.id}
                      className={`px-3 py-1.5 rounded-xl border text-xs flex items-center gap-2 ${st.badge}`}
                    >
                      <span className={`w-2 h-2 rounded-full ${st.dot}`} />
                      <span className="font-semibold">{d.name}</span>
                      <span className="font-mono opacity-85">{d.ip}</span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Live Event Timeline */}
          <div className="p-5 rounded-2xl bg-[#0b1220] border border-slate-800 flex flex-col h-[480px]">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-lg font-semibold text-white">Timeline Simulazione</h3>
              <span className="text-xs font-mono text-cyan-300">{events.length} eventi</span>
            </div>

            <div className="flex-1 overflow-y-auto space-y-2.5 pr-1">
              {events.length === 0 ? (
                <div className="py-14 text-center text-sm text-slate-400 leading-relaxed px-4">
                  Avvia uno scenario per seguire in diretta i passaggi di rete, le difese che bloccano gli attacchi e l&apos;impatto sui servizi.
                </div>
              ) : (
                events.map((ev) => (
                  <div
                    key={ev.id}
                    className={`p-3.5 rounded-xl border text-sm ${
                      ev.event_type === 'blocked'
                        ? 'bg-emerald-950/20 border-emerald-500/35'
                        : ev.event_type === 'compromised' ||
                          ev.event_type === 'propagation' ||
                          ev.event_type === 'service_impact'
                        ? 'bg-red-950/25 border-red-500/40'
                        : 'bg-slate-900/80 border-slate-800'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-950 text-cyan-300">
                          T+{ev.tick}
                        </span>
                        <span className="font-mono text-xs uppercase font-bold text-slate-200">
                          {ev.event_type}
                        </span>
                        {ev.mitre_id && (
                          <span className="font-mono text-xs px-2 py-0.5 rounded bg-rose-500/15 text-rose-200">
                            {ev.mitre_id}
                          </span>
                        )}
                      </div>
                      {ev.event_type === 'blocked' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                      ) : ev.event_type === 'compromised' || ev.event_type === 'propagation' ? (
                        <AlertOctagon className="w-4 h-4 text-red-400 shrink-0" />
                      ) : (
                        <ShieldAlert className="w-4 h-4 text-cyan-400 shrink-0" />
                      )}
                    </div>
                    <p className="text-slate-200 mt-1.5 text-sm leading-relaxed">{ev.message}</p>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
