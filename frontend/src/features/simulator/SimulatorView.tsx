import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertOctagon,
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
  Square,
  StepForward,
  Trash2,
  Zap,
} from 'lucide-react';
import { api } from '../../api/client';
import { STATUS_STYLES } from '../../components/DeviceIcon';
import { useCyberStore } from '../../store/useCyberStore';
import type { AttackChain, AttackChainStep, AttackDefinition } from '../../types/cyber';

export const SimulatorView: React.FC = () => {
  const {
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

  useEffect(() => {
    if (simState?.speed !== undefined) {
      setSpeed(simState.speed);
    }
  }, [simState?.state_epoch, simState?.speed]);

  const [modeTab, setModeTab] = useState<'single' | 'chain' | 'builder'>('single');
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
    { step_order: 1, attack_id: 'rce', source_device_id: 'internet', target_device_id: 'web-dmz', objective: 'Exploit perimetrale DMZ' },
    { step_order: 2, attack_id: 'credential_theft', source_device_id: 'web-dmz', target_device_id: 'srv-app', objective: 'Furto credenziali applicative' },
  ]);

  useEffect(() => {
    if (preselectedAttackId) {
      setSelectedAttackId(preselectedAttackId);
      setModeTab('single');
      setPreselectedAttackId(null);
    }
  }, [preselectedAttackId, setPreselectedAttackId]);

  const selectedAttack: AttackDefinition | undefined = useMemo(
    () => attacks.find((a) => a.id === selectedAttackId) || attacks[0],
    [attacks, selectedAttackId]
  );

  // Suggest valid source & target when switching attacks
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

  const runSingle = async (execMode: 'run' | 'step' | 'stream') => {
    if (!selectedAttack) return;
    try {
      const st = await api.startAttack({
        attack_id: selectedAttack.id,
        source_device_id: srcDevId,
        target_device_id: dstDevId,
        mode: execMode,
        reset_first: true,
        speed,
      });
      applySimState(st);
      setToast(`Simulazione "${selectedAttack.name}" (${execMode})`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore avvio attacco');
    }
  };

  const runChain = async (execMode: 'run' | 'step' | 'stream', chainObj?: AttackChain) => {
    try {
      const st = await api.startChain({
        chain_id: chainObj ? undefined : selectedChain?.id,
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
  const impactedDevices = devices.filter((d) => d.status !== 'healthy' && d.device_type !== 'internet');

  return (
    <div className="space-y-4">
      {/* Mode Selector + Simulation Transport Controls */}
      <div className="p-3.5 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1.5 bg-slate-900 p-1 rounded-lg border border-slate-800">
          {[
            { id: 'single', label: `Catalogo Attacchi (${attacks.length})`, icon: Crosshair },
            { id: 'chain', label: `Attack Chain (${chains.length})`, icon: GitBranch },
            { id: 'builder', label: 'Chain Builder Custom', icon: Layers },
          ].map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                onClick={() => setModeTab(t.id as typeof modeTab)}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition ${
                  modeTab === t.id
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5" /> {t.label}
              </button>
            );
          })}
        </div>

        {/* Transport Bar */}
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-slate-900 border border-slate-800">
            <span className="text-slate-400">Velocità:</span>
            {[0.5, 1, 2, 4].map((sp) => (
              <button
                key={sp}
                onClick={async () => {
                  setSpeed(sp);
                  await api.setSpeed(sp).catch(() => {});
                }}
                className={`px-1.5 py-0.5 rounded font-mono text-[11px] ${
                  speed === sp ? 'bg-cyan-500/25 text-cyan-300' : 'text-slate-400 hover:text-white'
                }`}
              >
                {sp}x
              </button>
            ))}
          </div>

          <button
            onClick={async () => {
              try {
                applySimState(await api.playSimulation());
              } catch (e) {
                setError(e instanceof Error ? e.message : 'Errore avvio play');
              }
            }}
            disabled={(simState?.pending_steps ?? 0) === 0 || simState?.status === 'running'}
            className="p-1.5 rounded bg-emerald-500/20 hover:bg-emerald-500/30 disabled:opacity-40 text-emerald-300 border border-emerald-500/30"
            title="Play / Riprendi"
          >
            <Play className="w-4 h-4" />
          </button>
          <button
            onClick={async () => {
              try {
                applySimState(await api.pauseSimulation());
              } catch (e) {
                setError(e instanceof Error ? e.message : 'Errore pausa');
              }
            }}
            disabled={simState?.status !== 'running'}
            className="p-1.5 rounded bg-amber-500/20 hover:bg-amber-500/30 disabled:opacity-40 text-amber-300 border border-amber-500/30"
            title="Pausa"
          >
            <Pause className="w-4 h-4" />
          </button>
          <button
            onClick={async () => {
              try {
                applySimState(await api.stepSimulation());
              } catch (e) {
                setError(e instanceof Error ? e.message : 'Errore avanzamento step');
              }
            }}
            disabled={(simState?.pending_steps ?? 0) === 0}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 border border-slate-700 font-semibold"
            title="Avanza di 1 Tick"
          >
            <StepForward className="w-3.5 h-3.5" /> Step
          </button>
          <button
            onClick={async () => {
              try {
                applySimState(await api.stopSimulation());
              } catch (e) {
                setError(e instanceof Error ? e.message : 'Errore stop');
              }
            }}
            className="p-1.5 rounded bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/30"
            title="Interrompi"
          >
            <Square className="w-4 h-4" />
          </button>
          <button
            onClick={() => void resetSimulation()}
            disabled={isResetting}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-slate-200 border border-slate-700 font-semibold"
          >
            <RotateCcw className={`w-3.5 h-3.5 ${isResetting ? 'animate-spin' : ''}`} />{' '}
            {isResetting ? 'Ripristino...' : 'Ripristina'}
          </button>
        </div>
      </div>

      {/* Main Content Split: Left Scenario Area + Right Live Simulation Timeline & Impact */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* LEFT 7 COLS */}
        <div className="xl:col-span-7 space-y-4">
          {modeTab === 'single' && (
            <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
              {/* Attack Catalog List */}
              <div className="md:col-span-5 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-col h-[620px]">
                <div className="p-3 border-b border-slate-800 space-y-2">
                  <div className="relative">
                    <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
                    <input
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="Cerca attacco o MITRE (es. T1486)..."
                      className="w-full pl-8 pr-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-1.5">
                    <select
                      value={catFilter}
                      onChange={(e) => setCatFilter(e.target.value)}
                      className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-[11px]"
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
                      className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-[11px]"
                    >
                      <option value="Tutte">Ogni Difficoltà</option>
                      <option value="Base">Base</option>
                      <option value="Intermedio">Intermedio</option>
                      <option value="Avanzato">Avanzato</option>
                      <option value="Esperto">Esperto</option>
                    </select>
                  </div>
                  <div className="text-[10px] text-slate-400 font-mono">
                    {filteredAttacks.length} attacchi mostrati
                  </div>
                </div>

                <div className="flex-1 overflow-y-auto p-2 space-y-1.5">
                  {filteredAttacks.map((atk) => {
                    const active = selectedAttack?.id === atk.id;
                    return (
                      <button
                        key={atk.id}
                        onClick={() => handleSelectAttack(atk)}
                        className={`w-full text-left p-2.5 rounded-lg border transition ${
                          active
                            ? 'bg-cyan-500/15 border-cyan-500/50 text-white'
                            : 'bg-slate-900/60 border-slate-800/80 text-slate-300 hover:bg-slate-800/70'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold truncate">{atk.name}</span>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[9px] font-mono shrink-0 ${
                              atk.difficulty === 'Esperto'
                                ? 'bg-rose-500/20 text-rose-300'
                                : atk.difficulty === 'Avanzato'
                                ? 'bg-orange-500/20 text-orange-300'
                                : atk.difficulty === 'Intermedio'
                                ? 'bg-amber-500/20 text-amber-300'
                                : 'bg-emerald-500/20 text-emerald-300'
                            }`}
                          >
                            {atk.difficulty}
                          </span>
                        </div>
                        <div className="flex items-center justify-between text-[10px] text-slate-400 mt-1">
                          <span className="truncate">{atk.category}</span>
                          <span className="font-mono text-cyan-400">{atk.mitre_techniques[0]}</span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Attack Details & Launch Form */}
              {selectedAttack && (
                <div className="md:col-span-7 rounded-xl bg-[#0b1220] border border-slate-800 p-4 flex flex-col justify-between h-[620px] overflow-y-auto space-y-3">
                  <div className="space-y-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-[10px] font-semibold">
                          {selectedAttack.category}
                        </span>
                        <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] font-mono">
                          Impact Score: {selectedAttack.base_impact_score}/100
                        </span>
                        {selectedAttack.mitre_techniques.map((m) => (
                          <span
                            key={m}
                            className="px-1.5 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300 text-[10px] font-mono"
                          >
                            {m}
                          </span>
                        ))}
                      </div>
                      <h2 className="text-lg font-bold text-white mt-2">{selectedAttack.name}</h2>
                      <p className="text-xs text-slate-300 mt-1 leading-relaxed">
                        {selectedAttack.description}
                      </p>
                    </div>

                    {/* Launch Targets */}
                    <div className="p-3 rounded-lg bg-slate-900/90 border border-slate-800 space-y-2.5">
                      <div className="text-xs font-bold text-cyan-300 flex items-center gap-1.5">
                        <Zap className="w-3.5 h-3.5" /> Parametri Simulazione Deterministica
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                        <div>
                          <label className="text-[10px] text-slate-400 uppercase">Nodo Sorgente (Attacker)</label>
                          <select
                            value={srcDevId}
                            onChange={(e) => setSrcDevId(e.target.value)}
                            className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-100"
                          >
                            {devices.map((d) => (
                              <option key={d.id} value={d.id}>
                                {d.name} ({d.ip || d.id} • V{d.vlan_id})
                              </option>
                            ))}
                          </select>
                        </div>
                        <div>
                          <label className="text-[10px] text-slate-400 uppercase">Nodo Bersaglio (Target)</label>
                          <select
                            value={dstDevId}
                            onChange={(e) => setDstDevId(e.target.value)}
                            className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-100"
                          >
                            {devices
                              .filter((d) => d.device_type !== 'internet')
                              .map((d) => (
                                <option key={d.id} value={d.id}>
                                  {d.name} ({d.ip || d.id} • V{d.vlan_id})
                                </option>
                              ))}
                          </select>
                        </div>
                      </div>
                      <div className="grid grid-cols-3 gap-2 pt-1">
                        <button
                          onClick={() => runSingle('run')}
                          className="py-2 px-3 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold flex items-center justify-center gap-1.5"
                        >
                          <Zap className="w-3.5 h-3.5" /> Esegui Subito
                        </button>
                        <button
                          onClick={() => runSingle('stream')}
                          className="py-2 px-3 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold flex items-center justify-center gap-1.5"
                        >
                          <Play className="w-3.5 h-3.5" /> Stream Live
                        </button>
                        <button
                          onClick={() => runSingle('step')}
                          className="py-2 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 text-xs font-bold flex items-center justify-center gap-1.5"
                        >
                          <StepForward className="w-3.5 h-3.5" /> Passo-Passo
                        </button>
                      </div>
                    </div>

                    {/* Technical Details Grid */}
                    <div className="grid grid-cols-2 gap-2.5 text-[11px]">
                      <div className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800">
                        <div className="font-semibold text-slate-200 mb-1">Prerequisiti & Porte</div>
                        <ul className="list-disc list-inside text-slate-400 space-y-0.5">
                          {selectedAttack.prerequisites.map((p, i) => (
                            <li key={i}>{p}</li>
                          ))}
                        </ul>
                        <div className="font-mono text-cyan-400 mt-1.5 text-[10px]">
                          Porte: {selectedAttack.required_ports.length ? selectedAttack.required_ports.join(', ') : 'ANY'} ({selectedAttack.required_protocol})
                          {selectedAttack.requires_same_l2 ? ' • Same L2' : ''}
                          {selectedAttack.requires_ad ? ' • Richiede AD' : ''}
                        </div>
                      </div>

                      <div className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800">
                        <div className="font-semibold text-emerald-300 mb-1">Contromisure & Rilevamento</div>
                        <ul className="list-disc list-inside text-slate-400 space-y-0.5">
                          {selectedAttack.countermeasures.map((c, i) => (
                            <li key={i}>{c}</li>
                          ))}
                        </ul>
                        <div className="mt-1.5 text-[10px] text-amber-300 font-mono">
                          Sensori: {selectedAttack.detection_sources.join(', ')}
                        </div>
                      </div>
                    </div>

                    <div className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800 text-[11px]">
                      <div className="font-semibold text-rose-300 mb-1">Indicatori di Compromissione (IOC)</div>
                      <ul className="list-disc list-inside text-slate-400 space-y-0.5 font-mono text-[10px]">
                        {selectedAttack.iocs.map((ioc, i) => (
                          <li key={i}>{ioc}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {modeTab === 'chain' && (
            <div className="rounded-xl bg-[#0b1220] border border-slate-800 p-4 space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {chains.map((ch) => (
                  <button
                    key={ch.id}
                    onClick={() => setSelectedChainId(ch.id)}
                    className={`p-3 rounded-xl border text-left transition ${
                      selectedChain?.id === ch.id
                        ? 'bg-cyan-500/15 border-cyan-500/50 text-white'
                        : 'bg-slate-900/70 border-slate-800 text-slate-300 hover:bg-slate-800'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-bold">{ch.name}</span>
                      <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-950 text-cyan-300">
                        {ch.steps.length} fasi
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-1 line-clamp-2">{ch.description}</p>
                  </button>
                ))}
              </div>

              {selectedChain && (
                <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-bold text-white">{selectedChain.name}</h3>
                      <p className="text-xs text-slate-400">{selectedChain.description}</p>
                    </div>
                    <div className="flex gap-2">
                      <button
                        onClick={() => runChain('run')}
                        className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold"
                      >
                        Esegui Catena
                      </button>
                      <button
                        onClick={() => runChain('stream')}
                        className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold"
                      >
                        Stream Live
                      </button>
                      <button
                        onClick={() => runChain('step')}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-100 text-xs font-bold"
                      >
                        Step-by-Step
                      </button>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    {selectedChain.steps.map((st) => (
                      <div
                        key={st.step_order}
                        className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-3 text-xs"
                      >
                        <div className="flex items-center gap-2.5">
                          <span className="w-6 h-6 rounded-full bg-cyan-500/20 text-cyan-300 font-mono font-bold flex items-center justify-center text-[11px]">
                            {st.step_order}
                          </span>
                          <div>
                            <div className="font-semibold text-slate-100">{st.objective}</div>
                            <div className="text-[10px] font-mono text-slate-400">
                              Tecnica: <span className="text-rose-300">{st.attack_id}</span> •{' '}
                              {st.source_device_id} → {st.target_device_id}
                            </div>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {modeTab === 'builder' && (
            <div className="rounded-xl bg-[#0b1220] border border-slate-800 p-4 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="text-slate-400">Nome Attack Chain</label>
                  <input
                    value={builderName}
                    onChange={(e) => setBuilderName(e.target.value)}
                    className="w-full mt-1 px-3 py-1.5 rounded bg-slate-900 border border-slate-700 text-white"
                  />
                </div>
                <div>
                  <label className="text-slate-400">Descrizione Scenario</label>
                  <input
                    value={builderDesc}
                    onChange={(e) => setBuilderDesc(e.target.value)}
                    className="w-full mt-1 px-3 py-1.5 rounded bg-slate-900 border border-slate-700 text-white"
                  />
                </div>
              </div>

              <div className="space-y-2">
                {builderSteps.map((step, idx) => (
                  <div
                    key={idx}
                    className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 grid grid-cols-1 md:grid-cols-12 gap-2 items-center text-xs"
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
                      className="md:col-span-3 px-2 py-1 rounded bg-slate-950 border border-slate-700"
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
                      className="md:col-span-2 px-2 py-1 rounded bg-slate-950 border border-slate-700"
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
                      className="md:col-span-2 px-2 py-1 rounded bg-slate-950 border border-slate-700"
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
                      className="md:col-span-3 px-2 py-1 rounded bg-slate-950 border border-slate-700"
                    />
                    <button
                      onClick={() => setBuilderSteps(builderSteps.filter((_, i) => i !== idx))}
                      className="md:col-span-1 text-slate-500 hover:text-red-400 flex justify-center"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap gap-2">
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
                  className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-semibold flex items-center gap-1"
                >
                  <Plus className="w-3.5 h-3.5" /> Aggiungi Fase
                </button>
                <button
                  onClick={handleSaveCustomChain}
                  className="px-3 py-1.5 rounded-lg bg-emerald-600/25 hover:bg-emerald-600/35 border border-emerald-500/40 text-emerald-300 text-xs font-semibold flex items-center gap-1"
                >
                  <Save className="w-3.5 h-3.5" /> Salva Chain
                </button>
                <button
                  onClick={() =>
                    runChain('run', {
                      id: 'adhoc-chain',
                      name: builderName,
                      description: builderDesc,
                      difficulty: 'Avanzato',
                      steps: builderSteps.map((s, i) => ({ ...s, step_order: i + 1 })),
                    })
                  }
                  className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold flex items-center gap-1"
                >
                  <Zap className="w-3.5 h-3.5" /> Esegui Subito
                </button>
              </div>
            </div>
          )}
        </div>

        {/* RIGHT 5 COLS: LIVE SIMULATION TIMELINE & AFFECTED ASSETS */}
        <div className="xl:col-span-5 space-y-4">
          {/* Affected Devices Status */}
          <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800">
            <div className="flex items-center justify-between mb-2">
              <h3 className="text-sm font-bold text-white">Nodi Impattati ({impactedDevices.length})</h3>
              <span className="text-[11px] font-mono text-slate-400">
                Costo Live:{' '}
                <span className="text-amber-300 font-bold">
                  {(simState?.risk_report.estimated_cost_eur ?? 0).toLocaleString('it-IT')} €
                </span>
              </span>
            </div>
            {impactedDevices.length === 0 ? (
              <div className="py-4 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-lg">
                Tutti i dispositivi sono operativi (HEALTHY).
              </div>
            ) : (
              <div className="flex flex-wrap gap-1.5 max-h-36 overflow-y-auto">
                {impactedDevices.map((d) => {
                  const st = STATUS_STYLES[d.status];
                  return (
                    <div
                      key={d.id}
                      className={`px-2 py-1 rounded-md border text-[11px] flex items-center gap-1.5 ${st.badge}`}
                    >
                      <span className={`w-1.5 h-1.5 rounded-full ${st.dot}`} />
                      <span className="font-semibold">{d.name}</span>
                      <span className="font-mono text-[9px] opacity-80">{d.ip}</span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Live Event Timeline */}
          <div className="p-4 rounded-xl bg-[#0b1220] border border-slate-800 flex flex-col h-[465px]">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-bold text-white">Timeline Eventi Simulazione</h3>
              <span className="text-[11px] font-mono text-cyan-400">{events.length} eventi</span>
            </div>

            <div className="flex-1 overflow-y-auto space-y-2 pr-1">
              {events.length === 0 ? (
                <div className="py-12 text-center text-xs text-slate-500">
                  Avvia un attacco o una Attack Chain per osservare il tracciamento deterministico hop-by-hop, controlli di rete e impatto.
                </div>
              ) : (
                events.map((ev) => (
                  <div
                    key={ev.id}
                    className={`p-2.5 rounded-lg border text-xs ${
                      ev.event_type === 'blocked'
                        ? 'bg-emerald-950/20 border-emerald-500/30'
                        : ev.event_type === 'compromised' || ev.event_type === 'propagation' || ev.event_type === 'service_impact'
                        ? 'bg-red-950/25 border-red-500/40'
                        : 'bg-slate-900/80 border-slate-800'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-950 text-cyan-400">
                          T+{ev.tick}
                        </span>
                        <span className="font-mono text-[10px] uppercase font-bold text-slate-300">
                          {ev.event_type}
                        </span>
                        {ev.mitre_id && (
                          <span className="font-mono text-[10px] px-1 rounded bg-rose-500/15 text-rose-300">
                            {ev.mitre_id}
                          </span>
                        )}
                      </div>
                      {ev.event_type === 'blocked' ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                      ) : ev.event_type === 'compromised' || ev.event_type === 'propagation' ? (
                        <AlertOctagon className="w-3.5 h-3.5 text-red-400" />
                      ) : (
                        <ShieldAlert className="w-3.5 h-3.5 text-cyan-400" />
                      )}
                    </div>
                    <p className="text-slate-200 mt-1 text-[11px] leading-snug">{ev.message}</p>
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
