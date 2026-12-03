import React, { useState } from 'react';
import {
  Check,
  Copy,
  Eye,
  GraduationCap,
  LogOut,
  ShieldAlert,
  Users,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import { useCyberStore } from '../store/useCyberStore';
import { RangeSlider } from './RangeSlider';

interface ClassroomModalProps {
  onClose: () => void;
}

const NOISE_STEPS = [
  { value: 0, label: 'Off', description: 'Nessun falso positivo: vedi solo alert reali.' },
  { value: 1, label: 'Basso', description: 'Pochi alert di routine (+3 falsi positivi).' },
  { value: 2, label: 'Medio', description: 'Rumore realistico da turno SOC standard (+6 falsi positivi).' },
  { value: 3, label: 'Alto', description: 'Stress test Alert Fatigue ad alto volume (+10 falsi positivi).' },
];

const NOISE_LEVELS = ['off', 'low', 'medium', 'high'] as const;

export const ClassroomModal: React.FC<ClassroomModalProps> = ({ onClose }) => {
  const {
    classroom,
    simState,
    user,
    createRoom,
    joinRoom,
    leaveRoom,
    revealRoom,
    applySimState,
    setActiveTab,
    openAuthScreen,
    setToast,
    setError,
  } = useCyberStore();

  const [displayName, setDisplayName] = useState(user?.full_name || 'SOC Analyst');
  const [joinCode, setJoinCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  const inRoom = classroom && classroom.role !== 'solo' && classroom.room_code;
  const activeNoiseLevel = (simState?.noise_level || classroom?.noise_level || 'off') as
    | 'off'
    | 'low'
    | 'medium'
    | 'high';
  const activeNoiseIdx = Math.max(0, NOISE_LEVELS.indexOf(activeNoiseLevel));

  const handleCreate = async () => {
    setBusy(true);
    try {
      await createRoom(displayName || 'Instructor');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore creazione stanza');
    } finally {
      setBusy(false);
    }
  };

  const handleJoin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!joinCode.trim()) return;
    setBusy(true);
    try {
      await joinRoom(joinCode.trim(), displayName || 'SOC Analyst');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Codice stanza non valido');
    } finally {
      setBusy(false);
    }
  };

  const handleReveal = async () => {
    setBusy(true);
    try {
      await revealRoom();
      setActiveTab('soc');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Errore Debriefing');
    } finally {
      setBusy(false);
    }
  };

  const handleLeave = async () => {
    setBusy(true);
    try {
      await leaveRoom();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Errore uscita stanza');
    } finally {
      setBusy(false);
    }
  };

  const handleNoiseIndex = async (idx: number) => {
    const lvl = NOISE_LEVELS[Math.max(0, Math.min(3, Math.round(idx)))];
    try {
      const res = await api.configureNoise(lvl);
      if (res.state) applySimState(res.state);
      setToast(`Livello Alert Fatigue impostato su ${lvl.toUpperCase()}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Errore configurazione rumore');
    }
  };

  const copyCode = () => {
    if (!classroom?.room_code) return;
    navigator.clipboard?.writeText(classroom.room_code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-xs flex items-center justify-center z-50 p-4">
      <div className="w-full max-w-xl rounded-2xl bg-[#0b1220] border border-slate-700/80 shadow-2xl overflow-hidden text-sm">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between bg-[#080f1c]">
          <div className="flex items-center gap-3">
            <GraduationCap className="w-6 h-6 text-cyan-400 shrink-0" />
            <div>
              <h2 className="text-lg font-bold text-white">Modalità Aula &amp; Blind SOC</h2>
              <p className="text-xs text-slate-300">
                Esercitazioni Red/Blue condivise con protezione anti-spoiler lato server
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 space-y-5">
          {!user && !inRoom && (
            <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 flex items-center justify-between gap-3 text-xs">
              <span className="text-slate-300">
                Stai usando la sessione ospite. Puoi comunque collegare un account Cloud Sync.
              </span>
              <button
                onClick={() => {
                  onClose();
                  openAuthScreen();
                }}
                className="px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-200 font-semibold shrink-0"
              >
                Accedi / Registrati
              </button>
            </div>
          )}

          {inRoom ? (
            <div className="space-y-5">
              <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800 space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="text-xs font-mono uppercase text-slate-400">Stanza Attiva</div>
                    <div className="flex items-center gap-2.5 mt-1">
                      <span className="text-2xl font-mono font-bold text-cyan-300 tracking-wider">
                        {classroom.room_code}
                      </span>
                      <button
                        onClick={copyCode}
                        className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                        title="Copia codice stanza"
                      >
                        {copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                      </button>
                    </div>
                  </div>
                  <div className="text-right">
                    <span
                      className={`px-3 py-1 rounded-full text-xs font-bold font-mono border ${
                        classroom.role === 'instructor'
                          ? 'bg-cyan-500/15 text-cyan-200 border-cyan-500/40'
                          : 'bg-rose-500/15 text-rose-200 border-rose-500/40'
                      }`}
                    >
                      {classroom.role === 'instructor' ? 'INSTRUCTOR' : 'TRAINEE (BLIND)'}
                    </span>
                    <div className="text-xs text-slate-300 mt-1.5 flex items-center justify-end gap-1.5">
                      <Users className="w-4 h-4" /> {classroom.participants_count} connessi
                    </div>
                  </div>
                </div>

                {classroom.trainees.length > 0 && (
                  <div className="pt-3 border-t border-slate-800">
                    <div className="text-xs text-slate-400 mb-1.5">Analisti in aula:</div>
                    <div className="flex flex-wrap gap-2">
                      {classroom.trainees.map((t, i) => (
                        <span
                          key={i}
                          className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
                        >
                          {t.display_name}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {classroom.role === 'instructor' && (
                <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-4">
                  <RangeSlider
                    label="Alert Fatigue (Rumore di Fondo SOC)"
                    value={activeNoiseIdx}
                    steps={NOISE_STEPS}
                    accent="amber"
                    onChange={handleNoiseIndex}
                  />

                  {!classroom.revealed ? (
                    <button
                      onClick={handleReveal}
                      disabled={busy}
                      className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-bold flex items-center justify-center gap-2 transition"
                    >
                      <Eye className="w-4 h-4" /> Termina Esercitazione &amp; Rivela Debriefing
                    </button>
                  ) : (
                    <div className="px-4 py-2.5 rounded-xl bg-emerald-500/15 border border-emerald-500/40 text-emerald-200 text-center text-sm font-semibold">
                      Debriefing sbloccato per tutti i partecipanti in aula.
                    </div>
                  )}
                </div>
              )}

              {classroom.role === 'trainee' && (
                <div className="p-4 rounded-xl bg-rose-950/20 border border-rose-500/35 text-rose-100 flex items-start gap-3">
                  <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-bold text-sm">Modalità Blind SOC Attiva</div>
                    <p className="text-xs text-rose-100/85 mt-1 leading-relaxed">
                      Simulatore offensivo disabilitato e topologia in sola lettura. Analizza gli alert nella SOC Console, archivia i falsi positivi e contieni i nodi reali limitando i danni collaterali.
                    </p>
                  </div>
                </div>
              )}

              <button
                onClick={handleLeave}
                disabled={busy}
                className="w-full py-2.5 rounded-xl bg-slate-800 hover:bg-red-500/20 border border-slate-700 hover:border-red-500/40 text-slate-100 hover:text-red-200 text-sm font-semibold flex items-center justify-center gap-2 transition"
              >
                <LogOut className="w-4 h-4" /> Esci dalla Stanza e Torna al Sandbox
              </button>
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1.5">
                  Nome visualizzato in aula
                </label>
                <input
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Es. Mario Rossi / Team Blue 1"
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-900 border border-slate-700 text-sm text-slate-100"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 flex flex-col justify-between gap-4">
                  <div>
                    <div className="text-base font-bold text-white">Crea Stanza (Instructor)</div>
                    <p className="text-xs text-slate-300 mt-1.5 leading-relaxed">
                      Orchestra attacchi, regola l&apos;Alert Fatigue e condividi il codice stanza con gli analisti.
                    </p>
                  </div>
                  <button
                    onClick={handleCreate}
                    disabled={busy}
                    className="w-full py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-bold transition"
                  >
                    Crea Stanza Instructor
                  </button>
                </div>

                <form
                  onSubmit={handleJoin}
                  className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 flex flex-col justify-between gap-4"
                >
                  <div>
                    <div className="text-base font-bold text-white">Entra come Analista (Trainee)</div>
                    <p className="text-xs text-slate-300 mt-1.5 leading-relaxed">
                      Inserisci il codice stanza per lavorare in modalità Blind SOC senza spoiler.
                    </p>
                    <input
                      value={joinCode}
                      onChange={(e) => setJoinCode(e.target.value.toUpperCase())}
                      placeholder="Es. SRN-7K4M"
                      className="w-full mt-3 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono text-sm text-cyan-300 uppercase tracking-wider"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={busy || !joinCode.trim()}
                    className="w-full py-2.5 rounded-xl bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-white text-sm font-bold transition"
                  >
                    Unisciti come Trainee
                  </button>
                </form>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
