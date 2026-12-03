import React, { useState } from 'react';
import {
  Check,
  Copy,
  Eye,
  GraduationCap,
  LogOut,
  Radio,
  ShieldAlert,
  Users,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import { useCyberStore } from '../store/useCyberStore';

interface ClassroomModalProps {
  onClose: () => void;
}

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
    setToast,
    setError,
  } = useCyberStore();

  const [displayName, setDisplayName] = useState(user?.full_name || 'SOC Analyst');
  const [joinCode, setJoinCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  const inRoom = classroom && classroom.role !== 'solo' && classroom.room_code;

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

  const handleNoiseChange = async (lvl: 'off' | 'low' | 'medium' | 'high') => {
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
      <div className="w-full max-w-lg rounded-2xl bg-[#0b1220] border border-slate-700/80 shadow-2xl overflow-hidden text-xs">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between bg-[#080f1c]">
          <div className="flex items-center gap-2">
            <GraduationCap className="w-5 h-5 text-cyan-400" />
            <div>
              <h2 className="text-sm font-bold text-white">Modalità Aula / Blind SOC</h2>
              <p className="text-[11px] text-slate-400">
                Esercitazioni Red/Blue condivise con protezione anti-spoiler lato server
              </p>
            </div>
          </div>
          <button onClick={onClose} className="p-1 text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          {inRoom ? (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 space-y-3">
                <div className="flex items-center justify-between">
                  <div>
                    <div className="text-[10px] font-mono uppercase text-slate-400">Stanza Attiva</div>
                    <div className="flex items-center gap-2 mt-0.5">
                      <span className="text-xl font-mono font-bold text-cyan-300 tracking-wider">
                        {classroom.room_code}
                      </span>
                      <button
                        onClick={copyCode}
                        className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                        title="Copia codice stanza"
                      >
                        {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>
                  <div className="text-right">
                    <span
                      className={`px-2.5 py-1 rounded-full text-[11px] font-bold font-mono border ${
                        classroom.role === 'instructor'
                          ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
                          : 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                      }`}
                    >
                      {classroom.role === 'instructor' ? 'INSTRUCTOR' : 'TRAINEE (BLIND)'}
                    </span>
                    <div className="text-[11px] text-slate-400 mt-1 flex items-center justify-end gap-1">
                      <Users className="w-3.5 h-3.5" /> {classroom.participants_count} connessi
                    </div>
                  </div>
                </div>

                {classroom.trainees.length > 0 && (
                  <div className="pt-2 border-t border-slate-800">
                    <div className="text-[10px] text-slate-400 mb-1">Analisti in aula:</div>
                    <div className="flex flex-wrap gap-1.5">
                      {classroom.trainees.map((t, i) => (
                        <span
                          key={i}
                          className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[11px] text-slate-200"
                        >
                          {t.display_name}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {classroom.role === 'instructor' && (
                <div className="p-3.5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                      <Radio className="w-3.5 h-3.5 text-amber-400" /> Alert Fatigue (Rumore di Fondo SOC)
                    </span>
                    <span className="font-mono text-[11px] text-cyan-400 uppercase">
                      {simState?.noise_level || classroom.noise_level || 'off'}
                    </span>
                  </div>
                  <div className="grid grid-cols-4 gap-1.5">
                    {(['off', 'low', 'medium', 'high'] as const).map((lvl) => (
                      <button
                        key={lvl}
                        onClick={() => handleNoiseChange(lvl)}
                        className={`py-1.5 rounded font-mono uppercase border text-[11px] font-semibold ${
                          (simState?.noise_level || classroom.noise_level || 'off') === lvl
                            ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                            : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-white'
                        }`}
                      >
                        {lvl}
                      </button>
                    ))}
                  </div>

                  {!classroom.revealed ? (
                    <button
                      onClick={handleReveal}
                      disabled={busy}
                      className="w-full py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold flex items-center justify-center gap-1.5"
                    >
                      <Eye className="w-4 h-4" /> Termina Esercitazione &amp; Rivela Debriefing
                    </button>
                  ) : (
                    <div className="px-3 py-2 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-center font-semibold">
                      Debriefing sbloccato per tutti i partecipanti in aula.
                    </div>
                  )}
                </div>
              )}

              {classroom.role === 'trainee' && (
                <div className="p-3 rounded-xl bg-rose-950/20 border border-rose-500/30 text-rose-200 flex items-start gap-2">
                  <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-bold">Modalità Blind SOC Attiva</div>
                    <p className="text-[11px] text-rose-200/80 mt-0.5">
                      Simulatore offensivo disabilitato e topologia in sola lettura. Analizza gli alert nella SOC Console, archivia i falsi positivi e contieni i nodi reali limitando i danni collaterali.
                    </p>
                  </div>
                </div>
              )}

              <button
                onClick={handleLeave}
                disabled={busy}
                className="w-full py-2 rounded-lg bg-slate-800 hover:bg-red-500/20 border border-slate-700 hover:border-red-500/40 text-slate-200 hover:text-red-200 font-semibold flex items-center justify-center gap-1.5"
              >
                <LogOut className="w-3.5 h-3.5" /> Esci dalla Stanza e Torna al Sandbox
              </button>
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <label className="text-slate-400 block mb-1">Nome visualizzato in aula</label>
                <input
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Es. Mario Rossi / Team Blue 1"
                  className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 flex flex-col justify-between gap-3">
                  <div>
                    <div className="text-sm font-bold text-white">Crea Stanza (Instructor)</div>
                    <p className="text-[11px] text-slate-400 mt-1">
                      Orchestra attacchi, abilita Alert Fatigue e ottieni il codice da condividere con l&apos;aula.
                    </p>
                  </div>
                  <button
                    onClick={handleCreate}
                    disabled={busy}
                    className="w-full py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold"
                  >
                    Crea Stanza Instructor
                  </button>
                </div>

                <form
                  onSubmit={handleJoin}
                  className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 flex flex-col justify-between gap-3"
                >
                  <div>
                    <div className="text-sm font-bold text-white">Entra come Analista (Trainee)</div>
                    <p className="text-[11px] text-slate-400 mt-1">
                      Inserisci il codice stanza per entrare in Blind SOC sulla telemetria condivisa.
                    </p>
                    <input
                      value={joinCode}
                      onChange={(e) => setJoinCode(e.target.value.toUpperCase())}
                      placeholder="Es. SRN-7K4M"
                      className="w-full mt-2 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono text-cyan-300 uppercase tracking-wider"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={busy || !joinCode.trim()}
                    className="w-full py-2 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-white font-bold"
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
