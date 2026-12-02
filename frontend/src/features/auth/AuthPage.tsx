import React, { useState } from 'react';
import {
  Cloud,
  Database,
  Lock,
  LogIn,
  Mail,
  Shield,
  ShieldCheck,
  User,
  UserPlus,
} from 'lucide-react';
import { useCyberStore } from '../../store/useCyberStore';

export const AuthPage: React.FC = () => {
  const { loginUser, registerUser, enterGuestMode } = useCyberStore();
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  // Login fields
  const [identifier, setIdentifier] = useState('');
  const [loginPassword, setLoginPassword] = useState('');

  // Register fields
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('SOC Analyst');
  const [regPassword, setRegPassword] = useState('');
  const [regConfirm, setRegConfirm] = useState('');

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSubmitting(true);
    try {
      await loginUser(identifier, loginPassword);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Errore durante il login');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (regPassword !== regConfirm) {
      setFormError('Le password non coincidono');
      return;
    }
    setSubmitting(true);
    try {
      await registerUser({
        username,
        email,
        password: regPassword,
        full_name: fullName,
        role,
      });
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Errore creazione account');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen w-full bg-[#060b14] text-slate-100 flex items-center justify-center p-4">
      <div className="w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 rounded-2xl border border-slate-800 bg-[#091120] overflow-hidden shadow-2xl shadow-black/60">
        {/* Left Branding & Sync Features Panel */}
        <div className="lg:col-span-5 p-8 bg-gradient-to-br from-[#0c1a30] via-[#091325] to-[#060b14] border-b lg:border-b-0 lg:border-r border-slate-800 flex flex-col justify-between space-y-8">
          <div className="space-y-4">
            <div className="flex items-center gap-3">
              <div className="w-11 h-11 rounded-xl bg-cyan-500/20 border border-cyan-500/40 flex items-center justify-center">
                <Shield className="w-6 h-6 text-cyan-400" />
              </div>
              <div>
                <div className="text-base font-bold tracking-wide text-white">
                  ENTERPRISE CYBER RANGE
                </div>
                <div className="text-xs font-mono text-cyan-400">
                  SORINT.lab MSP Simulation Platform
                </div>
              </div>
            </div>

            <h1 className="text-2xl font-bold text-white leading-snug pt-2">
              Sincronizza laboratori, simulazioni e progressi nel cloud
            </h1>
            <p className="text-xs text-slate-400 leading-relaxed">
              Crea un account personale per salvare automaticamente topologie di rete custom, catene di attacco, storico simulazioni e punteggi della Cybersecurity Academy su qualsiasi dispositivo.
            </p>
          </div>

          <div className="space-y-3 text-xs">
            {[
              {
                icon: Cloud,
                title: 'Workspace Sync Automatico',
                desc: 'Riprendi esattamente la tua topologia e sezione attiva al prossimo accesso.',
              },
              {
                icon: Database,
                title: 'Persistenza Multi-Utente',
                desc: 'Topologie, Attack Chain, Simulazioni e Quiz isolati per ogni profilo.',
              },
              {
                icon: ShieldCheck,
                title: 'Ambiente Lab Sicuro 100%',
                desc: 'Simulazione logica deterministica senza malware reale o traffico offensivo.',
              },
            ].map((item, idx) => {
              const Icon = item.icon;
              return (
                <div
                  key={idx}
                  className="p-3 rounded-xl bg-slate-900/70 border border-slate-800/80 flex items-start gap-3"
                >
                  <Icon className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold text-slate-100">{item.title}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">{item.desc}</div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right Auth Form */}
        <div className="lg:col-span-7 p-8 flex flex-col justify-center space-y-6">
          <div className="flex items-center gap-2 bg-slate-900 p-1 rounded-xl border border-slate-800 w-fit">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setFormError(null);
              }}
              className={`flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold transition ${
                mode === 'login'
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <LogIn className="w-3.5 h-3.5" /> Accedi
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setFormError(null);
              }}
              className={`flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold transition ${
                mode === 'register'
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <UserPlus className="w-3.5 h-3.5" /> Crea Account
            </button>
          </div>

          {formError && (
            <div className="px-3.5 py-2.5 rounded-lg bg-red-500/15 border border-red-500/40 text-xs text-red-300">
              {formError}
            </div>
          )}

          {mode === 'login' ? (
            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <h2 className="text-lg font-bold text-white">Accedi al tuo Cyber Range</h2>
                <p className="text-xs text-slate-400">
                  Inserisci email o username per caricare il workspace sincronizzato.
                </p>
              </div>

              <div className="space-y-3 text-xs">
                <div>
                  <label className="text-slate-400 font-medium">Email o Username</label>
                  <div className="relative mt-1">
                    <User className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                    <input
                      required
                      value={identifier}
                      onChange={(e) => setIdentifier(e.target.value)}
                      placeholder="es. m.rossi oppure m.rossi@azienda.it"
                      className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                </div>

                <div>
                  <label className="text-slate-400 font-medium">Password</label>
                  <div className="relative mt-1">
                    <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                    <input
                      required
                      type="password"
                      value={loginPassword}
                      onChange={(e) => setLoginPassword(e.target.value)}
                      placeholder="••••••••"
                      className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-bold transition shadow-lg shadow-cyan-950/50"
              >
                {submitting ? 'Accesso e sincronizzazione...' : 'Accedi e Sincronizza'}
              </button>
            </form>
          ) : (
            <form onSubmit={handleRegister} className="space-y-3.5">
              <div>
                <h2 className="text-lg font-bold text-white">Crea un nuovo Account</h2>
                <p className="text-xs text-slate-400">
                  Tutti i salvataggi del Network Lab, Simulazioni e Quiz verranno associati al tuo profilo.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="text-slate-400 font-medium">Nome Completo</label>
                  <input
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Mario Rossi"
                    className="w-full mt-1 px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                  />
                </div>
                <div>
                  <label className="text-slate-400 font-medium">Ruolo</label>
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value)}
                    className="w-full mt-1 px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                  >
                    <option value="SOC Analyst">SOC Analyst</option>
                    <option value="Network Engineer">Network Engineer</option>
                    <option value="Cybersecurity Architect">Cybersecurity Architect</option>
                    <option value="Student / Trainee">Student / Trainee</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="text-slate-400 font-medium">Username *</label>
                  <div className="relative mt-1">
                    <User className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                    <input
                      required
                      minLength={3}
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="m.rossi"
                      className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                    />
                  </div>
                </div>
                <div>
                  <label className="text-slate-400 font-medium">Email *</label>
                  <div className="relative mt-1">
                    <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
                    <input
                      required
                      type="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="mario@azienda.it"
                      className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                    />
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="text-slate-400 font-medium">Password (min 6 caratteri) *</label>
                  <input
                    required
                    minLength={6}
                    type="password"
                    value={regPassword}
                    onChange={(e) => setRegPassword(e.target.value)}
                    placeholder="••••••••"
                    className="w-full mt-1 px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                  />
                </div>
                <div>
                  <label className="text-slate-400 font-medium">Conferma Password *</label>
                  <input
                    required
                    minLength={6}
                    type="password"
                    value={regConfirm}
                    onChange={(e) => setRegConfirm(e.target.value)}
                    placeholder="••••••••"
                    className="w-full mt-1 px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-bold transition"
              >
                {submitting ? 'Creazione account...' : 'Registrati e Sincronizza'}
              </button>
            </form>
          )}

          <div className="pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-slate-500">Vuoi solo provare subito la piattaforma?</span>
            <button
              type="button"
              onClick={enterGuestMode}
              className="text-cyan-400 hover:text-cyan-300 font-semibold"
            >
              Continua in Modalità Ospite →
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
