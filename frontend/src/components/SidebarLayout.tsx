import React, { lazy, Suspense, useEffect, useRef, useState } from 'react';
import {
  Activity,
  BarChart3,
  BookOpen,
  ChevronDown,
  Cloud,
  Compass,
  Crosshair,
  Eye,
  GraduationCap,
  LayoutDashboard,
  LogIn,
  LogOut,
  Network,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  StepForward,
  User,
  Users,
  Wifi,
  WifiOff,
} from 'lucide-react';
import { api } from '../api/client';
import { useCyberStore } from '../store/useCyberStore';
import type { ActiveTab } from '../types/cyber';

const ClassroomModal = lazy(() =>
  import('./ClassroomModal').then((m) => ({ default: m.ClassroomModal }))
);

const NAV_ITEMS: {
  id: ActiveTab;
  label: string;
  title: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  {
    id: 'dashboard',
    label: 'Panoramica',
    title: 'Panoramica Infrastruttura & Rischio',
    subtitle: 'Monitora salute dei tenant MSP, nodi colpiti, alert SOC e impatto economico.',
    icon: LayoutDashboard,
  },
  {
    id: 'network-lab',
    label: 'Mappa Rete',
    title: 'Mappa Rete MSP & Topology Lab',
    subtitle: 'Esplora dispositivi, VLAN, collegamenti L2/L3 e configura regole di sicurezza.',
    icon: Network,
  },
  {
    id: 'simulator',
    label: 'Simula Attacco',
    title: 'Cyber Attack Simulator',
    subtitle: 'Avvia scenari guidati o attacchi dal catalogo e osserva ogni step in tempo reale.',
    icon: Crosshair,
  },
  {
    id: 'soc',
    label: 'Difesa & SOC',
    title: 'SOC & Defense Center',
    subtitle: 'Gestisci gli alert, imposta la postura difensiva con gli slider e contieni gli host.',
    icon: ShieldAlert,
  },
  {
    id: 'risk',
    label: 'Rischio',
    title: 'Analisi Rischio & Impatto Business',
    subtitle: 'Valuta costi stimati, rispetto SLA dei tenant e simulazioni Monte Carlo.',
    icon: BarChart3,
  },
  {
    id: 'academy',
    label: 'Academy',
    title: 'Cybersecurity Academy',
    subtitle: 'Studia i 14 moduli tecnici, esercitati nei drill SOC e verifica con i quiz.',
    icon: BookOpen,
  },
  {
    id: 'tutorial',
    label: 'Guida',
    title: 'Guida & Tutorial Interattivo',
    subtitle: 'Percorso rapido Primi 5 Minuti, missioni pratiche e mappa VLAN SORINT.lab.',
    icon: Compass,
  },
];

export const SidebarLayout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const {
    uiMode,
    setUiMode,
    activeTab,
    setActiveTab,
    wsConnected,
    simState,
    dashboard,
    toast,
    error,
    setToast,
    setError,
    loadPreset,
    applySimState,
    user,
    syncing,
    lastSyncedAt,
    syncNow,
    logoutUser,
    openAuthScreen,
    classroom,
    leaveRoom,
    revealRoom,
    isResetting,
    resetSimulation,
  } = useCyberStore();

  const [showClassroom, setShowClassroom] = useState(false);
  const [showStatusMenu, setShowStatusMenu] = useState(false);
  const statusMenuRef = useRef<HTMLDivElement | null>(null);

  const [welcomeDismissed, setWelcomeDismissed] = useState<boolean>(() => {
    try {
      return localStorage.getItem('ecr_onboarding_dismissed') === 'true';
    } catch {
      return false;
    }
  });

  useEffect(() => {
    if (!showStatusMenu) return;
    const handleOutside = (ev: MouseEvent) => {
      if (statusMenuRef.current && !statusMenuRef.current.contains(ev.target as Node)) {
        setShowStatusMenu(false);
      }
    };
    window.addEventListener('mousedown', handleOutside);
    return () => window.removeEventListener('mousedown', handleOutside);
  }, [showStatusMenu]);

  const dismissWelcomeBanner = () => {
    setWelcomeDismissed(true);
    try {
      localStorage.setItem('ecr_onboarding_dismissed', 'true');
    } catch {
      // ignore storage errors
    }
  };

  const isInRoom = Boolean(classroom && classroom.role !== 'solo' && classroom.room_code);
  const isBlindTrainee = Boolean(classroom?.role === 'trainee' && !classroom.revealed);
  const isInstructor = classroom?.role === 'instructor';

  const openAlerts = dashboard?.open_alerts_count ?? 0;
  const compromised = dashboard?.compromised_devices ?? 0;

  const visibleNavItems = isBlindTrainee
    ? NAV_ITEMS.filter((item) => item.id !== 'simulator')
    : NAV_ITEMS;

  const currentNav = NAV_ITEMS.find((n) => n.id === activeTab) || NAV_ITEMS[0];
  const headerSubtitle =
    isBlindTrainee && activeTab === 'dashboard'
      ? 'Modalità Blind SOC attiva: monitora l’incidente live e intervieni dalla SOC Console.'
      : isBlindTrainee && activeTab === 'soc'
      ? 'Analizza la coda alert, distingue falsi positivi e isola gli host senza danni collaterali.'
      : currentNav.subtitle;

  const handleQuickReset = async () => {
    await resetSimulation();
  };

  const handleQuickStep = async () => {
    try {
      const st = await api.stepSimulation();
      applySimState(st);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore avanzamento tick');
    }
  };

  const handlePlayPause = async () => {
    try {
      if (simState?.status === 'running') {
        applySimState(await api.pauseSimulation());
      } else {
        applySimState(await api.playSimulation());
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore controllo simulazione');
    }
  };

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#060b14] text-slate-100">
      {/* Sidebar */}
      <aside className="w-64 lg:w-72 shrink-0 border-r border-slate-800/80 bg-[#080f1c] flex flex-col justify-between">
        <div className="overflow-y-auto">
          {/* Brand Header */}
          <div className="px-5 py-5 border-b border-slate-800/80">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-500/25 to-blue-600/30 border border-cyan-500/40 flex items-center justify-center shrink-0">
                <Shield className="w-5 h-5 text-cyan-400" />
              </div>
              <div className="min-w-0">
                <div className="text-sm font-bold tracking-wide text-white leading-snug truncate">
                  ENTERPRISE CYBER RANGE
                </div>
                <div className="text-xs font-mono text-cyan-400">
                  SORINT.lab MSP Platform
                </div>
              </div>
            </div>
          </div>

          {/* Primary Navigation */}
          <nav className="p-3 space-y-1.5" aria-label="Navigazione principale">
            {visibleNavItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setActiveTab(item.id)}
                  className={`w-full flex items-center justify-between gap-3 px-4 py-3 rounded-xl text-left text-sm font-medium transition-all border ${
                    isActive
                      ? 'bg-cyan-500/15 border-cyan-500/45 text-white shadow-sm shadow-cyan-950/40'
                      : 'border-transparent text-slate-300 hover:bg-slate-800/60 hover:text-white'
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <Icon
                      className={`w-5 h-5 shrink-0 ${
                        isActive ? 'text-cyan-400' : 'text-slate-400'
                      }`}
                    />
                    <span className="truncate">{item.label}</span>
                  </div>
                  {item.id === 'soc' && openAlerts > 0 && (
                    <span className="px-2 py-0.5 text-xs font-bold font-mono rounded-full bg-red-500/20 text-red-300 border border-red-500/40 shrink-0">
                      {openAlerts}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Classroom Quick Card */}
          <div className="px-3 pb-3 pt-1">
            <button
              onClick={() => setShowClassroom(true)}
              className={`w-full flex items-center justify-between gap-2.5 px-4 py-3 rounded-xl border text-left transition ${
                isBlindTrainee
                  ? 'bg-amber-500/15 border-amber-500/40 text-amber-100 hover:bg-amber-500/20'
                  : isInRoom
                  ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-100 hover:bg-cyan-500/20'
                  : 'bg-slate-900/90 border-slate-800 text-slate-200 hover:border-slate-700 hover:text-white'
              }`}
            >
              <div className="flex items-center gap-3 min-w-0">
                <GraduationCap className="w-5 h-5 shrink-0 text-cyan-400" />
                <div className="min-w-0">
                  <div className="text-sm font-semibold truncate">
                    {isInRoom ? `Aula ${classroom?.room_code}` : 'Aula Blind SOC'}
                  </div>
                  <div className="text-xs text-slate-300 truncate">
                    {isBlindTrainee
                      ? 'Trainee • Blind Mode'
                      : isInstructor
                      ? `Instructor • ${classroom?.trainees?.length ?? 0} trainee`
                      : classroom?.revealed
                      ? 'Debriefing Sbloccato'
                      : 'Crea o entra in aula'}
                  </div>
                </div>
              </div>
              <Users className="w-4 h-4 shrink-0 opacity-80" />
            </button>
          </div>
        </div>

        {/* Bottom Posture & Account Card */}
        <div className="p-4 border-t border-slate-800/80 space-y-3.5 bg-[#070c17]">
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-300 font-medium">Postura Difensiva</span>
              <span className="font-mono font-bold text-cyan-300">
                {dashboard?.defense_posture_pct ?? 0}%
              </span>
            </div>
            <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
              <div
                className="h-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all duration-300"
                style={{ width: `${dashboard?.defense_posture_pct ?? 0}%` }}
              />
            </div>
            <div className="flex items-center justify-between text-xs pt-0.5">
              <span className="text-slate-400">
                Difese: <strong className="text-emerald-300">{dashboard?.enabled_defenses ?? 0}/{dashboard?.total_defenses ?? 16}</strong>
              </span>
              <span className={compromised > 0 ? 'text-red-300 font-semibold' : 'text-slate-300'}>
                {compromised} colpiti
              </span>
            </div>
          </div>

          <div className="pt-3 border-t border-slate-800/80 space-y-2.5">
            {user ? (
              <>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div className="w-8 h-8 rounded-lg bg-cyan-500/20 border border-cyan-500/40 flex items-center justify-center shrink-0">
                      <User className="w-4 h-4 text-cyan-300" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-xs font-bold text-white truncate">{user.full_name}</div>
                      <div className="text-xs text-slate-400 truncate">{user.role}</div>
                    </div>
                  </div>
                  <button
                    onClick={logoutUser}
                    title="Disconnetti"
                    className="p-2 rounded-lg bg-slate-900 hover:bg-red-500/20 border border-slate-800 hover:border-red-500/40 text-slate-300 hover:text-red-300 transition"
                  >
                    <LogOut className="w-4 h-4" />
                  </button>
                </div>
                <button
                  onClick={() => syncNow(false)}
                  disabled={syncing}
                  className="w-full py-2 px-3 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/35 text-xs font-semibold text-cyan-200 flex items-center justify-center gap-2 transition"
                >
                  {syncing ? (
                    <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Cloud className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {syncing
                      ? 'Sincronizzazione...'
                      : lastSyncedAt
                      ? 'Cloud Sync Attivo'
                      : 'Sincronizza Ora'}
                  </span>
                </button>
              </>
            ) : (
              <button
                onClick={openAuthScreen}
                className="w-full py-2.5 px-3 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-xs font-semibold text-cyan-200 flex items-center justify-center gap-2 transition"
              >
                <LogIn className="w-4 h-4" /> Accedi / Account
              </button>
            )}
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Clean Essential Topbar (Left: Title + 1-line subtitle, Right: 4 crisp controls) */}
        <header className="min-h-[68px] shrink-0 border-b border-slate-800/80 bg-[#09101f] px-5 lg:px-6 py-2.5 flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0">
            <h1 className="text-lg font-bold text-white leading-snug truncate">
              {currentNav.title}
            </h1>
            <p className="text-xs text-slate-300 truncate max-w-2xl">
              {headerSubtitle}
            </p>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {/* Control 1: Simulation Status + Secondary Controls Popover */}
            <div className="relative" ref={statusMenuRef}>
              <button
                type="button"
                onClick={() => setShowStatusMenu((v) => !v)}
                className="flex items-center gap-2 px-3 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-xs font-medium text-slate-100 transition"
                title="Stato simulazione, preset rete e controlli rapidi"
              >
                <span
                  className={`w-2 h-2 rounded-full ${
                    wsConnected ? 'bg-emerald-400' : 'bg-red-400'
                  }`}
                />
                <span className="font-mono font-semibold text-cyan-300">
                  Tick {simState?.tick ?? 0}
                </span>
                <span className="text-slate-500">·</span>
                <span className="capitalize text-slate-200">
                  {simState?.status || 'idle'}
                </span>
                <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
              </button>

              {showStatusMenu && (
                <div className="absolute right-0 mt-2 w-80 rounded-2xl bg-[#0b1324] border border-slate-700 shadow-2xl p-4 z-50 space-y-4 text-xs">
                  <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
                    <div className="flex items-center gap-2 text-slate-200 font-semibold">
                      <Activity className="w-4 h-4 text-cyan-400" />
                      <span className="truncate max-w-[175px]">
                        {simState?.topology.name || 'SORINT.lab MSP'}
                      </span>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded-full font-mono flex items-center gap-1 border ${
                        wsConnected
                          ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35'
                          : 'bg-red-500/15 text-red-300 border-red-500/35'
                      }`}
                    >
                      {wsConnected ? <Wifi className="w-3 h-3" /> : <WifiOff className="w-3 h-3" />}
                      {wsConnected ? 'WS Live' : 'Offline'}
                    </span>
                  </div>

                  {!isBlindTrainee && (
                    <div className="space-y-2">
                      <div className="font-semibold text-slate-300">Preset Topologia Veloce</div>
                      <div className="grid grid-cols-2 gap-2">
                        <button
                          onClick={() => {
                            void loadPreset('default');
                            setShowStatusMenu(false);
                          }}
                          className={`px-3 py-2 rounded-lg border font-semibold transition ${
                            simState?.topology.id === 'sorint-msp-default'
                              ? 'bg-amber-500/20 text-amber-200 border-amber-500/45'
                              : 'bg-slate-900 text-slate-300 border-slate-700 hover:text-white'
                          }`}
                        >
                          Lab Baseline
                        </button>
                        <button
                          onClick={() => {
                            void loadPreset('protected');
                            setShowStatusMenu(false);
                          }}
                          className={`px-3 py-2 rounded-lg border font-semibold transition ${
                            simState?.topology.id === 'sorint-msp-protected'
                              ? 'bg-emerald-500/20 text-emerald-200 border-emerald-500/45'
                              : 'bg-slate-900 text-slate-300 border-slate-700 hover:text-white'
                          }`}
                        >
                          Hardened MSP
                        </button>
                      </div>
                    </div>
                  )}

                  {!isBlindTrainee && (simState?.pending_steps ?? 0) > 0 && (
                    <div className="space-y-2">
                      <div className="font-semibold text-slate-300">Controllo Simulazione Live</div>
                      <div className="grid grid-cols-2 gap-2">
                        <button
                          onClick={handlePlayPause}
                          className="px-3 py-2 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 font-semibold flex items-center justify-center gap-1.5"
                        >
                          {simState?.status === 'running' ? (
                            <>
                              <Pause className="w-3.5 h-3.5" /> Pausa
                            </>
                          ) : (
                            <>
                              <Play className="w-3.5 h-3.5" /> Riprendi
                            </>
                          )}
                        </button>
                        <button
                          onClick={handleQuickStep}
                          className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 font-semibold flex items-center justify-center gap-1.5"
                        >
                          <StepForward className="w-3.5 h-3.5" /> +1 Step
                        </button>
                      </div>
                    </div>
                  )}

                  {isInstructor && !classroom?.revealed && (
                    <button
                      onClick={() => {
                        void revealRoom();
                        setShowStatusMenu(false);
                      }}
                      className="w-full py-2 px-3 rounded-lg bg-emerald-600/25 hover:bg-emerald-600/35 border border-emerald-500/40 text-emerald-200 font-semibold flex items-center justify-center gap-2"
                    >
                      <Eye className="w-4 h-4" /> Rivela Debriefing ({classroom?.room_code})
                    </button>
                  )}

                  <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-slate-300">
                    <span>Ambiente Lab Sintetico</span>
                    <button
                      onClick={() => {
                        setActiveTab('tutorial');
                        setShowStatusMenu(false);
                      }}
                      className="text-cyan-300 hover:underline font-semibold"
                    >
                      Apri Guida →
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* Control 2: Two-state Pill Selector (Semplificata | Esperta) */}
            <div
              className="flex items-center bg-slate-900 p-1 rounded-xl border border-slate-700/80"
              role="group"
              aria-label="Modalità interfaccia"
            >
              <button
                type="button"
                onClick={() => setUiMode('guided')}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition ${
                  uiMode === 'guided'
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/45'
                    : 'text-slate-300 hover:text-white border border-transparent'
                }`}
                title="Vista Semplificata con controlli a slider e azioni essenziali"
              >
                <Sparkles className="w-3.5 h-3.5" />
                <span>Semplificata</span>
              </button>
              <button
                type="button"
                onClick={() => setUiMode('expert')}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition ${
                  uiMode === 'expert'
                    ? 'bg-indigo-500/25 text-indigo-200 border border-indigo-500/45'
                    : 'text-slate-300 hover:text-white border border-transparent'
                }`}
                title="Vista Esperta con tutti i controlli granulari, cataloghi e tabelle"
              >
                <SlidersHorizontal className="w-3.5 h-3.5" />
                <span>Esperta</span>
              </button>
            </div>

            {/* Control 3: Protected Atomic Reset */}
            {!isBlindTrainee && (
              <button
                type="button"
                onClick={handleQuickReset}
                disabled={isResetting}
                className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-slate-100 border border-slate-700 text-xs font-semibold transition"
                title="Ripristina lo stato iniziale della simulazione e della topologia"
              >
                <RotateCcw className={`w-4 h-4 ${isResetting ? 'animate-spin' : ''}`} />
                <span>{isResetting ? 'Reset...' : 'Reset'}</span>
              </button>
            )}

            {/* Control 4: Aula Blind SOC / Account Status */}
            {isBlindTrainee ? (
              <div className="flex items-center gap-2 px-3 py-2 rounded-xl bg-amber-500/15 border border-amber-500/40 text-xs font-bold text-amber-200">
                <ShieldAlert className="w-4 h-4 text-amber-300 shrink-0" />
                <span>BLIND SOC</span>
                <button
                  type="button"
                  onClick={() => void leaveRoom()}
                  className="ml-1 px-2 py-0.5 rounded-lg bg-slate-900/90 hover:bg-red-500/25 text-xs font-semibold text-slate-100 border border-slate-700"
                >
                  Esci
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setShowClassroom(true)}
                className={`flex items-center gap-2 px-3 py-2 rounded-xl border text-xs font-semibold transition ${
                  isInRoom && classroom?.revealed
                    ? 'bg-emerald-500/20 border-emerald-500/45 text-emerald-200'
                    : isInRoom
                    ? 'bg-cyan-500/20 border-cyan-500/45 text-cyan-200'
                    : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-200'
                }`}
              >
                <GraduationCap className="w-4 h-4 text-cyan-400" />
                <span>
                  {isInRoom && classroom?.revealed
                    ? 'Debriefing'
                    : isInRoom
                    ? `Aula ${classroom?.room_code}`
                    : 'Aula / Account'}
                </span>
              </button>
            )}
          </div>
        </header>

        {/* First-Visit Compact Onboarding Banner (hidden for Blind SOC Trainees) */}
        {!welcomeDismissed && !isBlindTrainee && activeTab !== 'tutorial' && (
          <div className="px-5 lg:px-6 pt-3 shrink-0">
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-xl bg-gradient-to-r from-cyan-950/60 via-slate-900/90 to-indigo-950/40 border border-cyan-500/35 text-sm">
              <div className="flex items-center gap-2.5 text-slate-200">
                <Compass className="w-5 h-5 text-cyan-400 shrink-0" />
                <span>
                  <strong className="text-white">Prima volta su Enterprise Cyber Range?</strong>{' '}
                  Segui la guida rapida in 5 minuti tra Mappa Rete, Simulatore e Difesa SOC.
                </span>
              </div>
              <div className="flex items-center gap-2.5 shrink-0">
                <button
                  onClick={() => {
                    dismissWelcomeBanner();
                    setActiveTab('tutorial');
                  }}
                  className="px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs sm:text-sm transition"
                >
                  Apri Tutorial
                </button>
                <button
                  onClick={dismissWelcomeBanner}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs sm:text-sm transition"
                >
                  Nascondi
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Notifications */}
        {(toast || error) && (
          <div className="px-5 lg:px-6 pt-3 space-y-2 shrink-0">
            {toast && (
              <div className="flex items-center justify-between px-4 py-2.5 rounded-xl bg-cyan-500/15 border border-cyan-500/40 text-sm text-cyan-100">
                <span>{toast}</span>
                <button
                  onClick={() => setToast(null)}
                  className="text-cyan-300 hover:text-white font-bold ml-4"
                >
                  ✕
                </button>
              </div>
            )}
            {error && (
              <div className="flex items-center justify-between px-4 py-2.5 rounded-xl bg-red-500/15 border border-red-500/40 text-sm text-red-100">
                <span>{error}</span>
                <button
                  onClick={() => setError(null)}
                  className="text-red-300 hover:text-white font-bold ml-4"
                >
                  ✕
                </button>
              </div>
            )}
          </div>
        )}

        {/* Main Scrollable Viewport */}
        <main className="flex-1 overflow-auto p-5 lg:p-6">{children}</main>
      </div>

      <Suspense fallback={null}>
        {showClassroom && <ClassroomModal onClose={() => setShowClassroom(false)} />}
      </Suspense>
    </div>
  );
};
