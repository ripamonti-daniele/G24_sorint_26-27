import React, { lazy, Suspense, useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  BookOpen,
  Cloud,
  Compass,
  Crosshair,
  Eye,
  GraduationCap,
  HelpCircle,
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

const NAV_ITEMS: { id: ActiveTab; label: string; sub: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'dashboard', label: 'Dashboard', sub: 'Panoramica Live', icon: LayoutDashboard },
  { id: 'network-lab', label: 'Enterprise Network Lab', sub: 'Editor Topologia L2/L3', icon: Network },
  { id: 'simulator', label: 'Cyber Attack Simulator', sub: '89 Attacchi & Chain', icon: Crosshair },
  { id: 'soc', label: 'SOC & Defense Center', sub: 'SIEM, SOAR & A/B', icon: ShieldAlert },
  { id: 'academy', label: 'Cybersecurity Academy', sub: '14 Moduli, Drill & Quiz', icon: BookOpen },
  { id: 'risk', label: 'Risk & Impact Analysis', sub: 'RTO, Costi & Monte Carlo', icon: BarChart3 },
  { id: 'tutorial', label: 'Guida & Tutorial', sub: 'Primi 5 Min & Missioni', icon: Compass },
];

export const SidebarLayout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const {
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
  const [welcomeDismissed, setWelcomeDismissed] = useState<boolean>(() => {
    try {
      return localStorage.getItem('ecr_onboarding_dismissed') === 'true';
    } catch {
      return false;
    }
  });
  const [tutorialDoneCount, setTutorialDoneCount] = useState<number>(() => {
    try {
      const raw = localStorage.getItem('ecr_tutorial_progress_v1');
      if (!raw) return 0;
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed.length : 0;
    } catch {
      return 0;
    }
  });

  useEffect(() => {
    const onProgress = (ev: Event) => {
      const detail = (ev as CustomEvent<number>).detail;
      if (typeof detail === 'number') {
        setTutorialDoneCount(detail);
      }
    };
    window.addEventListener('ecr-tutorial-progress', onProgress);
    return () => window.removeEventListener('ecr-tutorial-progress', onProgress);
  }, []);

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

  const handleQuickReset = async () => {
    await resetSimulation();
  };

  const handleQuickStep = async () => {
    try {
      const st = await api.stepSimulation();
      applySimState(st);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore step');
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
      setError(e instanceof Error ? e.message : 'Errore controllo riproduzione');
    }
  };

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#060b14] text-slate-100">
      {/* Sidebar */}
      <aside className="w-64 shrink-0 border-r border-slate-800/80 bg-[#080f1c] flex flex-col justify-between">
        <div>
          {/* Brand Header */}
          <div className="px-4 py-4 border-b border-slate-800/80">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500/25 to-blue-600/30 border border-cyan-500/40 flex items-center justify-center">
                <Shield className="w-5 h-5 text-cyan-400" />
              </div>
              <div>
                <div className="text-sm font-bold tracking-wide text-white leading-tight">
                  ENTERPRISE CYBER RANGE
                </div>
                <div className="text-[11px] font-mono text-cyan-400/90">
                  SORINT.lab MSP Simulator
                </div>
              </div>
            </div>
            <div className="mt-2.5 px-2 py-1 rounded bg-slate-900/90 border border-slate-800 text-[10px] text-slate-400">
              Ambiente Lab Sintetico • Zero Payload Reali
            </div>
          </div>

          {/* Navigation */}
          <nav className="p-2.5 space-y-1">
            {visibleNavItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setActiveTab(item.id)}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-left transition-all border ${
                    isActive
                      ? 'bg-cyan-500/10 border-cyan-500/40 text-white shadow-sm shadow-cyan-950/40'
                      : 'border-transparent text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
                  }`}
                >
                  <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-cyan-400' : 'text-slate-400'}`} />
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-semibold truncate">{item.label}</div>
                    <div className="text-[10px] text-slate-500 truncate">{item.sub}</div>
                  </div>
                  {item.id === 'soc' && openAlerts > 0 && (
                    <span className="px-1.5 py-0.5 text-[10px] font-bold rounded-full bg-red-500/20 text-red-400 border border-red-500/40">
                      {openAlerts}
                    </span>
                  )}
                  {item.id === 'tutorial' && !isBlindTrainee && (
                    <span className="px-1.5 py-0.5 text-[10px] font-mono font-bold rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/35">
                      {tutorialDoneCount}/6
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Blind SOC Classroom Trigger */}
          <div className="px-2.5 pb-2">
            <button
              onClick={() => setShowClassroom(true)}
              className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg border text-left transition ${
                isBlindTrainee
                  ? 'bg-amber-500/15 border-amber-500/40 text-amber-200 hover:bg-amber-500/20'
                  : isInRoom
                  ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200 hover:bg-cyan-500/20'
                  : 'bg-slate-900/90 border-slate-800 text-slate-300 hover:border-slate-700 hover:text-white'
              }`}
            >
              <div className="flex items-center gap-2 min-w-0">
                <GraduationCap className="w-4 h-4 shrink-0 text-cyan-400" />
                <div className="min-w-0">
                  <div className="text-[11px] font-semibold truncate">
                    {isInRoom ? `Aula ${classroom?.room_code}` : 'Modalità Aula (Blind SOC)'}
                  </div>
                  <div className="text-[9px] text-slate-400 truncate">
                    {isBlindTrainee
                      ? 'Trainee • Vista Difensiva Blind'
                      : isInstructor
                      ? `Instructor • ${classroom?.trainees?.length ?? 0} trainee`
                      : classroom?.revealed
                      ? 'Debriefing Sbloccato'
                      : 'Crea / Entra in stanza condivisa'}
                  </div>
                </div>
              </div>
              <Users className="w-3.5 h-3.5 shrink-0 opacity-75" />
            </button>
          </div>
        </div>

        {/* Bottom Live Posture Mini Summary */}
        <div className="p-3 border-t border-slate-800/80 space-y-2.5 bg-[#070c17]">
          <div className="flex items-center justify-between text-[11px]">
            <span className="text-slate-400">Posture Difensiva</span>
            <span className="font-mono font-semibold text-cyan-400">
              {dashboard?.defense_posture_pct ?? 0}%
            </span>
          </div>
          <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all duration-300"
              style={{ width: `${dashboard?.defense_posture_pct ?? 0}%` }}
            />
          </div>
          <div className="grid grid-cols-2 gap-1.5 text-[10px]">
            <div className="px-2 py-1 rounded bg-slate-900/90 border border-slate-800">
              <div className="text-slate-500">Difese Attive</div>
              <div className="font-mono font-bold text-emerald-400">
                {dashboard?.enabled_defenses ?? 0}/{dashboard?.total_defenses ?? 16}
              </div>
            </div>
            <div className="px-2 py-1 rounded bg-slate-900/90 border border-slate-800">
              <div className="text-slate-500">Compromessi</div>
              <div className={`font-mono font-bold ${compromised > 0 ? 'text-red-400' : 'text-slate-300'}`}>
                {compromised} nodi
              </div>
            </div>
          </div>

          {/* Account & Cloud Sync Footer */}
          <div className="pt-2 border-t border-slate-800/80 space-y-2">
            {user ? (
              <>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <div className="w-7 h-7 rounded-lg bg-cyan-500/20 border border-cyan-500/40 flex items-center justify-center shrink-0">
                      <User className="w-3.5 h-3.5 text-cyan-300" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-[11px] font-bold text-white truncate">{user.full_name}</div>
                      <div className="text-[9px] text-slate-400 truncate">{user.role}</div>
                    </div>
                  </div>
                  <button
                    onClick={logoutUser}
                    title="Disconnetti"
                    className="p-1.5 rounded bg-slate-900 hover:bg-red-500/20 border border-slate-800 hover:border-red-500/40 text-slate-400 hover:text-red-300"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                  </button>
                </div>
                <button
                  onClick={() => syncNow(false)}
                  disabled={syncing}
                  className="w-full py-1.5 px-2 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 text-[10px] font-semibold text-cyan-300 flex items-center justify-center gap-1.5"
                >
                  {syncing ? (
                    <RefreshCw className="w-3 h-3 animate-spin" />
                  ) : (
                    <Cloud className="w-3 h-3" />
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
                className="w-full py-2 px-2.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-[11px] font-semibold text-cyan-300 flex items-center justify-center gap-1.5"
              >
                <LogIn className="w-3.5 h-3.5" /> Accedi / Crea Account
              </button>
            )}
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Top Telemetry Bar */}
        <header className="h-14 shrink-0 border-b border-slate-800/80 bg-[#09101f] px-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="flex items-center gap-2 px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 text-xs">
              <Activity className="w-3.5 h-3.5 text-cyan-400" />
              <span className="text-slate-400 hidden sm:inline">Topologia:</span>
              <span className="font-semibold text-slate-200 truncate max-w-[230px]">
                {simState?.topology.name || 'Caricamento...'}
              </span>
            </div>

            {!isBlindTrainee && (
              <div className="hidden md:flex items-center gap-1 bg-slate-900/90 p-0.5 rounded-md border border-slate-800">
                <button
                  onClick={() => loadPreset('default')}
                  className={`px-2 py-1 rounded text-[11px] font-medium transition ${
                    simState?.topology.id === 'sorint-msp-default'
                      ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                  title="Carica topologia iniziale Lab Baseline (difese minime)"
                >
                  Lab Baseline
                </button>
                <button
                  onClick={() => loadPreset('protected')}
                  className={`px-2 py-1 rounded text-[11px] font-medium transition ${
                    simState?.topology.id === 'sorint-msp-protected'
                      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                  title="Carica topologia Hardened MSP (tutte le 16 difese attive)"
                >
                  Hardened MSP
                </button>
              </div>
            )}

            {isBlindTrainee && (
              <div className="flex items-center gap-2 px-2.5 py-1 rounded-md bg-amber-500/15 border border-amber-500/40 text-[11px] font-bold text-amber-300">
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>BLIND SOC — TRAINEE MODE</span>
                <button
                  onClick={() => void leaveRoom()}
                  className="ml-1 px-1.5 py-0.5 rounded bg-slate-900/80 hover:bg-red-500/20 text-[10px] font-semibold text-slate-200 border border-slate-700"
                  title="Esci dalla stanza e torna al tuo lab"
                >
                  Esci
                </button>
              </div>
            )}

            {isInstructor && !classroom?.revealed && (
              <button
                onClick={() => void revealRoom()}
                className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-[11px] font-semibold text-emerald-300"
                title="Concludi blind mode e mostra pagella & incident report"
              >
                <Eye className="w-3.5 h-3.5" />
                <span>Reveal Debriefing ({classroom?.room_code})</span>
              </button>
            )}

            {isInRoom && classroom?.revealed && (
              <button
                onClick={() => setActiveTab('soc')}
                className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-emerald-500/15 border border-emerald-500/40 text-[11px] font-bold text-emerald-300"
              >
                <Eye className="w-3.5 h-3.5" />
                <span>DEBRIEFING PRONTO</span>
              </button>
            )}
          </div>

          {/* Right Live Simulation Controls & WS Status */}
          <div className="flex items-center gap-2.5">
            <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 text-xs font-mono">
              <span className="text-slate-400">TICK</span>
              <span className="text-cyan-400 font-bold">{simState?.tick ?? 0}</span>
              <span className="text-slate-700">|</span>
              <span
                className={`uppercase font-semibold ${
                  simState?.status === 'running'
                    ? 'text-amber-400'
                    : simState?.status === 'completed'
                    ? 'text-emerald-400'
                    : 'text-slate-300'
                }`}
              >
                {simState?.status || 'idle'}
              </span>
            </div>

            {!isBlindTrainee && (simState?.pending_steps ?? 0) > 0 && (
              <div className="flex items-center gap-1">
                <button
                  onClick={handlePlayPause}
                  className="p-1.5 rounded bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30"
                  title={simState?.status === 'running' ? 'Pausa' : 'Riprendi Play'}
                >
                  {simState?.status === 'running' ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                </button>
                <button
                  onClick={handleQuickStep}
                  className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                  title="Esegui 1 Tick"
                >
                  <StepForward className="w-3.5 h-3.5" />
                </button>
              </div>
            )}

            {!isBlindTrainee && (
              <button
                onClick={handleQuickReset}
                disabled={isResetting}
                className="flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-slate-200 border border-slate-700 text-xs font-medium"
                title="Ripristina lo stato iniziale della topologia"
              >
                <RotateCcw className={`w-3.5 h-3.5 ${isResetting ? 'animate-spin' : ''}`} />
                <span className="hidden sm:inline">{isResetting ? 'Reset...' : 'Reset'}</span>
              </button>
            )}

            <button
              onClick={() => setActiveTab('tutorial')}
              className={`flex items-center gap-1 px-2 py-1 rounded text-xs font-medium border transition ${
                activeTab === 'tutorial'
                  ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
                  : 'bg-slate-900 hover:bg-slate-800 text-slate-300 border-slate-700'
              }`}
              title="Apri Guida & Tutorial Interattivo"
            >
              <HelpCircle className="w-3.5 h-3.5 text-cyan-400" />
              <span className="hidden sm:inline">Guida</span>
            </button>

            <div
              className={`flex items-center gap-1.5 px-2 py-1 rounded text-[11px] font-mono border ${
                wsConnected
                  ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                  : 'bg-red-500/10 text-red-400 border-red-500/30'
              }`}
            >
              {wsConnected ? <Wifi className="w-3 h-3" /> : <WifiOff className="w-3 h-3" />}
              <span>{wsConnected ? 'WS LIVE' : 'OFFLINE'}</span>
            </div>
          </div>
        </header>

        {/* First-Visit Compact Onboarding Banner (never shown to Blind SOC Trainees) */}
        {!welcomeDismissed && !isBlindTrainee && activeTab !== 'tutorial' && (
          <div className="px-4 pt-2 shrink-0">
            <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 rounded-lg bg-gradient-to-r from-cyan-950/60 via-slate-900/90 to-indigo-950/40 border border-cyan-500/35 text-xs">
              <div className="flex items-center gap-2 text-slate-200">
                <Compass className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>
                  <strong className="text-white">Prima volta su Enterprise Cyber Range?</strong> Segui il percorso interattivo in 5 minuti tra Rete MSP, Attacchi e SOC Console.
                </span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  onClick={() => {
                    dismissWelcomeBanner();
                    setActiveTab('tutorial');
                  }}
                  className="px-2.5 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-[11px]"
                >
                  Apri Tutorial (5 min)
                </button>
                <button
                  onClick={dismissWelcomeBanner}
                  className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-[11px]"
                >
                  Nascondi
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Notifications */}
        {(toast || error) && (
          <div className="px-4 pt-2 space-y-1.5 shrink-0">
            {toast && (
              <div className="flex items-center justify-between px-3 py-2 rounded-lg bg-cyan-500/15 border border-cyan-500/40 text-xs text-cyan-200">
                <span>{toast}</span>
                <button onClick={() => setToast(null)} className="text-cyan-400 hover:text-white font-bold ml-4">
                  ✕
                </button>
              </div>
            )}
            {error && (
              <div className="flex items-center justify-between px-3 py-2 rounded-lg bg-red-500/15 border border-red-500/40 text-xs text-red-200">
                <span>{error}</span>
                <button onClick={() => setError(null)} className="text-red-400 hover:text-white font-bold ml-4">
                  ✕
                </button>
              </div>
            )}
          </div>
        )}

        {/* Main Scrollable Viewport */}
        <main className="flex-1 overflow-auto p-4">{children}</main>
      </div>
      <Suspense fallback={null}>
        {showClassroom && <ClassroomModal onClose={() => setShowClassroom(false)} />}
      </Suspense>
    </div>
  );
};
