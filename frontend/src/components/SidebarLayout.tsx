import React from 'react';
import {
  Activity,
  BarChart3,
  BookOpen,
  Cloud,
  Crosshair,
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
  Wifi,
  WifiOff,
} from 'lucide-react';
import { api } from '../api/client';
import { useCyberStore } from '../store/useCyberStore';
import type { ActiveTab } from '../types/cyber';

const NAV_ITEMS: { id: ActiveTab; label: string; sub: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'dashboard', label: 'Dashboard', sub: 'Panoramica Live', icon: LayoutDashboard },
  { id: 'network-lab', label: 'Enterprise Network Lab', sub: 'Editor Topologia L2/L3', icon: Network },
  { id: 'simulator', label: 'Cyber Attack Simulator', sub: '89 Attacchi & Chain', icon: Crosshair },
  { id: 'soc', label: 'SOC & Defense Center', sub: 'SIEM, SOAR & A/B', icon: ShieldAlert },
  { id: 'academy', label: 'Cybersecurity Academy', sub: '14 Moduli, Drill & Quiz', icon: BookOpen },
  { id: 'risk', label: 'Risk & Impact Analysis', sub: 'RTO, Costi & Monte Carlo', icon: BarChart3 },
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
  } = useCyberStore();

  const openAlerts = dashboard?.open_alerts_count ?? 0;
  const compromised = dashboard?.compromised_devices ?? 0;

  const handleQuickReset = async () => {
    try {
      const st = await api.resetSimulation();
      applySimState(st);
      setToast('Simulazione ripristinata allo stato iniziale pulito');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore reset');
    }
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
            {NAV_ITEMS.map((item) => {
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
                </button>
              );
            })}
          </nav>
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

            {(simState?.pending_steps ?? 0) > 0 && (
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

            <button
              onClick={handleQuickReset}
              className="flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-medium"
              title="Ripristina lo stato iniziale della topologia"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Reset</span>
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
    </div>
  );
};
