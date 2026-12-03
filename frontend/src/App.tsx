import React, { Suspense, lazy, useEffect } from 'react';
import { SidebarLayout } from './components/SidebarLayout';
import { AuthPage } from './features/auth/AuthPage';
import { useCyberStore } from './store/useCyberStore';

const DashboardView = lazy(() =>
  import('./features/dashboard/DashboardView').then((m) => ({ default: m.DashboardView }))
);
const NetworkLabView = lazy(() =>
  import('./features/network-lab/NetworkLabView').then((m) => ({ default: m.NetworkLabView }))
);
const SimulatorView = lazy(() =>
  import('./features/simulator/SimulatorView').then((m) => ({ default: m.SimulatorView }))
);
const SocDefenseView = lazy(() =>
  import('./features/soc/SocDefenseView').then((m) => ({ default: m.SocDefenseView }))
);
const AcademyView = lazy(() =>
  import('./features/academy/AcademyView').then((m) => ({ default: m.AcademyView }))
);
const RiskAnalysisView = lazy(() =>
  import('./features/risk/RiskAnalysisView').then((m) => ({ default: m.RiskAnalysisView }))
);
const TutorialView = lazy(() =>
  import('./features/tutorial/TutorialView').then((m) => ({ default: m.TutorialView }))
);

const ViewLoader: React.FC = () => (
  <div className="flex flex-col items-center justify-center h-full min-h-[240px] gap-3 text-sm text-cyan-400 font-mono bg-[#060b14]">
    <div className="w-7 h-7 rounded-full border-2 border-cyan-500/30 border-t-cyan-400 animate-spin" />
    <span>Caricamento modulo Enterprise Cyber Range...</span>
  </div>
);

export function App() {
  const { activeTab, init, loading, authChecked, user, guestMode, simState } = useCyberStore();

  useEffect(() => {
    init();
  }, [init]);

  if (!authChecked) {
    return (
      <div className="flex items-center justify-center h-screen w-screen bg-[#060b14] text-sm text-cyan-400 font-mono">
        Inizializzazione Enterprise Cyber Range & Cloud Sync...
      </div>
    );
  }

  if (!user && !guestMode) {
    return <AuthPage />;
  }

  return (
    <SidebarLayout>
      {loading && !simState ? (
        <div className="flex items-center justify-center h-full text-sm text-cyan-400 font-mono">
          Sincronizzazione Topologia & Simulation Engine...
        </div>
      ) : (
        <Suspense fallback={<ViewLoader />}>
          {activeTab === 'dashboard' && <DashboardView />}
          {activeTab === 'network-lab' && <NetworkLabView />}
          {activeTab === 'simulator' && <SimulatorView />}
          {activeTab === 'soc' && <SocDefenseView />}
          {activeTab === 'academy' && <AcademyView />}
          {activeTab === 'risk' && <RiskAnalysisView />}
          {activeTab === 'tutorial' && <TutorialView />}
        </Suspense>
      )}
    </SidebarLayout>
  );
}

export default App;
