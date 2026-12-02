import React, { useEffect } from 'react';
import { SidebarLayout } from './components/SidebarLayout';
import { AcademyView } from './features/academy/AcademyView';
import { AuthPage } from './features/auth/AuthPage';
import { DashboardView } from './features/dashboard/DashboardView';
import { NetworkLabView } from './features/network-lab/NetworkLabView';
import { RiskAnalysisView } from './features/risk/RiskAnalysisView';
import { SimulatorView } from './features/simulator/SimulatorView';
import { SocDefenseView } from './features/soc/SocDefenseView';
import { useCyberStore } from './store/useCyberStore';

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
        <>
          {activeTab === 'dashboard' && <DashboardView />}
          {activeTab === 'network-lab' && <NetworkLabView />}
          {activeTab === 'simulator' && <SimulatorView />}
          {activeTab === 'soc' && <SocDefenseView />}
          {activeTab === 'academy' && <AcademyView />}
          {activeTab === 'risk' && <RiskAnalysisView />}
        </>
      )}
    </SidebarLayout>
  );
}

export default App;
