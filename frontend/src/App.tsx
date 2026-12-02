import React, { useEffect } from 'react';
import { SidebarLayout } from './components/SidebarLayout';
import { AcademyView } from './features/academy/AcademyView';
import { DashboardView } from './features/dashboard/DashboardView';
import { NetworkLabView } from './features/network-lab/NetworkLabView';
import { RiskAnalysisView } from './features/risk/RiskAnalysisView';
import { SimulatorView } from './features/simulator/SimulatorView';
import { SocDefenseView } from './features/soc/SocDefenseView';
import { useCyberStore } from './store/useCyberStore';

export function App() {
  const { activeTab, init, loading } = useCyberStore();

  useEffect(() => {
    init();
  }, [init]);

  return (
    <SidebarLayout>
      {loading && !useCyberStore.getState().simState ? (
        <div className="flex items-center justify-center h-full text-sm text-cyan-400 font-mono">
          Inizializzazione Enterprise Cyber Range & Simulation Engine...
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
