import { useState } from 'react';
import { resetByokEngineStore } from './engine/dataByokEngine';
import { DataByokPage } from './pages/DataByokPage';
import { LabBriefModal } from './components/data-byok/LabBriefModal';
import { LabLeaseGuard } from '@c2pig/lab-shell';

export default function App() {
  const [showLabBrief, setShowLabBrief] = useState(false);

  const handleBack = () => {
    window.location.href =
      window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1'
        ? 'http://localhost:5173/'
        : 'https://0trust.dev/';
  };

  return (
    <>
      <LabLeaseGuard
        labSlug="data-byok"
        labTitle="Data Classification, Masking & BYOK Crypto-Shredding"
        onLeaseEnded={resetByokEngineStore}
        onOpenLabFlow={() => setShowLabBrief(true)}
      >
        <DataByokPage onBack={handleBack} onOpenLabFlow={() => setShowLabBrief(true)} />
      </LabLeaseGuard>

      <LabBriefModal open={showLabBrief} onClose={() => setShowLabBrief(false)} />
    </>
  );
}
