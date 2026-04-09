import { Routes, Route } from 'react-router-dom';
import SideNav from './components/SideNav.jsx';
import Overview from './pages/Overview.jsx';
import ScanRuns from './pages/ScanRuns.jsx';
import ScanDetail from './pages/ScanDetail.jsx';
import AllFindings from './pages/AllFindings.jsx';
import RunScan from './pages/RunScan.jsx';

export default function App() {
  return (
    <div className="app-shell">
      <SideNav />
      <main className="main-content">
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/scans" element={<ScanRuns />} />
          <Route path="/scans/:runId" element={<ScanDetail />} />
          <Route path="/findings" element={<AllFindings />} />
          <Route path="/run" element={<RunScan />} />
        </Routes>
      </main>
    </div>
  );
}
