import { Routes, Route, NavLink, useLocation } from 'react-router-dom';
import Dashboard   from './pages/Dashboard';
import LaunchScan  from './pages/LaunchScan';
import RunDetail   from './pages/RunDetail';
import Results     from './pages/Results';
import Templates   from './pages/Templates';
import Chatbot     from './pages/Chatbot';

const NAV = [
  { to: '/',          label: 'Dashboard',    icon: '⬡' },
  { to: '/launch',    label: 'Launch Scan',  icon: '▶' },
  { to: '/results',   label: 'Results',      icon: '◈' },
  { to: '/templates', label: 'Templates',    icon: '⊞' },
  { to: '/chat',      label: 'Intelligence', icon: '✦' },
];

export default function App() {
  const location = useLocation();

  return (
    <div className="flex h-screen overflow-hidden">
      {/* ── Sidebar ── */}
      <aside className="w-56 flex-shrink-0 bg-wa-surface border-r border-wa-border flex flex-col py-6 overflow-y-auto">
        <div className="px-5 pb-6 border-b border-wa-border mb-3">
          <div className="text-base font-bold text-white">WanAware</div>
          <div className="text-xs text-wa-muted mt-0.5 font-mono">Scanner Control</div>
        </div>

        <div className="px-3 flex flex-col gap-0.5">
          {NAV.map(({ to, label, icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) =>
                `flex items-center gap-2.5 px-3 py-2 rounded-md text-sm transition-colors
                 ${isActive
                   ? 'bg-wa-surface2 text-wa-accent border-l-2 border-wa-accent pl-[10px]'
                   : 'text-wa-muted hover:text-white hover:bg-wa-surface2'}`
              }
            >
              <span className="text-base w-4 text-center">{icon}</span>
              {label}
            </NavLink>
          ))}
        </div>

        <div className="mt-auto px-5 pt-6 border-t border-wa-border text-xs text-wa-muted">
          <div>nuclei-profiles/</div>
          <div className="mt-0.5 opacity-60">scanner-ui v1.0</div>
        </div>
      </aside>

      {/* ── Main ── */}
      <main className="flex-1 overflow-y-auto bg-wa-bg p-8">
        {/* Breadcrumb for run detail */}
        {location.pathname.startsWith('/runs/') && (
          <div className="mb-4 text-xs text-wa-muted">
            <NavLink to="/" className="hover:text-white">Dashboard</NavLink>
            <span className="mx-2">›</span>
            <span className="text-white">Run Detail</span>
          </div>
        )}

        <Routes>
          <Route path="/"             element={<Dashboard />} />
          <Route path="/launch"       element={<LaunchScan />} />
          <Route path="/runs/:id"     element={<RunDetail />} />
          <Route path="/results"      element={<Results />} />
          <Route path="/templates"    element={<Templates />} />
          <Route path="/chat"         element={<Chatbot />} />
        </Routes>
      </main>
    </div>
  );
}
