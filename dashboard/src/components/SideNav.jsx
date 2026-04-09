import { NavLink } from 'react-router-dom';

const navLinks = [
  { to: '/',         label: 'Overview',     icon: '⬡' },
  { to: '/scans',    label: 'Scan Runs',    icon: '⊞' },
  { to: '/findings', label: 'All Findings', icon: '◈' },
];

export default function SideNav() {
  return (
    <nav className="sidenav">
      <div className="sidenav-logo">
        <h1>WanAware</h1>
        <span>Security Dashboard</span>
      </div>
      <div className="sidenav-section">Navigation</div>
      {navLinks.map(({ to, label, icon }) => (
        <NavLink
          key={to}
          to={to}
          end={to === '/'}
          className={({ isActive }) => `sidenav-link${isActive ? ' active' : ''}`}
        >
          <span className="sidenav-icon">{icon}</span>
          {label}
        </NavLink>
      ))}
      <div className="sidenav-section" style={{ marginTop: 'auto', paddingTop: 16 }}>Actions</div>
      <NavLink
        to="/run"
        className={({ isActive }) => `sidenav-link sidenav-link-run${isActive ? ' active' : ''}`}
      >
        <span className="sidenav-icon">▶</span>
        Run Scan
      </NavLink>
    </nav>
  );
}
