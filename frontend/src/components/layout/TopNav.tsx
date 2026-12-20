import { useEffect, useRef, useState } from 'react';
import { Link, NavLink, useLocation } from 'react-router-dom';
import {
  Compass,
  Orbit,
  Telescope,
  FolderGit2,
  ShieldAlert,
  FileBox,
  FileBarChart2,
  Scale,
  History,
  ChartNoAxesCombined,
  Settings,
  Moon,
  Sun,
  Search,
  Plus,
  Menu,
} from 'lucide-react';
import { useTheme } from './ThemeProvider';

const pages = [
  ['Observatory', '/', Compass],
  ['Overview', '/overview', Telescope],
  ['Projects', '/projects', FolderGit2],
  ['Security Journey', '/journey', History],
  ['Executive Intelligence', '/intelligence', ChartNoAxesCombined],
  ['Dependency Universe', '/dependencies', Orbit],
  ['Vulnerabilities', '/vulnerabilities', ShieldAlert],
  ['Licenses', '/licenses', Scale],
  ['SBOM', '/sbom', FileBox],
  ['Reports', '/reports', FileBarChart2],
  ['Settings', '/settings', Settings],
  ['New Scan', '/scan', Plus],
] as const;
export function TopNav() {
  const { theme, toggleTheme } = useTheme();
  const dialog = useRef<HTMLDialogElement>(null);
  const [term, setTerm] = useState('');
  const location = useLocation();
  function open() {
    setTerm('');
    dialog.current?.showModal();
  }
  useEffect(() => {
    if (dialog.current?.open) dialog.current.close();
    document.documentElement.scrollTop = 0;
  }, [location]);
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        open();
      }
    }
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, []);
  return (
    <>
      <header className="rail">
        <Link className="brand" to="/">
          <svg width="34" height="38" viewBox="0 0 36 40" fill="none" aria-hidden="true">
            <path d="M18 2 33 8V19Q33 30 18 38Q3 30 3 19V8Z" fill="currentColor" />
            <path d="M9 16 18 11 27 16 18 21 9 16 M9 22 18 27 27 22" stroke="var(--mark)" strokeWidth="2.4" />
          </svg>
          SupplyShield
        </Link>
        <button className="launch" onClick={open} aria-label="Open command palette">
          <Menu className="lg:hidden" size={18} />
          <Search size={16} className="hidden lg:block" />
          <span className="hidden lg:block">Navigate</span>
          <kbd className="hidden lg:block ml-auto">Ctrl K</kbd>
        </button>
        <nav aria-label="Primary navigation">
          {pages.slice(0, -1).map(([name, url, Icon], i) => (
            <div key={url}>
              {[0, 5, 9].includes(i) && (
                <div className="eyebrow">
                  {i === 0 ? 'Observatory' : i === 5 ? 'Investigate' : 'Workspace'}
                </div>
              )}
              <NavLink to={url}>
                <Icon size={17} />
                {name}
              </NavLink>
            </div>
          ))}
        </nav>
        <button className="theme" aria-label="Switch theme" onClick={toggleTheme}>
          {theme === 'light' ? <Moon size={17} /> : <Sun size={17} />}
          <span className="hidden lg:inline">{theme === 'light' ? 'Dark' : 'Light'} theme</span>
        </button>
        <Link className="action" to="/scan">
          <Plus size={17} />
          New Scan
        </Link>
      </header>
      <dialog
        ref={dialog}
        aria-label="Navigate"
        onClick={(e) => {
          if (e.target === e.currentTarget) dialog.current?.close();
        }}
      >
        <div className="p-4">
          <input
            autoFocus
            placeholder="Find a destination"
            aria-label="Find a destination"
            className="field w-full mb-2"
            value={term}
            onChange={(e) => setTerm(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') dialog.current?.querySelector('a')?.click();
            }}
          />
          {pages
            .filter(([name]) => name.toLowerCase().includes(term.toLowerCase()))
            .map(([name, url, Icon]) => (
              <Link key={url} to={url}>
                <Icon size={16} />
                {name}
              </Link>
            ))}
          <button className="text-primary p-2" onClick={() => dialog.current?.close()}>
            Close · Esc
          </button>
        </div>
      </dialog>
    </>
  );
}
