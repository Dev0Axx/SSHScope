import { BrowserRouter, Navigate, NavLink, Route, Routes } from "react-router-dom";
import { Database, KeyRound, LayoutDashboard, LogOut, Moon, Network, PanelsTopLeft, Settings2, Sun, Terminal, Waypoints } from "lucide-react";
import { useHealth } from "./health";
import type { Health } from "./health";
import { Button } from "./components/ui/button";
import { DiscoveryProvider } from "./discovery";
import { Hosts } from "./hosts";
import { Keys } from "./keys";
import { Overview } from "./overview";
import { languages, themes, PreferencesProvider, usePreferences } from "./preferences";
import { Settings } from "./settings";
import { Sources } from "./sources";
import { SessionProvider, useSession } from "./session";

const pages = [
  { path: "/", label: "overview", icon: LayoutDashboard },
  { path: "/keys", label: "keys", icon: KeyRound },
  { path: "/hosts", label: "hosts", icon: Network },
  { path: "/tunnels", label: "tunnels", icon: Waypoints },
  { path: "/sources", label: "sources", icon: Database },
  { path: "/settings", label: "settings", icon: Settings2 },
] as const;

const themeIcons = { light: Sun, medium: PanelsTopLeft, dark: Moon };

function Header() {
  const { prefs, language, busy, change, text } = usePreferences();
  const { phase, logout } = useSession();
  const locked = phase !== "ready" || busy;
  return <header className="app-header">
    <NavLink className="brand" to="/">
      <span className="brand-icon"><Terminal size={19} strokeWidth={2} aria-hidden="true" /></span>
      <span>{text.brand}</span>
    </NavLink>
    <div className="header-controls">
      <div className="segment" role="group" aria-label={text.language}>
        {languages.map((option) => <button type="button" key={option} className="header-choice"
          aria-label={text[option === "ru" ? "russian" : "english"]} aria-pressed={language === option}
          disabled={locked} onClick={() => { if (option !== prefs.language) change({ language: option }); }}>
          {option.toUpperCase()}
        </button>)}
      </div>
      <div className="segment" role="group" aria-label={text.theme}>
        {themes.map((name) => {
          const Icon = themeIcons[name];
          return <button type="button" key={name} className="header-choice"
            aria-label={text[name]} aria-pressed={prefs.theme === name} title={text[name]}
            disabled={locked} onClick={() => { if (name !== prefs.theme) change({ theme: name }); }}>
            <Icon aria-hidden="true" />
          </button>;
        })}
      </div>
      {phase === "ready" && <Button variant="ghost" size="icon" onClick={logout} aria-label={text.signOut} title={text.signOut}>
        <LogOut aria-hidden="true" />
      </Button>}
    </div>
  </header>;
}

function Footer({ status, version }: Health) {
  const { text } = usePreferences();
  return <footer className="app-footer" role="status">
    <span className="flex items-center gap-2"><span className={`service-dot ${status}`} />{text[status]}</span>
    {version && <span>{text.version} {version}</span>}
  </footer>;
}

function Layout() {
  const { text, notice: preferenceNotice } = usePreferences();
  const { phase, notice } = useSession();
  const health = useHealth();
  return <div className="app-shell">
    <a className="skip-link" href="#content">{text.skip}</a>
    <Header />
    <aside className="sidebar">
      <nav aria-label={text.navigation}>
        {pages.map(({ path, label, icon: Icon }) => <NavLink end key={path} to={path} className="nav-item">
          <Icon size={17} aria-hidden="true" /><span>{text[label]}</span>
        </NavLink>)}
      </nav>
    </aside>
    <main className="app-main" id="content" tabIndex={-1}>
      <div className="main-inner">
        {phase === "checking" && <div className="notice panel" role="status">{text.authLoading}</div>}
        {phase === "signedOut" && <div className="notice panel" role="status">
          <Terminal size={19} aria-hidden="true" />
          <div><strong>{text.signInTitle}</strong><p>{text[notice ?? "signInHelp"]}</p>
          {notice && notice !== "expired" && <p>{text.signInHelp}</p>}</div>
        </div>}
        {phase === "ready" && preferenceNotice && <div className="notice warning" role="status">{text[preferenceNotice]}</div>}
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/keys" element={<Keys />} />
          <Route path="/hosts" element={<Hosts />} />
          <Route path="/sources" element={<Sources />} />
          <Route path="/settings" element={<Settings health={health} />} />
          {pages.filter(({ path }) => path === "/tunnels").map(({ path, label }) => <Route key={path} path={path} element={
            <header className="page-header"><div><h1>{text[label]}</h1><p>{text.tunnelsUnavailable}</p></div></header>
          } />)}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </div>
    </main>
    <Footer {...health} />
  </div>;
}

function AuthorizedLayout() {
  const { phase } = useSession();
  return phase === "ready" ? <DiscoveryProvider><Layout /></DiscoveryProvider> : <Layout />;
}

export function App({ consumeLaunch }: { consumeLaunch: () => string | null }) {
  return <BrowserRouter><SessionProvider consumeLaunch={consumeLaunch}><PreferencesProvider><AuthorizedLayout /></PreferencesProvider></SessionProvider></BrowserRouter>;
}
