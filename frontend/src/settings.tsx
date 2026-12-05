import { Check, Globe2, Info, LogOut, Palette, ShieldCheck } from "lucide-react";
import type { Theme } from "./api";
import { Button } from "./components/ui/button";
import type { Health } from "./health";
import { languages, themes, usePreferences } from "./preferences";
import { useSession } from "./session";

// Schematic previews mirror the CSS palette tokens (canvas, shell, panel,
// line, accent) so each theme is recognizable before it is selected.
const themePreviews: Record<Theme, { canvas: string; shell: string; panel: string; line: string; accent: string }> = {
  light: { canvas: "#f4f5f7", shell: "#fbfbfc", panel: "#ffffff", line: "#d9dfe7", accent: "#30539c" },
  medium: { canvas: "#303238", shell: "#27292e", panel: "#292b31", line: "#41444e", accent: "#b6caff" },
  dark: { canvas: "#101114", shell: "#16171b", panel: "#18191d", line: "#30323d", accent: "#adbeff" },
  nord: { canvas: "#2e3440", shell: "#252b36", panel: "#3b4252", line: "#4c566a", accent: "#88c0d0" },
  sand: { canvas: "#f2ede4", shell: "#e9e1d3", panel: "#faf6ee", line: "#d9cdbb", accent: "#a68b60" },
};

function ThemePreview({ theme }: { theme: Theme }) {
  const c = themePreviews[theme];
  return <svg className="theme-preview" viewBox="0 0 64 40" aria-hidden="true" focusable="false">
    <rect width="64" height="40" fill={c.canvas} />
    <rect width="64" height="8" fill={c.shell} />
    <rect y="8" width="64" height="1" fill={c.line} />
    <rect width="16" height="31" y="9" fill={c.shell} />
    <rect x="16" y="9" width="1" height="31" fill={c.line} />
    <rect x="3" y="12" width="10" height="4" rx="1.5" fill={c.accent} />
    <rect x="3" y="19.5" width="7" height="2" rx="1" fill={c.line} />
    <rect x="3" y="24" width="7" height="2" rx="1" fill={c.line} />
    <rect x="19.5" y="12" width="20" height="22" rx="2" fill={c.panel} stroke={c.line} />
    <rect x="22" y="15" width="9" height="3.5" rx="1" fill={c.accent} />
    <rect x="22" y="21.5" width="15" height="2" rx="1" fill={c.line} />
    <rect x="22" y="26" width="11" height="2" rx="1" fill={c.line} />
    <rect x="42.5" y="12" width="19" height="22" rx="2" fill={c.panel} stroke={c.line} />
    <rect x="45" y="15" width="12" height="2" rx="1" fill={c.line} />
    <rect x="45" y="19.5" width="14" height="2" rx="1" fill={c.line} />
    <circle cx="47" cy="27" r="2" fill={c.accent} />
    <rect x="51" y="26" width="8" height="2" rx="1" fill={c.line} />
  </svg>;
}

export function Settings({ health }: { health: Health }) {
  const { prefs, language, busy, change, text } = usePreferences();
  const { phase, logout } = useSession();
  const disabled = phase !== "ready" || busy;

  return <>
    <header className="page-header"><div><h1>{text.settings}</h1><p>{text.settingsIntro}</p></div></header>

    <div className="settings-grid">
      <section className="panel" aria-labelledby="appearance-heading" aria-busy={busy && phase === "ready"}>
        <div className="panel-heading with-icon">
          <Palette size={17} aria-hidden="true" /><h2 id="appearance-heading">{text.appearance}</h2>
        </div>
        <div className="settings-row settings-theme-row">
          <div className="settings-label"><Palette size={15} aria-hidden="true" /><span>{text.theme}</span></div>
          <div className="theme-grid" role="group" aria-label={text.theme}>
            {themes.map((theme) => <button type="button" key={theme} className="theme-card"
              aria-pressed={prefs.theme === theme} disabled={disabled}
              onClick={() => { if (prefs.theme !== theme) change({ theme }); }}>
              {prefs.theme === theme && <span className="theme-check" aria-hidden="true"><Check size={10} strokeWidth={3} /></span>}
              <ThemePreview theme={theme} />
              <span>{text[theme]}</span>
            </button>)}
          </div>
        </div>
        <div className="settings-row">
          <div className="settings-label"><Globe2 size={15} aria-hidden="true" /><span>{text.language}</span></div>
          <div className="settings-options" role="group" aria-label={text.language}>
            {languages.map((option) => <Button key={option} size="compact" variant="outline"
              aria-pressed={language === option} disabled={disabled}
              onClick={() => { if (prefs.language !== option) change({ language: option }); }}>
              {text[option === "ru" ? "nativeRussian" : "nativeEnglish"]}
            </Button>)}
          </div>
        </div>
        {busy && phase === "ready" && <p className="settings-progress muted" role="status">{text.preferencesBusy}</p>}
      </section>

      <section className="panel" aria-labelledby="application-heading">
        <div className="panel-heading with-icon">
          <Info size={17} aria-hidden="true" /><h2 id="application-heading">{text.application}</h2>
        </div>
        <dl className="settings-facts">
          <div className="settings-row"><dt>{text.applicationName}</dt><dd>{text.brand}</dd></div>
          {health.os && <div className="settings-row"><dt>{text.operatingSystem}</dt><dd>{health.os}</dd></div>}
          {health.arch && <div className="settings-row"><dt>{text.architecture}</dt><dd>{health.arch}</dd></div>}
          {health.version && <div className="settings-row"><dt>{text.version}</dt><dd>{health.version}</dd></div>}
          <div className="settings-row">
            <dt>{text.serviceState}</dt>
            <dd className="flex items-center gap-2"><span className={`service-dot ${health.status}`} />{text[health.status]}</dd>
          </div>
        </dl>
      </section>

      <section className="panel" aria-labelledby="security-heading">
        <div className="panel-heading with-icon">
          <ShieldCheck size={17} aria-hidden="true" /><h2 id="security-heading">{text.security}</h2>
        </div>
        <div className="settings-row">
          <div><strong>{text.currentSession}</strong><p className="muted">{text[phase === "ready" ? "sessionActive" : phase === "checking" ? "authLoading" : "sessionInactive"]}</p></div>
          {phase === "ready" && <Button variant="outline" onClick={logout}><LogOut aria-hidden="true" />{text.signOut}</Button>}
        </div>
        <p className="settings-help muted">{text.signInHelp}</p>
      </section>
    </div>
  </>;
}
