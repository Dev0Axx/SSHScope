import { Globe2, Info, LogOut, Palette, ShieldCheck } from "lucide-react";
import { Button } from "./components/ui/button";
import type { Health } from "./health";
import { languages, themes, usePreferences } from "./preferences";
import { useSession } from "./session";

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
        <div className="settings-row">
          <div className="settings-label"><Palette size={15} aria-hidden="true" /><span>{text.theme}</span></div>
          <div className="settings-options" role="group" aria-label={text.theme}>
            {themes.map((theme) => <Button key={theme} size="compact" variant="outline"
              aria-pressed={prefs.theme === theme} disabled={disabled}
              onClick={() => { if (prefs.theme !== theme) change({ theme }); }}>
              {text[theme]}
            </Button>)}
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
