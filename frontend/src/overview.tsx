import { Activity, AlertCircle, CircleHelp, Database, KeyRound, Network, RefreshCw } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { useMemo } from "react";
import { projectInventory } from "./key-inventory";
import { Button } from "./components/ui/button";
import { useDiscovery } from "./discovery";
import { diagnosticMessage } from "./i18n";
import { usePreferences } from "./preferences";

function Metric({ icon: Icon, label, count, detail }: { icon: LucideIcon; label: string; count?: number; detail: string }) {
  const { language, text } = usePreferences();
  return <article className="metric panel">
    <div className="metric-icon"><Icon size={18} aria-hidden="true" /></div>
    <dl>
      <dt>{label}</dt>
      <dd>{count === undefined ? text.noValue : new Intl.NumberFormat(language).format(count)}</dd>
      <dd className="metric-detail">{detail}</dd>
    </dl>
  </article>;
}

export function Overview() {
  const { text, language } = usePreferences();
  const state = useDiscovery();
  const scan = state?.result;
  const statistics = useMemo(() => scan && projectInventory(scan), [scan]);
  const number = new Intl.NumberFormat(language);
  const summary = scan?.summary;
  const truncated = summary?.truncated || summary?.responseTruncated;
  const resultLabel = summary?.canceled ? text.canceled : truncated ? text.truncated : summary?.partial ? text.partial : text.scanComplete;
  const resultHelp = summary?.canceled ? text.canceledHelp : truncated ? text.truncatedHelp : summary?.partial ? text.partialHelp : undefined;

  return <>
    <header className="page-header">
      <div>
        <h1>{text.overview}</h1>
        <p>{text.overviewIntro}</p>
      </div>
      <Button onClick={state?.rescan} disabled={!state || state.scanning}>
        <RefreshCw className={state?.scanning ? "motion-safe:animate-spin" : undefined} aria-hidden="true" />
        {state?.scanning ? text.scanning : text.rescan}
      </Button>
    </header>
    {scan && !state?.scanCurrent && <p className="notice panel" role="status">{text.scanRegistryChanged}</p>}

    <div className="metrics">
      <Metric icon={KeyRound} label={text.sshKeys} count={scan?.keys.length} detail={text.countKeysHelp} />
      <Metric icon={Network} label={text.discoveredHosts} count={statistics?.aliases} detail={text.countHostsHelp} />
      <Metric icon={Database} label={text.activeSources} count={state?.activeSources} detail={text.countSourcesHelp} />
    </div>

    {(state?.scanError || state?.sourcesError) && <div className="notice warning" role="status">
      <AlertCircle size={17} aria-hidden="true" />
      <div>
        {state.scanError && <p>{text[state.scanError]}</p>}
        {state.sourcesError && <p>{text.sourcesFailed}</p>}
      </div>
    </div>}

    <div className="overview-grid">
      <section className="panel inventory" aria-labelledby="keys-heading" aria-busy={state?.scanning ?? false}>
        <div className="panel-heading"><h2 id="keys-heading">{text.detectedKeys}</h2></div>
        <div className="table-scroll">
          <table>
            <thead><tr>
              <th scope="col">{text.keyName}</th>
              <th scope="col">{text.algorithm}</th>
              <th scope="col">{text.status}</th>
              <th scope="col" className="align-end"><span className="inline-flex items-center gap-1.5" title={text.hostBindingsHelp}>{text.hostBindings}<CircleHelp size={13} aria-hidden="true" /></span></th>
            </tr></thead>
            <tbody>
              {statistics?.keys.map(({ id, representative: file, name: basename, fingerprint, verified, hostCount, algorithm, bits }) => {
                const name = basename || fingerprint || text.unnamedKey;
                return <tr key={id}>
                  <td>
                    <div className="key-label">
                      <KeyRound size={15} aria-hidden="true" />
                      <div className="min-w-0">
                        <span className="key-name" title={file?.path}>{name}</span>
                        {fingerprint && fingerprint !== name && <span className="fingerprint" title={fingerprint}>{fingerprint}</span>}
                      </div>
                    </div>
                  </td>
                  <td><span className="key-algorithm">{algorithm ?? text.noValue}</span>
                    {bits !== undefined && <span className="key-size">{text.bits(bits)}</span>}</td>
                  <td><span className={`badge status-${file?.status ?? "unknown"}`} title={fingerprint && (!verified || file?.status === "locked" && !file.fingerprintVerified) ? text.unverified : undefined}>
                    {file ? text[file.status] : text.unknown}</span></td>
                  <td className="align-end">{hostCount === undefined ? text.noValue : number.format(hostCount)}</td>
                </tr>;
              })}
              {(!statistics || statistics.keys.length === 0) && <tr>
                <td colSpan={4} className="table-empty">
                  <KeyRound size={23} aria-hidden="true" />
                  {state?.scanning ? text.initialScan : scan ? text.empty : text.unavailable}
                </td>
              </tr>}
            </tbody>
          </table>
        </div>
      </section>

      <aside className="scan-column">
        <section className="panel" aria-labelledby="scan-heading">
          <div className="panel-heading with-icon"><Activity size={17} aria-hidden="true" /><h2 id="scan-heading">{text.lastScan}</h2></div>
          <div className="scan-info">
            {summary ? <>
              <span className={`badge ${resultHelp ? "status-locked" : "status-valid"}`}>{resultLabel}</span>
              {state?.completedAt && <time dateTime={state.completedAt.toISOString()}>
                {new Intl.DateTimeFormat(language, { dateStyle: "medium", timeStyle: "short" }).format(state.completedAt)}
              </time>}
              <p className="scan-count">{text.files(summary.filesAttempted)}</p>
              {resultHelp && <p>{resultHelp}</p>}
            </> : <p>{state?.scanning ? text.initialScan : text.never}</p>}
          </div>
        </section>
        {scan && scan.diagnostics.length > 0 && <section className="panel" aria-labelledby="diagnostics-heading">
          <div className="panel-heading with-icon"><AlertCircle size={17} aria-hidden="true" /><h2 id="diagnostics-heading">{text.diagnostics}</h2></div>
          <p className="diagnostic-count">{text.checks(scan.diagnostics.length)}</p>
          <ul className="diagnostics">
            {scan.diagnostics.map((item, index) => <li key={index}>
              <span>{diagnosticMessage(language, item.code, item.stage)}</span>
              {item.path && <code>{item.path}{item.line === undefined ? "" : `:${item.line}`}</code>}
            </li>)}
          </ul>
        </section>}
      </aside>
    </div>
  </>;
}
