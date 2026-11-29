import { ArrowDown, ArrowUp, ArrowUpDown, ChevronRight, CircleAlert, FileCode2, Network, RefreshCw, Search, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { Condition, Include, Scan, Source } from "./api";
import { CopyValue } from "./components/copy-value";
import { Button } from "./components/ui/button";
import { ConnectionDeclarations, DeclarationCell } from "./connection-declarations";
import { useDiscovery } from "./discovery";
import { declarationValues, declaredJumpTarget, includeAncestry, matchesHost, projectHosts, sshCommand } from "./host-inventory";
import type { HostDeclaration } from "./host-inventory";
import { diagnosticMessage } from "./i18n";
import type { MessageKey } from "./i18n";
import { projectInventory } from "./key-inventory";
import type { InventoryKey } from "./key-inventory";
import { usePreferences } from "./preferences";

type Configuration = Scan["configurations"][number];
type HostInventory = ReturnType<typeof projectHosts>;
type Selection = { identity: string } | { transient: HostDeclaration };
type BindingFilter = "all" | "with" | "without";
type Sort = { column: "alias" | "hostname"; descending: boolean };

const conditionLabels = { global: "globalContext", host: "hostContext", match: "matchContext" } as const;
const identityLabels: Readonly<Record<string, MessageKey>> = {
  resolved: "identityResolved",
  not_discovered: "identityNotDiscovered",
  outside_source: "identityOutsideSource",
  unresolved: "identityUnresolved",
  disabled: "identityDisabled",
};
const includeLabels: Readonly<Record<string, MessageKey>> = {
  resolved: "includeResolved", cycle: "includeCycle", outside_source: "identityOutsideSource",
  no_match: "includeNoMatch", not_config: "includeNotConfig", unresolved: "identityUnresolved",
};

function useConditionLabel() {
  const { text } = usePreferences();
  return (condition: Condition) => {
    const kind = text[conditionLabels[condition.kind]];
    return condition.line === undefined ? kind : `${kind} · ${text.lineNumber(condition.line)}`;
  };
}

function keyName(key: InventoryKey, fallback: string) {
  return key.name || key.fingerprint || fallback;
}

function KeyLink({ entry }: { entry: InventoryKey }) {
  const state = useDiscovery();
  const { text } = usePreferences();
  return <Link className="host-key-link" to="/keys" onClick={(event) => {
    if (event.button === 0 && !event.metaKey && !event.altKey && !event.ctrlKey && !event.shiftKey) {
      state?.selectKeyOnNavigation(entry.id);
    }
  }}><span title={keyName(entry, text.unnamedKey)}>{keyName(entry, text.unnamedKey)}</span><ChevronRight size={13} aria-hidden="true" /></Link>;
}

function IncludeTrail({ include, inventory }: { include: Include; inventory: HostInventory }) {
  const { text, language } = usePreferences();
  const label = useConditionLabel();
  const ancestry = includeAncestry(include, inventory.includes);
  const status = Object.hasOwn(includeLabels, include.status)
    ? text[includeLabels[include.status]!]
    : diagnosticMessage(language, include.status, "include");
  const target = include.toConfigurationId === undefined ? undefined : inventory.configurations.get(include.toConfigurationId);
  return <div className="include-entry">
    <ol className="include-trail">
      {[...ancestry, include].map((edge) => <li key={edge.id}>
        <code>{inventory.configurations.get(edge.fromConfigurationId)?.path ?? text.locationUnavailable}</code>
        <small>{text.lineNumber(edge.line)} · {label(edge.condition)}</small>
      </li>)}
    </ol>
    <div className="include-result">
      <span className={`badge ${include.status === "resolved" ? "" : "status-locked"}`}>{status}</span>
      {target?.path && <code>{target.path}</code>}
    </div>
  </div>;
}

function IdentityOccurrences({ ids, inventory }: { ids: number[]; inventory: HostInventory }) {
  const { text } = usePreferences();
  const [expanded, setExpanded] = useState(false);
  return <details className="identity-occurrences" onToggle={(event) => setExpanded(event.currentTarget.open)}>
    <summary>{text.identityContexts}</summary>
    {expanded && <ul className="detail-list">
      {ids.map((id) => {
        const edge = inventory.includes.get(id);
        return <li key={id}>{id === 0 ? <small>{text.rootConfiguration}</small>
          : edge ? <IncludeTrail include={edge} inventory={inventory} />
          : <small>{text.includeContextUnavailable}</small>}</li>;
      })}
    </ul>}
  </details>;
}

function ConfigurationSource({ configuration, sources }: { configuration?: Configuration; sources: ReadonlyMap<string, Source> }) {
  const { text } = usePreferences();
  const id = configuration?.sourceId;
  return <span className="host-source">{id ? sources.get(id)?.path ?? id : text.unknown}</span>;
}

function HostDetails({ host, inventory, sources, complete, close }: {
  host: HostDeclaration; inventory: HostInventory; sources: ReadonlyMap<string, Source>; complete: boolean; close: () => void;
}) {
  const { text } = usePreferences();
  const label = useConditionLabel();
  const heading = useRef<HTMLHeadingElement>(null);
  const command = sshCommand(host.alias, host.repeated, complete);
  useEffect(() => { heading.current?.focus(); }, []);

  return <aside className="panel key-details" id="host-details" aria-labelledby="host-details-heading">
    <div className="panel-heading detail-heading">
      <div className="min-w-0">
        <p>{text.hostDetails}</p>
        <h2 id="host-details-heading" ref={heading} tabIndex={-1}>{host.alias}</h2>
      </div>
      <Button variant="ghost" size="icon" onClick={close} aria-label={text.closeHostDetails} title={text.closeHostDetails}><X aria-hidden="true" /></Button>
    </div>
    <div className="detail-scroll">
      <section className="detail-section">
        <h3>{text.alias}</h3>
        <CopyValue value={host.alias} label={text.copyAlias} />
        {command ? <>
          <CopyValue value={command} label={text.copySSHCommand} />
          <p>{text.copyCommandContext}</p>
        </> : <p>{text.copyCommandUnavailable}</p>}
      </section>
      <section className="detail-section">
        <h3>{text.declaredConnection}</h3>
        <p>{text.declaredConnectionHelp}</p>
        {host.declarations.length > 0
          ? <ConnectionDeclarations declarations={host.declarations} conditionLabel={label} copyHosts
            jumpTarget={complete ? (name) => declaredJumpTarget(name, inventory.uniqueAliases) : undefined} />
          : <p>{text.noConnectionDeclarations}</p>}
      </section>
      <section className="detail-section">
        <h3>{text.configurationOrigin}</h3>
        {host.configuration?.path
          ? <CopyValue value={host.configuration.path} label={text.copyPath} />
          : <p>{text.locationUnavailable}</p>}
        <p>{label({ kind: "host", line: host.line })}</p>
        <p>{text.sourceOrigin} · <ConfigurationSource configuration={host.configuration} sources={sources} /></p>
        {host.occurrences.length > 0 && <ul className="detail-list">
          {host.occurrences.map((include) => <li key={include.id}><IncludeTrail include={include} inventory={inventory} /></li>)}
        </ul>}
      </section>
      <section className="detail-section">
        <h3>{text.declaredBindings}</h3>
        <p>{text.identityInterpretation}</p>
        {host.identities.length ? <ul className="detail-list">{host.identities.map(({ declaration, key, path }, index) => {
          const status = Object.hasOwn(identityLabels, declaration.status) ? text[identityLabels[declaration.status]!] : text.unknown;
          return <li key={index}>
            <div className="detail-item-heading">
              <strong>{text.lineNumber(declaration.line)}</strong>
              <span className={`badge ${declaration.status === "resolved" ? "" : "status-locked"}`}>{status}</span>
            </div>
            {key && <KeyLink entry={key} />}
            {path && <CopyValue value={path} label={text.copyPath} />}
            {declaration.includeIds.length > 0 && <IdentityOccurrences ids={declaration.includeIds} inventory={inventory} />}
          </li>;
        })}</ul> : <p>{complete ? text.noIdentityDeclarations : text.unknown}</p>}
      </section>
    </div>
  </aside>;
}

function Configurations({ inventory, result, sources }: {
  inventory?: HostInventory; result?: Scan; sources: ReadonlyMap<string, Source>;
}) {
  const { text, language } = usePreferences();
  const label = useConditionLabel();
  const diagnostics = useMemo(() => {
    const byPath = new Map<string, Scan["diagnostics"]>();
    for (const issue of result?.diagnostics ?? []) {
      if (!issue.path) continue;
      const list = byPath.get(issue.path) ?? [];
      list.push(issue);
      byPath.set(issue.path, list);
    }
    return byPath;
  }, [result]);

  return <section className="panel host-configurations" aria-labelledby="host-configurations-heading">
    <div className="panel-heading with-icon"><FileCode2 size={17} aria-hidden="true" /><h2 id="host-configurations-heading">{text.configurations}</h2></div>
    {inventory?.configurations.size ? [...inventory.configurations.values()].map((config) => {
      const includes = inventory.outgoing.get(config.id) ?? [];
      const declarations = inventory.byFile.get(config.id) ?? [];
      const issues = config.path ? diagnostics.get(config.path) ?? [] : [];
      return <details key={config.path ?? config.id} className="host-configuration">
        <summary>
          <code title={config.path}>{config.path ?? text.locationUnavailable}</code>
          <span>{text.includeCount(includes.length)}{issues.length > 0 && ` · ${text.checks(issues.length)}`}</span>
        </summary>
        <div className="host-configuration-body">
          <p>{text.sourceOrigin} · <ConfigurationSource configuration={config} sources={sources} /></p>
          {config.path && <CopyValue value={config.path} label={text.copyPath} />}
          {declarations.length > 0 && <details className="configuration-declarations">
            <summary>{text.declaredConnection}</summary>
            <ConnectionDeclarations declarations={declarations} conditionLabel={label} />
          </details>}
          {includes.length > 0 && <ul className="detail-list">
            {includes.map((include) => <li key={include.id}><IncludeTrail include={include} inventory={inventory} /></li>)}
          </ul>}
          {issues.length > 0 && <ul className="detail-list">
            {issues.map((issue, index) => <li key={index}>
              {diagnosticMessage(language, issue.code, issue.stage)}
              {issue.line !== undefined && ` · ${text.lineNumber(issue.line)}`}
            </li>)}
          </ul>}
        </div>
      </details>;
    }) : <p className="host-configuration-empty">{result ? text.noConfigurations : text.unavailable}</p>}
  </section>;
}

export function Hosts() {
  const { text, language } = usePreferences();
  const state = useDiscovery();
  const scan = state?.result;
  const inventory = useMemo(() => scan && projectHosts(scan, projectInventory(scan).keys), [scan]);
  const sources = useMemo(() => new Map(state?.sources?.map((source) => [source.id, source])), [state?.sources]);
  const summary = scan?.summary;
  const complete = !!state?.scanCurrent && !!summary && !summary.partial && !summary.truncated && !summary.canceled && !summary.responseTruncated;
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<BindingFilter>("all");
  const [proxyFilter, setProxyFilter] = useState<BindingFilter>("all");
  const [sort, setSort] = useState<Sort>({ column: "alias", descending: false });
  const [selection, setSelection] = useState<Selection>();
  const button = useRef<HTMLButtonElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const host = selection && inventory?.hosts.find((row) =>
    "identity" in selection ? row.identity === selection.identity : row === selection.transient);
  function close() {
    setSelection(undefined);
    if (button.current?.isConnected) button.current.focus();
    else search.current?.focus();
  }
  useEffect(() => {
    if (selection && !host) {
      setSelection(undefined);
      if (button.current?.isConnected) button.current.focus();
      else search.current?.focus();
    }
  }, [selection, host]);

  const rows = useMemo(() => {
    const collator = new Intl.Collator(language, { numeric: true, sensitivity: "base" });
    const searchQuery = query.trim().toLowerCase();
    return (inventory?.hosts ?? []).filter((row) => {
      if (filter === "with" && !row.identities.length) return false;
      if (filter === "without" && row.identities.length) return false;
      if (proxyFilter !== "all") {
        const hasJump = row.declarations.some(({ kind }) => kind === "proxyjump");
        if (hasJump !== (proxyFilter === "with")) return false;
      }
      return !searchQuery || matchesHost(row, searchQuery);
    }).sort((a, b) => {
      const direction = sort.descending ? -1 : 1;
      if (sort.column === "hostname") {
        const missing = Number(!a.firstHostname) - Number(!b.firstHostname);
        if (missing) return missing;
        const hostOrder = collator.compare(a.firstHostname ?? "", b.firstHostname ?? "");
        if (hostOrder) return direction * hostOrder;
      }
      return direction * collator.compare(a.alias, b.alias) || a.id - b.id;
    });
  }, [filter, inventory, language, proxyFilter, query, sort]);

  const warning = summary?.canceled ? [text.canceled, text.canceledHelp] :
    summary?.truncated || summary?.responseTruncated ? [text.truncated, text.truncatedHelp] :
    summary?.partial ? [text.partial, text.partialHelp] : undefined;
  function sortControl(column: Sort["column"], label: string, help?: string) {
    const active = sort.column === column;
    const Icon = active ? sort.descending ? ArrowDown : ArrowUp : ArrowUpDown;
    return <th scope="col" aria-sort={active ? sort.descending ? "descending" : "ascending" : undefined}>
      <button type="button" className="sort-control" disabled={!scan} title={help}
        onClick={() => setSort({ column, descending: active && !sort.descending })}>
        {label}<Icon size={13} aria-hidden="true" />
      </button>
    </th>;
  }

  return <div onKeyDown={(event) => { if (event.key === "Escape" && host) close(); }}>
    <header className="page-header">
      <div><h1>{text.hosts}</h1><p>{text.hostsIntro}</p></div>
      <Button onClick={state?.rescan} disabled={!state || state.scanning}>
        <RefreshCw className={state?.scanning ? "motion-safe:animate-spin" : undefined} aria-hidden="true" />
        {state?.scanning ? text.scanning : text.rescan}
      </Button>
    </header>
    {scan && !state?.scanCurrent && <p className="notice panel" role="status">{text.scanRegistryChanged}</p>}
    {state?.scanError && <div className="notice warning" role="status"><CircleAlert size={17} aria-hidden="true" />{text[state.scanError]}</div>}
    {warning && <div className="notice warning" role="status">
      <CircleAlert size={17} aria-hidden="true" /><div><strong>{warning[0]}</strong><p>{warning[1]}</p></div>
    </div>}
    <div className={`keys-workspace${host ? " with-details" : ""}`}>
      <div className="hosts-column">
        <section className="panel" aria-labelledby="host-declarations-heading" aria-busy={state?.scanning ?? false}>
          <div className="panel-heading"><h2 id="host-declarations-heading">{text.hostDeclarations}</h2></div>
          <div className="keys-controls hosts-controls">
            <label className="key-search"><span>{text.searchHosts}</span><span className="search-shell"><Search size={16} aria-hidden="true" />
              <input ref={search} type="search" value={query} disabled={!scan} placeholder={text.searchHostsHint} onChange={(event) => setQuery(event.target.value)} />
            </span></label>
            <label><span>{text.identityFilter}</span>
              <select value={filter} disabled={!scan} onChange={(event) => setFilter(event.target.value as BindingFilter)}>
                <option value="all">{text.allDeclarations}</option><option value="with">{text.withIdentity}</option>
                <option value="without">{text.withoutIdentity}</option>
              </select>
            </label>
            <label><span>ProxyJump</span>
              <select value={proxyFilter} disabled={!scan} onChange={(event) => setProxyFilter(event.target.value as BindingFilter)}>
                <option value="all">{text.allDeclarations}</option><option value="with">{text.withProxyJump}</option>
                <option value="without">{text.withoutProxyJump}</option>
              </select>
            </label>
          </div>
          {scan && <p className="keys-count" role="status">{text.foundHostDeclarations(rows.length)}</p>}
          <div className="table-scroll">
            <table className="hosts-table">
              <thead><tr>
                {sortControl("alias", text.alias)}
                {sortControl("hostname", "HostName", text.hostnameSortHelp)}
                <th scope="col">User</th><th scope="col">Port</th><th scope="col">{text.linkedKeys}</th>
                <th scope="col">ProxyJump</th><th scope="col">{text.configurationOrigin}</th>
              </tr></thead>
              <tbody>
                {rows.map((row) => <tr key={row.identity ?? row.id} className={host === row ? "key-row-selected" : undefined}>
                  <td><button type="button" className="key-select" aria-expanded={host === row}
                    aria-controls={host === row ? "host-details" : undefined} onClick={(event) => {
                      button.current = event.currentTarget;
                      setSelection(row.identity ? { identity: row.identity } : { transient: row });
                    }}>
                    <Network size={15} aria-hidden="true" /><span className="key-name" title={row.alias}>{row.alias}</span><ChevronRight size={13} aria-hidden="true" />
                  </button></td>
                  <td><DeclarationCell declarations={declarationValues(row, "hostname")} /></td>
                  <td><DeclarationCell declarations={declarationValues(row, "user")} /></td>
                  <td><DeclarationCell declarations={declarationValues(row, "port")} /></td>
                  <td>{row.linkedKeys.length ? row.linkedKeys.map((key) => <KeyLink key={key.id} entry={key} />)
                    : complete ? text.noLinkedKey : text.noValue}</td>
                  <td><DeclarationCell declarations={declarationValues(row, "proxyjump")} /></td>
                  <td>
                    {row.configuration?.path ? <code className="source-path" title={row.configuration.path}>{row.configuration.path}</code> : text.locationUnavailable}
                    <small className="muted">{text.lineNumber(row.line)}</small>
                  </td>
                </tr>)}
                {!rows.length && <tr><td colSpan={7} className="table-empty"><Network size={23} aria-hidden="true" />
                  {!scan ? state?.scanning ? text.initialScan : text.unavailable
                    : inventory?.hosts.length ? text.noHostMatches : text.noHosts}
                </td></tr>}
              </tbody>
            </table>
          </div>
        </section>
        <Configurations inventory={inventory} result={scan} sources={sources} />
      </div>
      {host && inventory && <HostDetails key={host.identity ?? host.id} host={host} inventory={inventory} sources={sources} complete={complete} close={close} />}
    </div>
  </div>;
}
