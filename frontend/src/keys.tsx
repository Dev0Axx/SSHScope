import { ArrowDown, ArrowUp, ArrowUpDown, ChevronRight, CircleAlert, KeyRound, RefreshCw, Search, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import type { KeyFile, Source } from "./api";
import { CopyValue } from "./components/copy-value";
import { Button } from "./components/ui/button";
import { useDiscovery } from "./discovery";
import { projectInventory } from "./key-inventory";
import type { InventoryKey } from "./key-inventory";
import { usePreferences } from "./preferences";

type Status = KeyFile["status"] | "unknown";
const statuses: Status[] = ["valid", "locked", "invalid", "unsupported", "unknown"];
type SortColumn = "name" | "algorithm";
type Selection = { identity: string } | { transient: InventoryKey };

function displayName(key: InventoryKey, fallback: string) {
  return key.name || key.fingerprint || fallback;
}

function KeyStatus({ status }: { status?: KeyFile["status"] }) {
  const { text } = usePreferences();
  return <span className={`badge status-${status ?? "unknown"}`}>{text[status ?? "unknown"]}</span>;
}

function KeyDetails({ entry, sources, close }: { entry: InventoryKey; sources: Map<string, Source>; close: () => void }) {
  const { text } = usePreferences();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, []);

  return <aside className="panel key-details" id="key-details" aria-labelledby="key-details-heading">
    <div className="panel-heading detail-heading">
      <div className="min-w-0">
        <p>{text.keyDetails}</p>
        <h2 id="key-details-heading" ref={heading} tabIndex={-1}>{displayName(entry, text.unnamedKey)}</h2>
      </div>
      <Button variant="ghost" size="icon" onClick={close} aria-label={text.closeDetails} title={text.closeDetails}><X aria-hidden="true" /></Button>
    </div>
    <div className="detail-scroll">
      <dl className="key-facts">
        <div><dt>{text.algorithm}</dt><dd>{entry.algorithm ?? text.unknown}</dd></div>
        <div><dt>{text.keySize}</dt><dd>{entry.bits === undefined ? text.unknown : text.bits(entry.bits)}</dd></div>
        <div><dt>{text.status}</dt><dd><KeyStatus status={entry.status} /></dd></div>
      </dl>
      <section className="detail-section">
        <h3>{text.fingerprint}</h3>
        {entry.fingerprint ? <>
          <CopyValue value={entry.fingerprint} label={text.copyFingerprint} />
          {!entry.verified && <p className="detail-warning">{text.unverifiedFingerprintHelp}</p>}
        </> : <p>{text.unknown}</p>}
      </section>
      <section className="detail-section">
        <h3>{text.fileLocations}</h3>
        {entry.files.length ? <ul className="detail-list">{entry.files.map((file) => {
          const source = file.sourceId ? sources.get(file.sourceId) : undefined;
          return <li key={file.id}>
            <div className="detail-item-heading">
              <strong>{text[file.kind === "private_key" ? "privatePart" : "publicPart"]}</strong>
              <KeyStatus status={file.status} />
            </div>
            {file.path ? <CopyValue value={file.path} label={text.copyPath} /> : <p>{text.locationUnavailable}</p>}
            <dl className="location-facts">
              <div><dt>{text.permissions}</dt><dd><code>{file.permissions}</code></dd></div>
              {file.kind === "private_key" && <div><dt>{text.encryption}</dt><dd>{
                file.encrypted === undefined ? text.unknown : file.encrypted ? text.encrypted : text.unencrypted
              }</dd></div>}
              <div><dt>{text.sourceOrigin}</dt><dd title={file.sourceId}>{source?.path ?? file.sourceId ?? text.unknown}</dd></div>
            </dl>
            {file.fingerprint && !file.fingerprintVerified && <p className="detail-warning">{text.unverifiedFingerprintHelp}</p>}
          </li>;
        })}</ul> : <p>{text.locationUnavailable}</p>}
      </section>
      <section className="detail-section">
        <h3>{text.declaredBindings}</h3>
        <p>{text.hostBindingsHelp}</p>
        {entry.bindings.length > 0 ? <ul className="detail-list">{entry.bindings.map((binding, index) => <li key={index}>
          <div className="binding-aliases">{binding.aliases.map((alias) => <code className="badge" key={alias}>{alias}</code>)}</div>
          {binding.configuration ? <code>{binding.configuration}:{binding.line}</code> : <span>{text.lineNumber(binding.line)}</span>}
          {binding.file.path && <code>{binding.file.path}</code>}
        </li>)}</ul> : <p>{entry.hostCount === undefined ? text.unknown : text.noBindings}</p>}
      </section>
    </div>
  </aside>;
}

export function Keys() {
  const { text, language } = usePreferences();
  const state = useDiscovery();
  const scan = state?.result;
  const inventory = useMemo(() => scan && projectInventory(scan), [scan]);
  const keyGroups = inventory?.keys;
  const sourceMap = useMemo(() => new Map(state?.sources?.map((source) => [source.id, source])), [state?.sources]);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState<Status | "all">("all");
  const [algorithm, setAlgorithm] = useState("all");
  const [sort, setSort] = useState<{ column: SortColumn; descending: boolean }>({ column: "name", descending: false });
  const [selected, setSelected] = useState<Selection>();
  const focusTarget = useRef<HTMLButtonElement | null>(null);
  const searchControl = useRef<HTMLInputElement>(null);
  const entry = selected && keyGroups?.find((key) => "identity" in selected ? key.identity === selected.identity : key === selected.transient);

  const takeKeySelection = state?.takeKeySelection;
  useEffect(() => {
    const groupId = takeKeySelection?.(scan);
    if (groupId === undefined) return;
    const key = keyGroups?.find((entry) => entry.id === groupId);
    if (key) setSelected(key.identity ? { identity: key.identity } : { transient: key });
  }, [keyGroups, scan, takeKeySelection]);

  useEffect(() => {
    if (selected && !entry) {
      setSelected(undefined);
      if (focusTarget.current?.isConnected) focusTarget.current.focus();
      else searchControl.current?.focus();
    }
  }, [selected, entry]);

  function close() {
    setSelected(undefined);
    if (focusTarget.current?.isConnected) focusTarget.current.focus();
    else searchControl.current?.focus();
  }

  const { rows, algorithms } = useMemo(() => {
    const collator = new Intl.Collator(language, { numeric: true, sensitivity: "base" });
    const items = keyGroups ?? [];
    const options = [...new Set(items.flatMap((key) => key.algorithm ? [key.algorithm] : []))].sort(collator.compare);
    const search = query.trim().toLowerCase();
    return {
      algorithms: options,
      rows: items.filter((key) => {
        if (status !== "all" && (key.status ?? "unknown") !== status) return false;
        if (algorithm !== "all" && algorithm !== key.algorithm) return false;
        return !search || [key.name, key.algorithm, key.fingerprint, ...key.files.flatMap((file) => [file.path, file.algorithm, file.fingerprint])]
          .some((value) => value?.toLowerCase().includes(search));
      }).sort((a, b) => {
        const name = collator.compare(displayName(a, text.unnamedKey), displayName(b, text.unnamedKey));
        const order = sort.column === "name" ? name : collator.compare(a.algorithm ?? "", b.algorithm ?? "") || name;
        return (sort.descending ? -order : order) || a.id - b.id;
      }),
    };
  }, [algorithm, keyGroups, language, query, sort, status, text.unnamedKey]);

  const canFilter = !!scan;
  const number = new Intl.NumberFormat(language);
  const date = state?.completedAt;
  const summary = scan?.summary;
  const warning = summary?.canceled ? [text.canceled, text.canceledHelp] :
    inventory?.limited ? [text.truncated, text.truncatedHelp] :
    summary?.partial ? [text.partial, text.partialHelp] : undefined;

  function sortControl(column: SortColumn, label: string) {
    const active = sort.column === column;
    const Icon = active ? sort.descending ? ArrowDown : ArrowUp : ArrowUpDown;
    return <th scope="col" aria-sort={active ? sort.descending ? "descending" : "ascending" : undefined}>
      <button type="button" className="sort-control" disabled={!canFilter}
        onClick={() => setSort({ column, descending: active && !sort.descending })}>
        {label}<Icon size={13} aria-hidden="true" />
      </button>
    </th>;
  }

  return <div onKeyDown={(event) => { if (event.key === "Escape" && entry) close(); }}>
    <header className="page-header">
      <div><h1>{text.keys}</h1><p>{text.keysIntro}</p></div>
      <Button onClick={state?.rescan} disabled={!state || state.scanning}>
        <RefreshCw className={state?.scanning ? "motion-safe:animate-spin" : undefined} aria-hidden="true" />
        {state?.scanning ? text.scanning : text.rescan}
      </Button>
    </header>
    {scan && !state?.scanCurrent && <p className="notice panel" role="status">{text.scanRegistryChanged}</p>}

    {state?.scanError && <div className="notice warning" role="status">
      <CircleAlert size={17} aria-hidden="true" /><p>{text[state.scanError]}</p>
    </div>}
    {warning && <div className="notice warning" role="status">
      <CircleAlert size={17} aria-hidden="true" /><div><strong>{warning[0]}</strong><p>{warning[1]}</p></div>
    </div>}

    <div className={`keys-workspace${entry ? " with-details" : ""}`}>
      <section className="panel inventory" aria-labelledby="keys-heading" aria-busy={state?.scanning ?? false}>
        <div className="panel-heading keys-panel-heading">
          <h2 id="keys-heading">{text.detectedKeys}</h2>
          {date && <time dateTime={date.toISOString()}>
            {text.lastScan} · {new Intl.DateTimeFormat(language, { dateStyle: "medium", timeStyle: "short" }).format(date)}
          </time>}
        </div>
        <div className="keys-controls">
          <label className="key-search">
            <span>{text.searchKeys}</span>
            <span className="search-shell">
              <Search size={16} aria-hidden="true" />
              <input ref={searchControl} type="search" disabled={!canFilter} value={query}
                onChange={(event) => setQuery(event.target.value)} placeholder={text.searchKeysHint} />
            </span>
          </label>
          <label>
            <span>{text.status}</span>
            <select disabled={!canFilter} value={status} onChange={(event) => setStatus(event.target.value as Status | "all")}>
              <option value="all">{text.allStatuses}</option>
              {statuses.map((value) => <option key={value} value={value}>{text[value]}</option>)}
            </select>
          </label>
          <label>
            <span>{text.algorithm}</span>
            <select disabled={!canFilter} value={algorithm} onChange={(event) => setAlgorithm(event.target.value)}>
              <option value="all">{text.allAlgorithms}</option>
              {algorithm !== "all" && !algorithms.includes(algorithm) && <option value={algorithm}>{algorithm}</option>}
              {algorithms.map((value) => <option key={value} value={value}>{value}</option>)}
            </select>
          </label>
        </div>
        {scan && <p className="keys-count" role="status">{text.foundKeys(rows.length)}</p>}
        <div className="table-scroll">
          <table className="keys-table">
            <thead><tr>
              {sortControl("name", text.keyName)}
              {sortControl("algorithm", text.algorithm)}
              <th scope="col">{text.status}</th>
              <th scope="col">{text.keyParts}</th>
              <th scope="col" className="align-end" title={text.hostBindingsHelp}>{text.hostBindings}</th>
            </tr></thead>
            <tbody>
              {rows.map((key) => <tr key={key.id} className={entry === key ? "key-row-selected" : undefined}>
                <td><button type="button" className="key-select" aria-expanded={entry === key}
                  aria-controls={entry === key ? "key-details" : undefined}
                  onClick={(event) => {
                    focusTarget.current = event.currentTarget;
                    setSelected(key.identity ? { identity: key.identity } : { transient: key });
                  }}>
                  <KeyRound size={16} aria-hidden="true" />
                  <span className="key-name" title={displayName(key, text.unnamedKey)}>{displayName(key, text.unnamedKey)}</span>
                  <ChevronRight size={13} aria-hidden="true" />
                </button></td>
                <td><span className="key-algorithm">{key.algorithm ?? text.noValue}</span>
                  {key.bits !== undefined && <span className="key-size">{text.bits(key.bits)}</span>}</td>
                <td><KeyStatus status={key.status} /></td>
                <td><div className="key-parts">
                  {key.files.some((file) => file.kind === "public_key") && <span className="badge">{text.publicPart}</span>}
                  {key.files.some((file) => file.kind === "private_key") && <span className="badge">{text.privatePart}</span>}
                  {key.files.length === 0 && text.noValue}
                </div></td>
                <td className="align-end">{key.hostCount === undefined ? text.noValue : number.format(key.hostCount)}</td>
              </tr>)}
              {rows.length === 0 && <tr><td colSpan={5} className="table-empty">
                {keyGroups?.length ? <Search size={23} aria-hidden="true" /> : <KeyRound size={23} aria-hidden="true" />}
                {state?.scanning && !scan ? text.initialScan : !scan ? text.unavailable : keyGroups?.length ? text.noKeyMatches : text.empty}
              </td></tr>}
            </tbody>
          </table>
        </div>
      </section>
      {entry && <KeyDetails key={entry.identity ?? entry.id} entry={entry} sources={sourceMap} close={close} />}
    </div>
  </div>;
}
