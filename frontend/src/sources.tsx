import { CircleAlert, Database, Folder, File, Pencil, Plus, Power, RefreshCw, Trash2, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { FormEvent, MouseEvent, ReactNode } from "react";
import { APIError } from "./api";
import type { Diagnostic, Source, SourceInput } from "./api";
import { Button } from "./components/ui/button";
import { useDiscovery } from "./discovery";
import { diagnosticMessage } from "./i18n";
import type { MessageKey } from "./i18n";
import { usePreferences } from "./preferences";

const purposes = { all: "purposeAll", keys: "purposeKeys", configs: "purposeConfigs" } as const;
const kinds = { directory: "sourceDirectory", file: "sourceFile" } as const;
const mutationErrors: Readonly<Record<string, MessageKey>> = {
  invalid_source: "invalidSource",
  invalid_json: "invalidSource",
  duplicate_source: "duplicateSource",
  source_limit: "sourceLimit",
  settings_limit: "sourceSettingsLimit",
  source_not_found: "sourceNotFound",
  save_failed: "sourceSaveFailed",
};

type Editor =
  | { action: "add" }
  | { action: "edit" | "remove"; source: Source };

function SourceDialog({ title, busy, close, children }: {
  title: string; busy: boolean; close: () => void; children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const { text } = usePreferences();
  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    dialog?.querySelector<HTMLElement>("[data-dialog-focus]")?.focus();
    return () => { dialog?.close(); };
  }, []);

  return <dialog ref={ref} className="source-dialog" aria-labelledby="source-dialog-title"
    onCancel={(event) => { event.preventDefault(); if (!busy) close(); }}>
    <div className="panel-heading dialog-heading">
      <h2 id="source-dialog-title">{title}</h2>
      <Button variant="ghost" size="icon" onClick={close} disabled={busy} aria-label={text.closeDialog}><X aria-hidden="true" /></Button>
    </div>
    {children}
  </dialog>;
}

function EditSourceDialog({ source, busy, close, save, error, setError }: {
  source?: Source; busy: boolean; close: () => void; save: (values: SourceInput) => void;
  error?: MessageKey; setError: (message?: MessageKey) => void;
}) {
  const { text } = usePreferences();
  const [values, setValues] = useState<SourceInput>(() => source
    ? { path: source.path, kind: source.kind, purpose: source.purpose, disabled: source.disabled }
    : { path: "", kind: "directory", purpose: "all", disabled: false });

  function change(patch: Partial<SourceInput>) {
    setValues((last) => ({ ...last, ...patch }));
    setError(undefined);
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (!values.path) {
      setError("sourcePathRequired");
      event.currentTarget.querySelector("input")?.focus();
      return;
    }
    save(values);
  }

  return <SourceDialog title={source ? text.editSource : text.addSource} busy={busy} close={close}>
    <form noValidate onSubmit={submit} aria-busy={busy}>
      <fieldset className="dialog-fields" disabled={busy}>
        <label>
          <span>{text.sourcePath}</span>
          <input name="path" value={values.path} onChange={(event) => change({ path: event.target.value })}
            data-dialog-focus required aria-describedby="source-path-hint" />
          <small id="source-path-hint">{text.pathHint}</small>
        </label>
        <div className="source-form-grid">
          <label>
            <span>{text.sourceKind}</span>
            <select name="kind" value={values.kind} onChange={(event) => change({ kind: event.target.value as Source["kind"] })}>
              <option value="directory">{text.sourceDirectory}</option>
              <option value="file">{text.sourceFile}</option>
            </select>
          </label>
          <label>
            <span>{text.sourcePurpose}</span>
            <select name="purpose" value={values.purpose} onChange={(event) => change({ purpose: event.target.value as Source["purpose"] })}>
              {Object.entries(purposes).map(([value, message]) => <option key={value} value={value}>{text[message]}</option>)}
            </select>
          </label>
        </div>
        <label className="source-active-field">
          <input name="active" type="checkbox" checked={!values.disabled} onChange={(event) => change({ disabled: !event.target.checked })} />
          <span>{text.sourceEnabled}</span>
        </label>
        {error && <p className="form-error" role="alert">{text[error]}</p>}
      </fieldset>
      <div className="dialog-actions">
        <Button variant="outline" onClick={close} disabled={busy}>{text.cancel}</Button>
        <Button type="submit" disabled={busy}>{busy ? text.saving : text.saveSource}</Button>
      </div>
    </form>
  </SourceDialog>;
}

export function Sources() {
  const { text, language } = usePreferences();
  const state = useDiscovery();
  const [editor, setEditor] = useState<Editor>();
  const [error, setError] = useState<MessageKey>();
  const trigger = useRef<HTMLButtonElement | null>(null);
  const add = useRef<HTMLButtonElement>(null);
  const running = useRef(false);

  function open(event: MouseEvent<HTMLButtonElement>, next: Editor) {
    trigger.current = event.currentTarget;
    setError(undefined);
    setEditor(next);
  }

  function close() {
    setEditor(undefined);
    setError(undefined);
    requestAnimationFrame(() => {
      const previous = trigger.current;
      if (previous?.isConnected && !previous.disabled) previous.focus();
      else add.current?.focus();
    });
  }

  async function handle(operation: () => Promise<void>) {
    if (running.current) return;
    running.current = true;
    setError(undefined);
    try {
      await operation();
      if (editor) close();
    } catch (failure) {
      const code = failure instanceof APIError ? failure.code : undefined;
      setError(code && Object.hasOwn(mutationErrors, code) ? mutationErrors[code] : "sourceSaveFailed");
    } finally {
      running.current = false;
    }
  }

  const groups = new Map<string, Diagnostic[]>();
  const scan = state?.scanCurrent ? state.result : undefined;
  for (const diagnostic of scan?.diagnostics ?? []) {
    if (!diagnostic.sourceId) continue;
    const group = groups.get(diagnostic.sourceId);
    if (group) group.push(diagnostic);
    else groups.set(diagnostic.sourceId, [diagnostic]);
  }

  const summary = scan?.summary;
  const scanNotice = summary?.canceled ? text.canceled :
    summary?.truncated || summary?.responseTruncated ? text.truncated :
    summary?.partial ? text.partial : undefined;

  return <>
    <header className="page-header">
      <div><h1>{text.sources}</h1><p>{text.sourcesIntro}</p></div>
      <div className="page-actions">
        <Button variant="outline" onClick={state?.rescan} disabled={!state || state.scanning}>
          <RefreshCw className={state?.scanning ? "motion-safe:animate-spin" : undefined} aria-hidden="true" />
          {state?.scanning ? text.scanning : text.rescan}
        </Button>
        <Button ref={add} disabled={!state || state.mutating} onClick={(event) => open(event, { action: "add" })}>
          <Plus aria-hidden="true" />{text.addSource}
        </Button>
      </div>
    </header>

    {state?.sourceDurabilityWarning && <div className="notice warning" role="status"><CircleAlert size={17} aria-hidden="true" />{text.sourceDurability}</div>}
    {!editor && error && <div className="notice warning" role="alert">{text[error]}</div>}
    {state?.sourcesError && <div className="notice warning" role="status">{text.sourceListFailed}</div>}
    {state?.scanError && <div className="notice warning" role="status">{text[state.scanError]}</div>}
    {scanNotice && <div className="notice warning" role="status"><CircleAlert size={17} aria-hidden="true" />{scanNotice}</div>}

    <section className="panel" aria-labelledby="sources-heading" aria-busy={state?.scanning && !state.sources}>
      <div className="panel-heading keys-panel-heading">
        <h2 id="sources-heading">{text.registeredSources}</h2>
        {state?.sources && <span className="muted">{text.sourceCounts(state.activeSources ?? 0, state.sources.length)}</span>}
      </div>
      <div className="table-scroll">
        <table className="sources-table">
          <thead><tr>
            <th scope="col">{text.sourcePath}</th><th scope="col">{text.sourceKind}</th><th scope="col">{text.sourcePurpose}</th>
            <th scope="col">{text.activity}</th><th scope="col">{text.diagnosticsShort}</th><th scope="col">{text.actions}</th>
          </tr></thead>
          <tbody>
            {state?.sources?.map((source, index) => {
              const diagnostics = groups.get(source.id);
              const first = diagnostics?.[0];
              const toggle = source.disabled ? text.enableSource : text.disableSource;
              const pathID = `source-path-${index}`;
              const Icon = source.kind === "directory" ? Folder : File;
              return <tr key={source.id} className="source-row">
                <td><code id={pathID} dir="ltr" className="source-path">{source.path}</code>
                  {source.isDefault && <span className="badge">{text.defaultSource}</span>}</td>
                <td><span className="source-type"><Icon size={14} aria-hidden="true" />{text[kinds[source.kind]]}</span></td>
                <td>{text[purposes[source.purpose]]}</td>
                <td><span className={`badge ${source.disabled ? "" : "status-valid"}`}>{text[source.disabled ? "sourceDisabled" : "sourceEnabled"]}</span></td>
                <td>{first ? <>
                  <span className="source-diagnostic">{diagnosticMessage(language, first.code, first.stage)}</span>
                  {diagnostics && diagnostics.length > 1 && <small className="muted"> {text.checks(diagnostics.length)}</small>}
                </> : <span className="muted">{text.noValue}</span>}</td>
                <td><div className="source-actions">
                  <Button variant="ghost" size="icon" title={text.editSource} aria-label={text.editSource} aria-describedby={pathID}
                    disabled={state.mutating} onClick={(event) => open(event, { action: "edit", source })}><Pencil aria-hidden="true" /></Button>
                  <Button variant="ghost" size="icon" title={toggle} aria-label={toggle} aria-describedby={pathID}
                    disabled={state.mutating} onClick={() => { void handle(() => state.toggleSource(source)); }}><Power aria-hidden="true" /></Button>
                  <Button variant="ghost" size="icon" title={text.removeSource} aria-label={text.removeSource} aria-describedby={pathID}
                    disabled={state.mutating} onClick={(event) => open(event, { action: "remove", source })}><Trash2 aria-hidden="true" /></Button>
                </div></td>
              </tr>;
            })}
            {!state?.sources?.length && <tr><td colSpan={6} className="table-empty">
              <Database size={23} aria-hidden="true" />
              {state?.sources ? text.noSources : state?.scanning ? text.sourcesLoading : text.sourceListUnavailable}
            </td></tr>}
          </tbody>
        </table>
      </div>
    </section>

    {state && editor && (editor.action === "remove"
      ? <SourceDialog title={text.removeSource} busy={state.mutating} close={close}>
          <form aria-busy={state.mutating} onSubmit={(event) => {
            event.preventDefault();
            void handle(() => state.removeSource(editor.source.id));
          }}>
            <div className="dialog-fields">
              <p>{text.removeSourcePrompt}</p><code dir="ltr" className="source-path">{editor.source.path}</code>
              <p className="muted">{text.filesAreKept}</p>
              {error && <p className="form-error" role="alert">{text[error]}</p>}
            </div>
            <div className="dialog-actions">
              <Button variant="outline" data-dialog-focus onClick={close} disabled={state.mutating}>{text.cancel}</Button>
              <Button type="submit" variant="outline" className="danger-action" disabled={state.mutating}>
                {state.mutating ? text.saving : text.removeSource}
              </Button>
            </div>
          </form>
        </SourceDialog>
      : <EditSourceDialog key={editor.action} source={editor.action === "edit" ? editor.source : undefined}
          busy={state.mutating} close={close} error={error} setError={setError}
          save={(values) => { void handle(() => state.saveSource(values, editor.action === "edit" ? editor.source.id : undefined)); }} />)}
  </>;
}
