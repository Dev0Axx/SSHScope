import { ArrowRight } from "lucide-react";
import type { Condition, ConnectionDeclaration, ConnectionKind, ForwardEndpoint, JumpHop } from "./api";
import { CopyValue } from "./components/copy-value";
import { usePreferences } from "./preferences";

const labels: Record<ConnectionKind, string> = {
  hostname: "HostName", user: "User", port: "Port", proxyjump: "ProxyJump",
  localforward: "LocalForward", remoteforward: "RemoteForward", dynamicforward: "DynamicForward",
};
const statuses = { invalid: "invalidDeclaration", unsupported: "unsupportedDeclaration", disabled: "disabledDeclaration" } as const;

function endpoint(host: string | undefined, port?: number): string {
  if (host === undefined) return port === undefined ? "" : String(port);
  if (port === undefined) return host;
  return `${host.includes(":") ? `[${host}]` : host}:${port}`;
}
function forwardEndpoint(value: ForwardEndpoint) {
  return endpoint(value.host, value.port);
}
function hop(value: JumpHop) {
  const host = value.host.includes(":") ? `[${value.host}]` : value.host;
  return (value.user ? `${value.user}@` : "") + host + (value.port === undefined ? "" : `:${value.port}`);
}

type JumpTarget = (host: string) => { hostname?: string } | undefined;

function Argument({ declaration, chain = false, copyHost = false, jumpTarget }: {
  declaration: ConnectionDeclaration; chain?: boolean; copyHost?: boolean; jumpTarget?: JumpTarget;
}) {
  const { text } = usePreferences();
  if (declaration.status !== "valid") return <span className="badge status-locked">{text[statuses[declaration.status]]}</span>;
  if (declaration.host !== undefined) return copyHost
    ? <CopyValue value={declaration.host} label={text.copyHostname} /> : <code title={declaration.host}>{declaration.host}</code>;
  if (declaration.user !== undefined) return <code title={declaration.user}>{declaration.user}</code>;
  if (declaration.port !== undefined) return <code>{declaration.port}</code>;
  if (declaration.hops?.length) {
    if (!chain) {
      const value = declaration.hops.map(hop).join(", ");
      return <code title={value}>{value}</code>;
    }
    return <ol className="jump-chain" aria-label={text.declaredJumpChain}>
      {declaration.hops.map((item, i) => {
        const target = jumpTarget?.(item.host);
        return <li key={i}>
          {i > 0 && <ArrowRight size={12} aria-hidden="true" />}
          <span className="jump-hop">
            <code>{hop(item)}</code>
            {target && <small className="muted">{target.hostname
              ? `HostName: ${target.hostname}` : text.declaredJumpAlias}</small>}
          </span>
        </li>;
      })}
    </ol>;
  }
  if (declaration.forward) return <div className="forward-values">
    <span>{text.forwardListen} <code>{forwardEndpoint(declaration.forward.listen)}</code></span>
    {declaration.forward.destination
      ? <span>{text.forwardDestination} <code>{forwardEndpoint(declaration.forward.destination)}</code></span>
      : <span>{text.forwardDynamic}</span>}
  </div>;
  return <span>{text.noValue}</span>;
}

export function DeclarationCell({ declarations }: { declarations: ConnectionDeclaration[] }) {
  const { text } = usePreferences();
  if (!declarations.length) return <>{text.noValue}</>;
  return <ul className="declaration-cell">
    {declarations.slice(0, 2).map((declaration) => <li key={declaration.line}><Argument declaration={declaration} /></li>)}
    {declarations.length > 2 && <li className="muted" title={text.moreDeclarations}>+{declarations.length - 2}</li>}
  </ul>;
}

export function ConnectionDeclarations({ declarations, conditionLabel, copyHosts, jumpTarget }: {
  declarations: ConnectionDeclaration[]; conditionLabel: (condition: Condition) => string; copyHosts?: boolean; jumpTarget?: JumpTarget;
}) {
  const { text } = usePreferences();
  const singleJump = declarations.filter(({ kind }) => kind === "proxyjump").length === 1;
  return <ul className="detail-list connection-list">
    {declarations.map((declaration) => <li key={declaration.line}>
      <div className="detail-item-heading"><strong>{labels[declaration.kind]}</strong><small className="muted">{text.lineNumber(declaration.line)}</small></div>
      <Argument declaration={declaration} chain={singleJump && !!copyHosts} copyHost={copyHosts} jumpTarget={jumpTarget} />
      <small className="muted">{conditionLabel(declaration.condition)}</small>
    </li>)}
  </ul>;
}
