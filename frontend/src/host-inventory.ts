import type { ConnectionDeclaration, ConnectionKind, Include, Scan } from "./api";
import type { InventoryKey } from "./key-inventory";

type Configuration = Scan["configurations"][number];
type Identity = Scan["identities"][number];
export type DeclaredIdentity = { declaration: Identity; key?: InventoryKey; path?: string };
export type HostDeclaration = {
  id: number;
  identity?: string;
  alias: string;
  line: number;
  configuration?: Configuration;
  identities: DeclaredIdentity[];
  linkedKeys: InventoryKey[];
  occurrences: Include[];
  declarations: ConnectionDeclaration[];
  firstHostname?: string;
  repeated: boolean;
};

function literalAlias(alias: string) {
  return alias.length > 0 && alias.length <= 253 && !/[^A-Za-z0-9._-]/.test(alias);
}

export function sshCommand(alias: string, ambiguous: boolean, complete: boolean) {
  if (ambiguous || !complete || !literalAlias(alias) || !/^[A-Za-z0-9]/.test(alias)) return undefined;
  return `ssh ${alias}`;
}

export function includeAncestry(include: Include, byID: ReadonlyMap<number, Include>) {
  const parents: Include[] = [];
  const seen = new Set([include.id]);
  let id = include.parentId;
  while (id !== undefined && !seen.has(id)) {
    const edge = byID.get(id);
    if (!edge) break;
    parents.push(edge);
    seen.add(id);
    id = edge.parentId;
  }
  return parents.reverse();
}

export function projectHosts(scan: Scan, keys: InventoryKey[]) {
  const configurations = new Map(scan.configurations.map((configuration) => [configuration.id, configuration]));
  const includes = new Map(scan.includes.map((include) => [include.id, include]));
  const incoming = new Map<number, Include[]>();
  const outgoing = new Map<number, Include[]>();
  for (const include of scan.includes) {
    const edges = outgoing.get(include.fromConfigurationId) ?? [];
    edges.push(include);
    outgoing.set(include.fromConfigurationId, edges);
    if (include.status === "resolved" && include.toConfigurationId !== undefined) {
      const references = incoming.get(include.toConfigurationId) ?? [];
      references.push(include);
      incoming.set(include.toConfigurationId, references);
    }
  }
  const keyLocations = new Map<number, { key: InventoryKey; path?: string }>();
  for (const key of keys) {
    for (const file of key.files) keyLocations.set(file.id, { key, path: file.path });
  }
  const identities = new Map<string, DeclaredIdentity[]>();
  for (const declaration of scan.identities) {
    if (declaration.condition.kind !== "host" || declaration.condition.line === undefined) continue;
    const host = `${declaration.configurationId}:${declaration.condition.line}`;
    const group = identities.get(host) ?? [];
    const linked = declaration.status === "resolved" && declaration.keyFileId !== undefined
      ? keyLocations.get(declaration.keyFileId)
      : undefined;
    group.push({ declaration, ...linked });
    identities.set(host, group);
  }

  const byFile = new Map<number, ConnectionDeclaration[]>();
  const byHost = new Map<string, ConnectionDeclaration[]>();
  for (const declaration of scan.declarations ?? []) {
    const file = byFile.get(declaration.configurationId) ?? [];
    file.push(declaration);
    byFile.set(declaration.configurationId, file);
    if (declaration.condition.kind === "host" && declaration.condition.line !== undefined) {
      const location = `${declaration.configurationId}:${declaration.condition.line}`;
      const block = byHost.get(location) ?? [];
      block.push(declaration);
      byHost.set(location, block);
    }
  }

  const literals = scan.hosts.filter(({ alias }) => literalAlias(alias));
  const aliases = new Map<string, number>();
  for (const { alias } of literals) {
    const normalized = alias.toLowerCase();
    aliases.set(normalized, (aliases.get(normalized) ?? 0) + 1);
  }
  const occurrences = new Map<string, number>();
  const hosts: HostDeclaration[] = literals.map(({ alias, line, configurationId }, id) => {
    const configuration = configurations.get(configurationId);
    const block = `${configurationId}:${line}`;
    const declared = identities.get(block) ?? [];
    const declarations = byHost.get(block) ?? [];
    const keyList = new Map<number, InventoryKey>();
    for (const { key } of declared) if (key) keyList.set(key.id, key);
    let identity: string | undefined;
    if (configuration?.path) {
      const location = JSON.stringify([configuration.path, line, alias]);
      const ordinal = occurrences.get(location) ?? 0;
      occurrences.set(location, ordinal + 1);
      identity = JSON.stringify([configuration.path, line, alias, ordinal]);
    }
    return {
      id, identity, alias, line, configuration, identities: declared, declarations,
      firstHostname: declarations.find(({ kind, status }) => kind === "hostname" && status === "valid")?.host,
      linkedKeys: [...keyList.values()], occurrences: incoming.get(configurationId) ?? [],
      repeated: (aliases.get(alias.toLowerCase()) ?? 0) > 1 ||
        (incoming.get(configurationId)?.length ?? 0) > 1 ||
        declared.some(({ declaration }) => declaration.includeIds.length > 1),
    };
  });
  const uniqueAliases = new Map(hosts.filter((host) => !host.repeated).map((host) => [host.alias.toLowerCase(), host]));
  return { hosts, configurations, includes, outgoing, byFile, uniqueAliases };
}

export function declaredJumpTarget(name: string, aliases: ReadonlyMap<string, HostDeclaration>) {
  const host = aliases.get(name.toLowerCase());
  if (!host) return undefined;
  const hostnames = declarationValues(host, "hostname");
  const hostname = host.firstHostname;
  return {
    hostname: hostname && hostnames.every((value) => value.status === "valid" && value.host === hostname)
      ? hostname : undefined,
  };
}

export function matchesHost(host: HostDeclaration, query: string) {
  return [
    host.alias,
    host.configuration?.path,
    ...host.declarations.flatMap((value) => value.status === "valid" ? [value.host, value.user] : []),
    ...host.linkedKeys.flatMap((key) => [key.name, key.fingerprint, ...key.files.map((file) => file.path)]),
  ].some((value) => value?.toLowerCase().includes(query));
}


export function declarationValues(host: HostDeclaration, kind: ConnectionKind) {
  return host.declarations.filter((declaration) => declaration.kind === kind);
}
