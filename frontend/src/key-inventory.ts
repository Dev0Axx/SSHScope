import type { KeyFile, KeyGroup, Scan } from "./api";

export type HostBinding = {
  aliases: string[];
  configuration?: string;
  line: number;
  file: KeyFile;
};

export type InventoryKey = {
  id: number;
  identity?: string;
  name?: string;
  fingerprint?: string;
  verified: boolean;
  files: KeyFile[];
  representative?: KeyFile;
  algorithm?: string;
  bits?: number;
  status?: KeyFile["status"];
  bindings: HostBinding[];
  hostCount?: number;
};

function compare(a: string, b: string) {
  return a < b ? -1 : a === b ? 0 : 1;
}

function sortFiles(a: KeyFile, b: KeyFile) {
  return Number(b.kind === "private_key") - Number(a.kind === "private_key") ||
    compare(a.path ?? "", b.path ?? "") || a.id - b.id;
}

function projectGroup(group: KeyGroup, files: KeyFile[], bindings: HostBinding[], limited: boolean): InventoryKey {
  files.sort(sortFiles);
  const representative = files[0];
  const path = files.find((file) => file.path)?.path;
  const fingerprint = group.fingerprint;
  const aliases = new Set(bindings.flatMap((binding) => binding.aliases.map((alias) => alias.toLowerCase())));
  const metadata = representative?.algorithm ? representative : files.find((file) => file.algorithm);
  return {
    id: group.id,
    // Numeric DTO IDs can change at each scan. Match only a fingerprint or
    // an observed filesystem location when restoring the selected row.
    identity: fingerprint ? `fingerprint:${fingerprint}` : path ? `path:${path}` : undefined,
    name: path?.split("/").at(-1),
    fingerprint,
    verified: fingerprint !== undefined && files.some((file) => file.fingerprintVerified && file.fingerprint === fingerprint),
    files, representative, bindings,
    algorithm: metadata?.algorithm,
    bits: metadata?.bits,
    status: representative?.status,
    hostCount: aliases.size || (limited ? undefined : 0),
  };
}

export function projectInventory(scan: Scan) {
  const filesByID = new Map<number, KeyFile>();
  const filesByGroup = new Map<number, KeyFile[]>();
  for (const file of scan.keyFiles) {
    if (file.kind === "certificate") continue;
    filesByID.set(file.id, file);
    const locations = filesByGroup.get(file.groupId);
    if (locations) locations.push(file);
    else filesByGroup.set(file.groupId, [file]);
  }

  const hosts = new Map<string, Map<string, string>>();
  const aliases = new Set<string>();
  for (const host of scan.hosts) {
    const normalized = host.alias.toLowerCase();
    aliases.add(normalized);
    const id = `${host.configurationId}:${host.line}`;
    const declaration = hosts.get(id) ?? new Map<string, string>();
    if (!declaration.has(normalized)) declaration.set(normalized, host.alias);
    hosts.set(id, declaration);
  }
  const configPaths = new Map(scan.configurations.map((configuration) => [configuration.id, configuration.path]));
  const bindings = new Map<number, HostBinding[]>();
  for (const binding of scan.identities) {
    if (binding.status !== "resolved" || binding.condition.kind !== "host" || binding.keyFileId === undefined) continue;
    const file = filesByID.get(binding.keyFileId);
    const declared = hosts.get(`${binding.configurationId}:${binding.condition.line}`);
    if (!file || !declared) continue;
    const group = bindings.get(file.groupId) ?? [];
    group.push({
      aliases: [...declared.values()], configuration: configPaths.get(binding.configurationId), line: binding.line, file,
    });
    bindings.set(file.groupId, group);
  }

  const limited = scan.summary.truncated || scan.summary.responseTruncated || scan.summary.canceled;
  return {
    aliases: aliases.size,
    limited,
    keys: scan.keys.map((key) => projectGroup(key, filesByGroup.get(key.id) ?? [], bindings.get(key.id) ?? [], limited)),
  };
}
