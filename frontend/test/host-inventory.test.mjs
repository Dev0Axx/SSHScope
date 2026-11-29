import assert from "node:assert/strict";
import { test } from "node:test";
import { declaredJumpTarget, includeAncestry, matchesHost, projectHosts, sshCommand } from "../src/host-inventory.ts";

const linkedKey = { id: 1, name: "test-key", files: [{ id: 10, path: "/synthetic/key.pub" }] };
const aliases = [
  { configurationId: 1, line: 2, alias: "shared" },
  { configurationId: 1, line: 15, alias: "single" },
  { configurationId: 1, line: 16, alias: "*.example" },
  { configurationId: 1, line: 16, alias: "!except" },
  { configurationId: 2, line: 4, alias: "Shared" },
];
const identity = (configurationId, line, header, status, keyFileId, kind = "host") =>
  ({ configurationId, line, condition: { kind, line: header }, status, keyFileId, includeIds: [0] });
const includes = [
  { id: 1, fromConfigurationId: 1, toConfigurationId: 2, condition: { kind: "match", line: 11 }, status: "resolved" },
  { id: 2, fromConfigurationId: 2, toConfigurationId: 3, parentId: 1, condition: { kind: "global" }, status: "resolved" },
  { id: 3, fromConfigurationId: 2, condition: { kind: "host", line: 4 }, status: "outside_source" },
];
const scan = {
  hosts: aliases,
  configurations: [{ id: 1, path: "/synthetic/config" }, { id: 2, path: "/synthetic/include.conf" }],
  identities: [
    identity(1, 3, 2, "resolved", 10),
    identity(1, 4, 2, "resolved", 10),
    identity(1, 5, 2, "disabled"),
    identity(1, 6, 2, "outside_source"),
    identity(1, 7, 2, "unresolved"),
    identity(1, 8, 2, "not_discovered"),
    identity(2, 5, 4, "resolved", 99),
    identity(1, 12, 11, "resolved", 10, "match"),
  ],
  includes,
};

test("keeps declarations independent, with literal aliases and exact local IdentityFile context", () => {
  const { hosts } = projectHosts(scan, [linkedKey]);
  assert.deepEqual(hosts.map(({ alias }) => alias), ["shared", "single", "Shared"]);
  const [root, single, nested] = hosts;
  assert.notEqual(root.identity, nested.identity);
  assert.deepEqual(root.identities.map(({ declaration }) => declaration.status), [
    "resolved", "resolved", "disabled", "outside_source", "unresolved", "not_discovered",
  ]);
  assert.deepEqual(root.linkedKeys, [linkedKey]);
  assert.equal(root.identities[0].path, "/synthetic/key.pub");
  assert.equal(root.repeated, true);
  assert.equal(single.repeated, false);
  assert.equal(nested.repeated, true);
  assert.equal(nested.identities[0].key, undefined);
  assert.deepEqual(nested.occurrences.map(({ id }) => id), [1]);
  for (const term of ["test-key", "key.pub", "/synthetic/config", "shared"]) assert.ok(matchesHost(root, term));
  assert.equal(matchesHost(single, "test-key"), false);
});

test("preserves nested contexts and reports unresolved Include as outgoing only", () => {
  const projected = projectHosts(scan, []);
  assert.deepEqual(includeAncestry(includes[1], projected.includes), [includes[0]]);
  assert.deepEqual(projected.outgoing.get(2), [includes[1], includes[2]]);
  assert.deepEqual(projected.hosts[2].occurrences, [includes[0]]);
  const again = projectHosts({ ...scan, hosts: scan.hosts.slice(1) }, []);
  assert.equal(again.hosts[0].identity, projected.hosts[1].identity);
});

test("copies only a current, unambiguous alias as a single shell argument", () => {
  assert.equal(sshCommand("dev-01.example", false, true), "ssh dev-01.example");
  for (const unsafe of ["-oProxyCommand=foo", "--", "a;echo", "a$(echo)", "a\n", "u@host", "*.example", "!except", "русский", "a b"]) {
    assert.equal(sshCommand(unsafe, false, true), undefined);
  }
  assert.equal(sshCommand("dev", true, true), undefined);
  assert.equal(sshCommand("dev", false, false), undefined);
});

test("uses declared HostName and User without merging global, Match or repeated Host declarations", () => {
  const parameters = projectHosts({
    ...scan,
    declarations: [
      { configurationId: 1, line: 1, condition: { kind: "global" }, kind: "user", status: "valid", user: "global-value" },
      { configurationId: 1, line: 3, condition: { kind: "host", line: 2 }, kind: "hostname", status: "invalid" },
      { configurationId: 1, line: 4, condition: { kind: "host", line: 2 }, kind: "hostname", status: "valid", host: "first.example" },
      { configurationId: 1, line: 5, condition: { kind: "host", line: 2 }, kind: "hostname", status: "valid", host: "second.example" },
      { configurationId: 2, line: 5, condition: { kind: "host", line: 4 }, kind: "user", status: "valid", user: "operator" },
      { configurationId: 2, line: 8, condition: { kind: "match", line: 7 }, kind: "user", status: "valid", user: "conditional-value" },
    ],
  }, []).hosts;
  const [root, single, nested] = parameters;
  assert.equal(root.firstHostname, "first.example");
  assert.deepEqual(root.declarations.map(({ line }) => line), [3, 4, 5]);
  assert.ok(matchesHost(root, "second.example"));
  assert.ok(matchesHost(nested, "operator"));
  assert.equal(matchesHost(nested, "conditional-value"), false);
  assert.equal(matchesHost(root, "global-value"), false);
  assert.equal(single.firstHostname, undefined);
  assert.equal(single.declarations.length, 0);
});

test("links an ordered jump chain to unique literal Host declarations", () => {
  const declarations = [
    { configurationId: 1, line: 2, condition: { kind: "host", line: 1 }, kind: "hostname", status: "valid", host: "192.0.2.10" },
    { configurationId: 1, line: 8, condition: { kind: "host", line: 7 }, kind: "proxyjump", status: "valid",
      hops: [{ host: "demo_ops-platform_bastion" }, { host: "2001:db8::1", user: "ops", port: 2222 }] },
  ];
  const fixture = {
    ...scan,
    hosts: [
      { configurationId: 1, line: 1, alias: "DEMO_ops-platform_bastion" },
      { configurationId: 1, line: 7, alias: "demo_ops-platform_worker" },
      { configurationId: 1, line: 9, alias: "literal-2.lab" },
      { configurationId: 2, line: 1, alias: "ambiguous_jump" },
      { configurationId: 2, line: 3, alias: "Ambiguous_jump" },
      { configurationId: 2, line: 4, alias: "*.example" },
    ],
    identities: [], includes: [], declarations,
  };
  const inventory = projectHosts(fixture, []);
  const [alias, ip] = inventory.hosts[1].declarations[0].hops;
  assert.deepEqual(declaredJumpTarget(alias.host, inventory.uniqueAliases), { hostname: "192.0.2.10" });
  assert.deepEqual(declaredJumpTarget("literal-2.lab", inventory.uniqueAliases), { hostname: undefined });
  for (const name of [ip.host, "ambiguous_jump", "not-observed.example", "*.example"]) {
    assert.equal(declaredJumpTarget(name, inventory.uniqueAliases), undefined);
  }
  const repeated = projectHosts({
    ...fixture,
    includes: [
      { id: 1, fromConfigurationId: 2, toConfigurationId: 1, status: "resolved" },
      { id: 2, fromConfigurationId: 2, toConfigurationId: 1, status: "resolved" },
    ],
  }, []);
  assert.equal(declaredJumpTarget(alias.host, repeated.uniqueAliases), undefined);
  for (const other of [
    { status: "valid", host: "192.0.2.30" }, { status: "unsupported", host: undefined },
  ]) {
    const conflicts = projectHosts({
      ...fixture, declarations: [...declarations, { ...declarations[0], line: 3, ...other }],
    }, []);
    assert.deepEqual(declaredJumpTarget(alias.host, conflicts.uniqueAliases), { hostname: undefined });
  }
});
