import assert from "node:assert/strict";
import { test } from "node:test";
import { projectInventory } from "../src/key-inventory.ts";

const summary = { partial: false, canceled: false, truncated: false, responseTruncated: false };
const privateFile = {
  id: 5, groupId: 1, kind: "private_key", path: "/synthetic/key", status: "locked",
  fingerprint: "SHA256:fixture", fingerprintVerified: false, encrypted: true,
};
const publicCopy = {
  id: 6, groupId: 1, kind: "public_key", path: "/synthetic/a.pub", status: "valid",
  fingerprint: privateFile.fingerprint, fingerprintVerified: true, algorithm: "ssh-ed25519", bits: 256,
};
const scan = (override = {}) => ({
  keys: [{ id: 1, fingerprint: privateFile.fingerprint }],
  keyFiles: [publicCopy, privateFile],
  configurations: [{ id: 11, path: "/synthetic/config" }],
  hosts: [{ configurationId: 11, line: 2, alias: "TestHost" }, { configurationId: 11, line: 2, alias: "testhost" }],
  identities: [],
  summary,
  ...override,
});
const binding = (keyFileId, line = 3, kind = "host") => ({
  configurationId: 11, line, keyFileId, condition: { kind, line: 2 }, status: "resolved",
});

test("projects one group per DTO, preserving locked provenance and all locations", () => {
  const certificate = { ...publicCopy, id: 7, groupId: 2, kind: "certificate" };
  const inventory = projectInventory(scan({
    keyFiles: [publicCopy, certificate, privateFile, { ...publicCopy, id: 10, path: "/synthetic/copy.pub" }],
    identities: [binding(5), binding(6, 4), binding(5, 5, "match"), binding(7, 6)],
  }));
  assert.equal(inventory.keys.length, 1);
  const [group] = inventory.keys;
  assert.equal(group.name, "key");
  assert.equal(group.bits, 256);
  assert.equal(group.status, "locked");
  assert.equal(group.verified, true);
  assert.equal(group.hostCount, 1);
  assert.deepEqual(group.files.map(({ id, fingerprintVerified }) => [id, fingerprintVerified]), [[5, false], [6, true], [10, true]]);
  assert.deepEqual(group.bindings.map(({ aliases, configuration, line }) => [aliases, configuration, line]), [
    [["TestHost"], "/synthetic/config", 3], [["TestHost"], "/synthetic/config", 4],
  ]);
});

test("keeps recognizable identity across snapshots and leaves missing truncated metadata unknown", () => {
  const before = projectInventory(scan()).keys[0];
  const after = projectInventory(scan({
    keys: [{ id: 2, fingerprint: privateFile.fingerprint }, { id: 3 }],
    keyFiles: [{ ...privateFile, groupId: 2 }],
    summary: { ...summary, responseTruncated: true },
  })).keys;
  assert.equal(after[0].identity, before.identity);
  assert.equal(after[0].verified, false);
  assert.equal(after[0].hostCount, undefined);
  assert.equal(after[1].name, undefined);
  assert.equal(after[1].identity, undefined);
  assert.equal(after[1].status, undefined);
});
