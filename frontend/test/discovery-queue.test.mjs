import assert from "node:assert/strict";
import { test } from "node:test";
import { createDiscoveryQueue } from "../src/discovery-queue.ts";

const tick = () => new Promise((resolve) => setImmediate(resolve));

test("filters duplicate refreshes and coalesces mutations into one follow-up pass", async () => {
  const releases = [];
  let idle = 0;
  const queue = createDiscoveryQueue(() => new Promise((resolve) => { releases.push(resolve); }), () => { idle++; });

  queue.request();
  queue.request();
  queue.request(true);
  queue.request(true);
  assert.equal(releases.length, 1);

  releases[0]();
  await tick();
  assert.equal(releases.length, 2);
  assert.equal(idle, 0);
  releases[1]();
  await tick();
  assert.equal(releases.length, 2);
  assert.equal(idle, 1);
});

test("cancel aborts the active pass and discards queued refreshes", async () => {
  let started = 0;
  let release, signal;
  const queue = createDiscoveryQueue((currentSignal) => {
    started++;
    signal = currentSignal;
    return new Promise((resolve) => { release = resolve; });
  }, () => assert.fail("Canceled work must not update the idle state"));

  queue.request();
  queue.request(true);
  queue.cancel();
  assert.equal(signal.aborted, true);
  release();
  await tick();
  assert.equal(started, 1);
});
