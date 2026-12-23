const assert = require("node:assert/strict");
const { test } = require("node:test");
const {
  decodeRegistryNodes,
  registrySpace,
  REGISTRY_HEADER_LEN,
  REGISTRY_NODE_LEN,
} = require("../dist/lib/registry");
const { registryNode } = require("../dist/lib/signing/attestation");

/** Raw registry account bytes for `count` nodes. */
function registryData(count) {
  const data = Buffer.alloc(registrySpace(count));
  for (let slot = 0; slot < count; slot += 1) {
    const start = REGISTRY_HEADER_LEN + slot * REGISTRY_NODE_LEN;
    data.writeUInt32LE(0x0102_0300 + slot, start);
    data.fill(0x40 + slot, start + 4, start + 36); // x
    data.fill(0x80 + slot, start + 36, start + 68); // y
  }
  return data;
}

// Shared with `molpha-tests/tests/encoding.rs::registry_layout_matches_the_verifier`.
test("a registry account is a 64-byte header and 68 bytes per node", () => {
  assert.equal(registrySpace(0), 64);
  assert.equal(registrySpace(1), 132);
  assert.equal(registrySpace(13), 948);
  assert.equal(registrySpace(64), 4_416);
});

test("nodes are decoded from the raw account in slot order", () => {
  const nodes = decodeRegistryNodes(registryData(3), 3);
  assert.equal(nodes.length, 3);
  nodes.forEach((node, slot) => {
    assert.equal(node.memberId, 0x0102_0300 + slot);
    assert.deepEqual(node.x, new Uint8Array(32).fill(0x40 + slot));
    assert.deepEqual(node.y, new Uint8Array(32).fill(0x80 + slot));
  });
  assert.deepEqual(decodeRegistryNodes(registryData(0), 0), []);
  assert.equal(registryNode({ nodeCount: 3, nodes }, 2).memberId, 0x0102_0302);
});

test("a malformed registry account is refused", () => {
  assert.throws(() => decodeRegistryNodes(new Uint8Array(63), 0), /63 bytes/);
  // A table that ends mid-record, or that is not the length the header claims.
  assert.throws(
    () => decodeRegistryNodes(registryData(2).subarray(0, 199), 2),
    /199 bytes/,
  );
  assert.throws(() => decodeRegistryNodes(registryData(2), 1), /200 bytes/);
  assert.throws(() => decodeRegistryNodes(registryData(2), 3), /200 bytes/);
});

test("the admission delay in force follows the program: a lower one applies only once due", () => {
  const { admissionDelayAt } = require("../dist/lib/registry");
  const policy = (delaySeconds, nextDelaySeconds, nextEffectiveAt) => ({
    delaySeconds,
    nextDelaySeconds,
    nextEffectiveAt,
  });
  assert.equal(admissionDelayAt(policy(60, 0, 0), 1e9), 60);
  assert.equal(admissionDelayAt(policy(60, 5, 200), 199), 60);
  assert.equal(admissionDelayAt(policy(60, 5, 200), 200), 5);
  assert.equal(admissionDelayAt(policy(60, 0, 200), 200), 0);
});
