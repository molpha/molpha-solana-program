const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { CURVE, etc, Point } = require("@noble/secp256k1");
const { keccak_256 } = require("@noble/hashes/sha3.js");
const { PublicKey } = require("@solana/web3.js");

const {
  findKeyXClaimPda,
  findMemberPda,
  findProviderKeyPda,
} = require("../dist/lib/pdas");
const { coalitionKeyForSigners } = require("../dist/lib/coalition");
const { activeKeyIds } = require("../dist/lib/provider-keys");
const { nodeOfOwner } = require("../dist/lib/members");
const { deriveKeyRotationDigest } = require("../dist/lib/signing/key-rotation");
const {
  attestationSelection,
  computeMessageHash,
  deriveSignersBitmap,
  nodeQuorum,
} = require("../dist/lib/signing/attestation");
const {
  deriveNodePopMessage,
  secp256k1PublicKeyCompressed,
  signNodePop,
} = require("../dist/lib/signing/node-pop");
const { deriveNodeId } = require("../dist/lib/ids");

const hex = (bytes) => Buffer.from(bytes).toString("hex");

// The shared vectors (`molpha-verifier/tests/fixtures/provider_keys.vectors`), signed by an independent
// Python signer. Every round they accept has to verify against the message hash and the key sum this
// CLI computes; a round with a wrong signature must not.
test("the message hash and the coalition key match the verifier's provider-key vectors", () => {
  const rows = fs
    .readFileSync(
      path.join(__dirname, "fixtures", "provider_keys.vectors"),
      "utf8",
    )
    .split("\n")
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => line.split(" "));
  const of = (kind) => rows.filter((row) => row[0] === kind);
  const unhex = (value) => Uint8Array.from(Buffer.from(value, "hex"));
  const [[, value, sourceId]] = of("payload");
  const keys = new Map(
    of("key").map(([, id, , x, y]) => [
      Number(id),
      { x: unhex(x), y: unhex(y) },
    ]),
  );
  const registries = new Map(
    of("registry").map(([, name, version, , nodeCount]) => [
      name,
      {
        version: Number(version),
        nodeCount: Number(nodeCount),
        nodes: Array.from({ length: Number(nodeCount) }, () => ({
          memberId: 0,
          x: new Uint8Array(32),
          y: new Uint8Array(32),
        })),
      },
    ]),
  );
  for (const [, name, slot, memberId, x, y] of of("record"))
    registries.get(name).nodes[Number(slot)] = {
      memberId: Number(memberId),
      x: unhex(x),
      y: unhex(y),
    };

  const verdicts = { ok: 0, InvalidAggregateSignature: 0 };
  for (const row of of("case")) {
    const [, name, registryName, timestamp, required, bitmap] = row;
    const [providerKeyId, s, commitment, , verdict] = row.slice(6);
    if (!(verdict in verdicts)) continue;
    // A scalar out of range is refused before anything is summed.
    const scalar = etc.bytesToNumberBE(unhex(s));
    if (scalar === 0n || scalar >= CURVE.n) {
      assert.equal(verdict, "InvalidAggregateSignature", name);
      continue;
    }
    const registry = registries.get(registryName);
    const nodeBitmap = BigInt(`0x${bitmap}`);
    const key = coalitionKeyForSigners(
      registry,
      nodeBitmap,
      keys.get(Number(providerKeyId)),
    );
    const message = computeMessageHash({
      value: unhex(value),
      sourceId: unhex(sourceId),
      registryVersion: registry.version,
      signaturesRequired: Number(required),
      timestamp: Number(timestamp),
      nodeBitmap,
      providerKeyId: Number(providerKeyId),
    });
    const point = Point.fromAffine({
      x: etc.bytesToNumberBE(Uint8Array.from(key.x)),
      y: etc.bytesToNumberBE(Uint8Array.from(key.y)),
    });
    const challenge =
      etc.bytesToNumberBE(
        keccak_256(
          Uint8Array.from([
            ...key.x,
            key.y[31] & 1,
            ...message,
            ...unhex(commitment),
          ]),
        ),
      ) % CURVE.n;
    const nonce = Point.BASE.multiply(scalar).add(
      point.multiply(challenge).negate(),
    );
    const address = keccak_256(nonce.toRawBytes(false).subarray(1)).slice(12);
    assert.equal(hex(address) === commitment, verdict === "ok", name);
    verdicts[verdict] += 1;
  }
  assert.ok(verdicts.ok >= 10 && verdicts.InvalidAggregateSignature >= 1);
});

test("members and provider keys are found by their number alone, u32 LE", () => {
  const programId = new PublicKey(
    "dzemhcTeUnUEhDcyUssWP8GfcMCYwKezVg4U1hvdEJe",
  );
  const number = 0x0102_0304;
  const le = Buffer.from([4, 3, 2, 1]);
  for (const [find, seed] of [
    [findMemberPda, "molpha_member"],
    [findProviderKeyPda, "molpha_provider_key"],
  ]) {
    const expected = PublicKey.findProgramAddressSync(
      [Buffer.from(seed), le],
      programId,
    )[0];
    assert.ok(find(programId, number)[0].equals(expected), seed);
  }
});

test("a member's active keys are its nonzero key ids", () => {
  assert.deepEqual(activeKeyIds({ providerKeyIds: [0, 0] }), []);
  assert.deepEqual(activeKeyIds({ providerKeyIds: [0, 5] }), [5]);
  assert.deepEqual(activeKeyIds({ providerKeyIds: [2, 5] }), [2, 5]);
});

test("the key claim is on the x coordinate: a key and its negation share it", () => {
  const programId = new PublicKey(
    "dzemhcTeUnUEhDcyUssWP8GfcMCYwKezVg4U1hvdEJe",
  );
  const x = new Uint8Array(32).fill(0x33);
  const even = Uint8Array.from([0x02, ...x]);
  const odd = Uint8Array.from([0x03, ...x]);
  const [a] = findKeyXClaimPda(programId, even);
  const [b] = findKeyXClaimPda(programId, odd);
  const [c] = findKeyXClaimPda(programId, x);
  assert.ok(a.equals(b) && a.equals(c));
  assert.throws(() => findKeyXClaimPda(programId, new Uint8Array(31)));
});

// A provider proves possession like a node: the node PoP over the node id of the provider authority,
// and its key. `provider pop` derives the key, the node id and the proof in that order.
test("the provider proof of possession is the node one over the authority's node id", () => {
  const programId = new PublicKey(
    "dzemhcTeUnUEhDcyUssWP8GfcMCYwKezVg4U1hvdEJe",
  );
  const authority = new PublicKey(new Uint8Array(32).fill(0x42));
  const secret = new Uint8Array(32).fill(0x11);
  const key = secp256k1PublicKeyCompressed(secret);
  const nodeId = deriveNodeId(authority, key);
  const pop = signNodePop({
    programId,
    nodeId,
    secp256k1PrivateKey: secret,
    nonce: new Uint8Array(32).fill(0x22),
  });
  assert.equal(hex(pop.secp256k1PubkeyCompressed), hex(key));
  assert.equal(
    hex(key),
    "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
  );
  // The node id, and so the message, binds the authority and the key.
  const other = deriveNodeId(new PublicKey(new Uint8Array(32).fill(1)), key);
  assert.notEqual(
    hex(deriveNodePopMessage(programId, nodeId)),
    hex(deriveNodePopMessage(programId, other)),
  );
  assert.notEqual(
    hex(nodeId),
    hex(deriveNodeId(authority, new Uint8Array(33).fill(0x02))),
  );
});

test("a provider round is drawn by its node quorum, one less than the wire threshold", () => {
  assert.equal(nodeQuorum(5, 0), 5);
  assert.equal(nodeQuorum(5, 9), 4);
  const sourceId = new Uint8Array(32).fill(2);
  const registry = { nodeCount: 20, redundancyBuffer: 2 };
  const drawn = (quorum) =>
    deriveSignersBitmap(sourceId, 3, 20, quorum, 2, 1_700_000_000_000);
  const selected = (providerKeyId) =>
    attestationSelection(
      sourceId,
      3,
      registry,
      5,
      1_700_000_000_000,
      providerKeyId,
    );
  assert.notEqual(drawn(4), drawn(5));
  assert.equal(selected(0), drawn(5));
  assert.equal(selected(9), drawn(4));
});

// A live run found `provider register` sending 32 zero bytes: the CLI named the argument `p2pKey`, but
// Anchor derives `p2PKey` from the IDL's `p2p_key`, and the encoder serialises an unknown name as zeros
// without an error. The program then refuses the key as InvalidP2pKey.
test("a provider registration carries the p2p key under the name Anchor derives", () => {
  const idlPath = path.join(__dirname, "../../target/idl/molpha.json");
  if (!fs.existsSync(idlPath)) return; // `anchor build` writes the IDL
  const { AnchorProvider, Program } = require("@coral-xyz/anchor");
  const { Connection } = require("@solana/web3.js");
  const { registerProviderArgs } = require("../dist/commands/provider");
  const wallet = {
    publicKey: PublicKey.default,
    signTransaction: async (tx) => tx,
    signAllTransactions: async (txs) => txs,
  };
  const program = new Program(
    JSON.parse(fs.readFileSync(idlPath, "utf8")),
    new AnchorProvider(new Connection("http://127.0.0.1:1"), wallet, {}),
  );
  const p2pKey = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const args = registerProviderArgs({
    p2pKey,
    secpPubkey: new Uint8Array(33).fill(2),
    popSigR: new Uint8Array(32).fill(3),
    popSigS: new Uint8Array(32).fill(4),
  });
  // discriminator 8, endpoint tag 1 (1 = Provider), p2p key 32, signing key 33.
  const data = program.coder.instruction.encode("registerNode", { args });
  assert.equal(data[8], 1);
  assert.deepEqual([...data.subarray(9, 41)], [...p2pKey]);
  assert.deepEqual([...data.subarray(41, 74)], new Array(33).fill(2));
  // The Molpha signer is the same argument with the third endpoint kind.
  const signer = program.coder.instruction.encode("registerNode", {
    args: registerProviderArgs({
      p2pKey,
      secpPubkey: new Uint8Array(33).fill(2),
      popSigR: new Uint8Array(32).fill(3),
      popSigS: new Uint8Array(32).fill(4),
      molphaSigner: true,
    }),
  });
  assert.equal(signer[8], 2);
  assert.deepEqual([...signer.subarray(9)], [...data.subarray(9)]);
  // The spelling the CLI used before serialises as zeros: the failure this test exists to prevent.
  const wrong = program.coder.instruction.encode("registerNode", {
    args: {
      ...args,
      endpoint: { provider: { p2pKey: Array.from(p2pKey) } },
    },
  });
  assert.deepEqual([...wrong.subarray(9, 41)], new Array(32).fill(0));
});

const idlFile = path.join(__dirname, "../../target/idl/molpha.json");

test("one member account serves every kind and every registry instruction", () => {
  if (!fs.existsSync(idlFile)) return; // `anchor build` writes the IDL
  const idl = JSON.parse(fs.readFileSync(idlFile, "utf8"));
  for (const gone of [
    "register_molpha_signer",
    "start_root_chain",
    "extend_registry",
    "activate_addition",
    "reinstate_node",
  ])
    assert.ok(!idl.instructions.some((i) => i.name === gone), gone);
  for (const name of [
    "register_node",
    "activate_member",
    "cancel_addition",
    "rotate_node_key",
    "update_node_endpoint",
    "deactivate_node",
    "add_provider_key",
    "revoke_provider_key",
  ]) {
    const ix = idl.instructions.find((i) => i.name === name);
    const member = ix.accounts.find((a) => a.name === "member");
    assert.ok(member && !member.optional, `${name} takes one member`);
    for (const old of ["node", "provider", "pending_addition"])
      assert.ok(!ix.accounts.some((a) => a.name === old), `${name}.${old}`);
  }
  const accounts = idl.accounts.map((a) => a.name);
  assert.ok(accounts.includes("Member"));
  assert.ok(accounts.includes("ProviderKey"));
  for (const gone of ["Node", "Provider", "PendingAddition", "AdmissionPolicy"])
    assert.ok(!accounts.includes(gone), gone);
  const kinds = idl.types.find((t) => t.name === "MemberKind").type.variants;
  assert.deepEqual(
    kinds.map((k) => k.name),
    ["Node", "Provider", "MolphaSigner"],
  );
});

test("an owner names its node, unless it runs several", () => {
  const owner = new PublicKey(new Uint8Array(32).fill(1));
  const other = new PublicKey(new Uint8Array(32).fill(2));
  const entry = (id, kind, status, authority = owner) => ({
    address: PublicKey.default,
    id,
    member: { kind: { [kind]: {} }, status: { [status]: {} }, authority },
  });
  const members = [
    entry(0, "molphaSigner", "active"),
    entry(1, "provider", "active"),
    entry(2, "node", "deactivated"),
    entry(3, "node", "frozen"),
    entry(4, "node", "active", other),
  ];
  // The node still in play, not the one that left, nor a provider of the same owner.
  assert.equal(nodeOfOwner(members, owner).id, 3);
  assert.equal(nodeOfOwner(members, other).id, 4);
  // A node that left is found while it is the only one: its deposit is still there.
  assert.equal(nodeOfOwner(members.slice(0, 3), owner).id, 2);
  assert.throws(
    () => nodeOfOwner([...members, entry(5, "node", "active")], owner),
    /nodes 2, 3, 5: name one with --id/,
  );
  assert.throws(() => nodeOfOwner(members.slice(0, 2), owner), /No node/);
});

test("the rotation digest is bound to the account that rotates", () => {
  if (!fs.existsSync(idlFile)) return;
  const programId = new PublicKey(
    JSON.parse(fs.readFileSync(idlFile, "utf8")).address,
  );
  const newKey = new Uint8Array(33).fill(2);
  const [member] = findMemberPda(programId, 1);
  const [other] = findMemberPda(programId, 2);
  const a = deriveKeyRotationDigest(programId, member, newKey);
  assert.equal(a.length, 32);
  assert.notDeepEqual(
    [...a],
    [...deriveKeyRotationDigest(programId, other, newKey)],
  );
});

// `provider p2p-key` sends `update_node_endpoint` with the variant of the member's own kind (the
// program refuses another): tag 1 for a provider, 2 for the Molpha signer, then the key.
test("a p2p key update is update_node_endpoint with the member's kind of endpoint", () => {
  if (!fs.existsSync(idlFile)) return;
  const { AnchorProvider, Program } = require("@coral-xyz/anchor");
  const { Connection } = require("@solana/web3.js");
  const idl = JSON.parse(fs.readFileSync(idlFile, "utf8"));
  assert.ok(
    !idl.instructions.some((i) => i.name === "update_provider_p2p_key"),
  );
  const program = new Program(
    idl,
    new AnchorProvider(
      new Connection("http://127.0.0.1:1"),
      {
        publicKey: PublicKey.default,
        signTransaction: async (tx) => tx,
        signAllTransactions: async (txs) => txs,
      },
      {},
    ),
  );
  const p2pKey = Array.from({ length: 32 }, (_, i) => i + 7);
  const { providerEndpoint } = require("../dist/commands/provider");
  const { variantName } = require("../dist/lib/members");
  for (const [kind, tag] of [
    [{ provider: {} }, 1],
    [{ molphaSigner: {} }, 2],
  ]) {
    const data = program.coder.instruction.encode("updateNodeEndpoint", {
      endpoint: providerEndpoint(variantName(kind), p2pKey),
    });
    assert.deepEqual([...data.subarray(8)], [tag, ...p2pKey]);
  }
  assert.throws(() => providerEndpoint("node", p2pKey), /no p2p key/);
  const node = program.coder.instruction.encode("updateNodeEndpoint", {
    endpoint: { node: { ip: [10, 0, 0, 1], port: 8080 } },
  });
  assert.deepEqual([...node.subarray(8)], [0, 10, 0, 0, 1, 0x90, 0x1f]);
});
