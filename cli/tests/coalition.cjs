const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { BorshInstructionCoder } = require("@coral-xyz/anchor");
const { convertIdlToCamelCase } = require("@coral-xyz/anchor/dist/cjs/idl.js");
const { etc, Point, CURVE } = require("@noble/secp256k1");
const {
  bitmapBits,
  deriveSignersBitmap,
  generateE2eSignerMaterialFromSeed,
  signE2eAttestation,
} = require("../dist/lib/signing/attestation");
const {
  coalitionKeyForSigners,
  coalitionKeyFromPoint,
  withOffenceCoalitionKeys,
} = require("../dist/lib/coalition");
const {
  offenceArg,
  offenceSigners,
  remainingBitsFromOffence,
} = require("../dist/lib/slash");

const bytes = (length, fill) => Array(length).fill(fill);

function attestation(nodeBitmap, providerKeyId = 0) {
  return {
    payload: {
      value: bytes(32, 1),
      sourceId: bytes(32, 2),
      registryVersion: 3,
      signaturesRequired: 2,
      timestamp: 1_700_000_000_000,
    },
    signature: {
      aggSigS: bytes(32, 4),
      commitment: bytes(20, 5),
      nodeBitmap,
      providerKeyId,
    },
  };
}

test("signed submit args carry the signers' affine key sum", () => {
  const material = generateE2eSignerMaterialFromSeed("coalition-key", 5);
  const signed = signE2eAttestation(
    3,
    material,
    5,
    Uint8Array.from(bytes(32, 7)),
    {
      value: Uint8Array.from(bytes(32, 9)),
      timestamp: 1_700_000_000_000,
    },
  );

  // Independent derivation: (Σ sk)·G rather than Σ (sk·G).
  const secret = material.privKeys.reduce(
    (acc, sk) => (acc + sk) % CURVE.n,
    0n,
  );
  const expected = Point.BASE.multiply(secret).toAffine();
  assert.deepEqual(signed.submitArgs.coalitionKey, {
    x: Array.from(etc.numberToBytesBE(expected.x)),
    y: Array.from(etc.numberToBytesBE(expected.y)),
  });
  assert.throws(() => coalitionKeyFromPoint(Point.ZERO), /infinity/);
});

test("pair offences need two keys, unsolicited signing one, the rest none", () => {
  const pair = {
    attestationA: attestation(0b011),
    attestationB: attestation(0b110, 9),
  };
  assert.deepEqual(offenceSigners({ equivocation: pair }), [
    ["coalitionKeyA", { nodeBitmap: 0b011n, providerKeyId: 0 }],
    ["coalitionKeyB", { nodeBitmap: 0b110n, providerKeyId: 9 }],
  ]);
  assert.deepEqual(
    offenceSigners({ commitmentReuse: pair }).map(([field]) => field),
    ["coalitionKeyA", "coalitionKeyB"],
  );
  assert.deepEqual(
    offenceSigners({
      unsolicitedSigning: { attestation: attestation(1) },
    }).map(([field]) => field),
    ["coalitionKey"],
  );
  assert.deepEqual(
    offenceSigners({
      inactivity: { registryVersion: 1, nodeIndex: 0 },
    }),
    [],
  );
});

test("supplied offence keys are parsed in place and never summed from the registry", () => {
  // An empty registry: summing the signers' keys from it would throw, so a filled key proves
  // the supplied one was used.
  const registry = { nodeCount: 0, nodes: [] };
  const offence = {
    equivocation: {
      attestationA: attestation(1),
      attestationB: attestation(2),
      coalition_key_a: { x: `0x${"11".repeat(32)}`, y: bytes(32, 0x22) },
      coalitionKeyB: { x: bytes(32, 0x33), y: `0x${"44".repeat(32)}` },
    },
  };
  const filled = withOffenceCoalitionKeys(registry, offence);
  assert.deepEqual(filled.equivocation.coalitionKeyA, {
    x: bytes(32, 0x11),
    y: bytes(32, 0x22),
  });
  assert.deepEqual(filled.equivocation.coalitionKeyB, {
    x: bytes(32, 0x33),
    y: bytes(32, 0x44),
  });
  assert.equal(filled.equivocation.coalition_key_a, undefined);
});

/** A registry snapshot whose node `i` signs with private key `i + 1`. */
function snapshot(count) {
  const nodes = [];
  const points = [];
  for (let i = 0; i < count; i += 1) {
    const point = Point.BASE.multiply(BigInt(i + 1));
    const { x, y } = point.toAffine();
    points.push(point);
    nodes.push({
      memberId: i + 1,
      x: Array.from(etc.numberToBytesBE(x)),
      y: Array.from(etc.numberToBytesBE(y)),
    });
  }
  return { registry: { nodeCount: count, nodes }, points };
}

const xy = (point) => {
  const { x, y } = point.toAffine();
  return { x: etc.numberToBytesBE(x), y: etc.numberToBytesBE(y) };
};

test("a coalition key is summed from the snapshot's node keys and the provider key", () => {
  const { registry, points } = snapshot(4);
  const nodes = points[0].add(points[1]).add(points[3]);
  assert.deepEqual(
    coalitionKeyForSigners(registry, 0b1011n),
    coalitionKeyFromPoint(nodes),
  );
  const provider = Point.BASE.multiply(77n);
  assert.deepEqual(
    coalitionKeyForSigners(registry, 0b1011n, xy(provider)),
    coalitionKeyFromPoint(nodes.add(provider)),
  );

  // A signer outside the snapshot, or no signer at all, has no key.
  assert.throws(
    () => coalitionKeyForSigners(registry, 0b10000n),
    /outside node_count/,
  );
  assert.throws(() => coalitionKeyForSigners(registry, 0n), /no signers/);
});

test("missing offence keys are filled from the evidence registry and the provider keys", () => {
  const { registry, points } = snapshot(3);
  const provider = Point.BASE.multiply(77n);
  const nodes = points[0].add(points[2]);
  const fill = (providerKeyId, keys) =>
    withOffenceCoalitionKeys(
      registry,
      {
        unsolicitedSigning: { attestation: attestation(0b101, providerKeyId) },
      },
      keys,
    ).unsolicitedSigning.coalitionKey;
  assert.deepEqual(fill(0), coalitionKeyFromPoint(nodes));
  const keys = new Map([[9, xy(provider)]]);
  assert.deepEqual(fill(9, keys), coalitionKeyFromPoint(nodes.add(provider)));
  assert.throws(() => fill(8, keys), /provider key 8 is unknown/);
});

test("slash accounts are the guilty nodes only", () => {
  const registry = { nodeCount: 8, redundancyBuffer: 2 };
  // Equivocation and commitment reuse convict the signers both attestations share.
  const pair = {
    attestationA: attestation(0b00111100),
    attestationB: attestation(0b01111000),
  };
  assert.deepEqual(
    remainingBitsFromOffence({ equivocation: pair }, registry),
    [3, 4, 5],
  );
  assert.deepEqual(
    remainingBitsFromOffence({ commitmentReuse: pair }, registry),
    [3, 4, 5],
  );

  // Nonce reuse and inactivity name one node.
  assert.deepEqual(
    remainingBitsFromOffence({ nonceReuse: { nodeIndex: 6 } }, registry),
    [6],
  );
  assert.deepEqual(
    remainingBitsFromOffence(
      { inactivity: { registryVersion: 1, nodeIndex: 2 } },
      registry,
    ),
    [2],
  );

  // Unsolicited signing convicts the signers outside the derived selection.
  const duty = attestation(0);
  const selection = bitmapBits(
    deriveSignersBitmap(
      Uint8Array.from(duty.payload.sourceId),
      duty.payload.registryVersion,
      registry.nodeCount,
      duty.payload.signaturesRequired,
      registry.redundancyBuffer,
      duty.payload.timestamp,
    ),
  );
  const outsider = [0, 1, 2, 3, 4, 5, 6, 7].find(
    (bit) => !selection.includes(bit),
  );
  const signed = (1n << BigInt(outsider)) | (1n << BigInt(selection[0]));
  const guilty = remainingBitsFromOffence(
    {
      unsolicitedSigning: {
        attestation: {
          ...duty,
          signature: { ...duty.signature, nodeBitmap: signed },
        },
      },
    },
    registry,
  );
  assert.deepEqual(guilty, [outsider]);
});

test("a provider round is policed by its node quorum, and the provider never accused", () => {
  const registry = { nodeCount: 8, redundancyBuffer: 2 };
  const duty = attestation(0);
  const draw = (quorum) =>
    bitmapBits(
      deriveSignersBitmap(
        Uint8Array.from(duty.payload.sourceId),
        duty.payload.registryVersion,
        registry.nodeCount,
        quorum,
        registry.redundancyBuffer,
        duty.payload.timestamp,
      ),
    );
  const nodeDraw = draw(duty.payload.signaturesRequired - 1);
  // A node the wire threshold would have drawn and the node quorum does not.
  const outsider = draw(duty.payload.signaturesRequired).find(
    (bit) => !nodeDraw.includes(bit),
  );
  assert.notEqual(outsider, undefined);

  const signed = (1n << BigInt(outsider)) | (1n << BigInt(nodeDraw[0]));
  const guilty = remainingBitsFromOffence(
    {
      unsolicitedSigning: {
        attestation: {
          ...duty,
          signature: {
            ...duty.signature,
            nodeBitmap: signed,
            providerKeyId: 9,
          },
        },
      },
    },
    registry,
  );
  assert.deepEqual(guilty, [outsider]);
});

// The on-chain variants are tuples and Anchor writes zeros for what it does not recognise, so what is
// sent is decoded again and compared.
const idlFile = path.join(__dirname, "../../target/idl/molpha.json");
test(
  "an offence file reaches the program as written, whatever form its numbers take",
  { skip: !fs.existsSync(idlFile) },
  () => {
    const idl = convertIdlToCamelCase(
      JSON.parse(fs.readFileSync(idlFile, "utf8")),
    );
    const coder = new BorshInstructionCoder(idl);
    const roundTrip = (offence) =>
      coder.decode(
        coder.encode("slashOffence", { offence: offenceArg(offence) }),
      ).data.offence;

    const { inactivity } = roundTrip({
      inactivity: {
        epoch: 7,
        roster_slot: 2,
        registryVersion: 3,
        nodeIndex: 4,
      },
    });
    assert.equal(inactivity[0].epoch.toString(), "7");
    assert.deepEqual(
      [
        inactivity[0].rosterSlot,
        inactivity[0].registryVersion,
        inactivity[0].nodeIndex,
      ],
      [2, 3, 4],
    );

    const nodeBitmap = "0x8000000000000001";
    const key = { x: `0x${"11".repeat(32)}`, y: bytes(32, 0x22) };
    const { equivocation } = roundTrip({
      equivocation: {
        attestationA: attestation(nodeBitmap, 9),
        attestation_b: attestation("9223372036854775809"),
        coalitionKeyA: key,
        coalitionKeyB: key,
      },
    });
    const evidence = equivocation[0];
    for (const sent of [evidence.attestationA, evidence.attestationB]) {
      assert.equal(sent.signature.nodeBitmap.toString(), "9223372036854775809");
      assert.equal(sent.payload.timestamp.toString(), "1700000000000");
      assert.deepEqual([...sent.signature.aggSigS], bytes(32, 4));
    }
    assert.equal(evidence.attestationA.signature.providerKeyId, 9);
    assert.deepEqual([...evidence.coalitionKeyA.x], bytes(32, 0x11));
  },
);
