# Molpha CLI

`molpha` is the TypeScript CLI for operating the Molpha Solana program.

## Setup

```bash
yarn install --frozen-lockfile
anchor build -p molpha    # the CLI reads the IDL this produces
yarn build:cli
yarn molpha --help
```

You also need a funded wallet and a reachable RPC. Global options, with their defaults:

| Option         | Default                                                              |
| -------------- | -------------------------------------------------------------------- |
| `--cluster`    | `localnet` (`localnet`, `devnet` or `mainnet`)                       |
| `--rpc`        | `ANCHOR_PROVIDER_URL`, else the cluster's public endpoint            |
| `--wallet`     | `ANCHOR_WALLET`, else `~/.config/solana/id.json`                     |
| `--program-id` | The cluster's entry in `Anchor.toml`                                 |
| `--idl`        | `target/idl/molpha.json`                                             |
| `--commitment` | `confirmed`                                                          |

## Command Groups

| Group | Commands |
|---|---|
| `init` | initialize protocol |
| `registry` | `register` \| `rotate-key` \| `rotation-digest` \| `update-endpoint` \| `deactivate` \| `withdraw-deposit` \| `set-policy` \| `set-admission-delay` \| `activate` \| `cancel` |
| `provider` | `register` \| `pop` \| `add-key` \| `revoke-key` \| `rotation-digest` \| `p2p-key` \| `eject` \| `show` \| `list` |
| `plan` | `add` \| `update` \| `show` |
| `subscription` | `subscribe` \| `extend` |
| `delegate` | `add` \| `remove` |
| `gateway` | `register` \| `deactivate` |
| `epoch` | `show` \| `finalize` \| `credit` \| `close` |
| `ticket` | `submit` \| `close` |
| `revenue` | `sweep-treasury` \| `withdraw-reserve` |
| `rewards` | `claim-node` |
| `attestation` | `sign` \| `submit` |
| `slash` | `inactivity` \| `offence` |
| `admin` | `update-config` |
| `account` | `protocol-config` \| `registry` \| `registry-version` \| `member` \| `provider-key` \| `plan` \| `subscription` \| `feed` \| `delegate` \| `gateway` \| `epoch` \| `ticket-marker` \| `secp-key` \| `punishment-case` |

## Example Flow

Initialize protocol state:

```bash
yarn molpha init \
  --withdrawal-cooldown-slots 432000 \
  --redundancy-buffer 2 \
  --minimum-node-deposit 1000000 \
  --reward-per-signature 10 \
  --max-settlement-delay-seconds 256 \
  --challenger-bounty-bps 500 \
  --x402-round-base 1000 \
  --min-signers 3 \
  --protocol-fee-bps 500 \
  --usdc-mint <MINT>
```

`init` must be signed by the program's upgrade authority: `--wallet` has to be the key that
`solana program show <PROGRAM_ID>` lists as the authority. The CLI checks this before sending, and
the program rejects anyone else with `NotUpgradeAuthority`. That wallet becomes the protocol
authority. Initialize before revoking the upgrade authority: an immutable program can no longer be
initialized.

`init` derives and creates the protocol treasury ATA from `protocol_config` + `usdc_mint`, and the
genesis epochs 0 and 1. The fee flags have no defaults. Epoch knobs default to a 1-day epoch,
6-hour ticket grace, a 2,000-ticket target, an 80% relative availability floor and 50 samples
(`--epoch-len-seconds`, `--ticket-grace-seconds`, `--target-tickets-per-epoch`,
`--min-availability-bps`, `--min-availability-samples`).

The genesis epochs also carry the ticket threshold. Size it for the load you expect with
`--expected-rounds-per-epoch <N>` (`2^64 * target / N`, clamped to the program's floor of 2^32), or
set it directly with `--initial-tau <u64|max>`. Without either, every round of the first two epochs
is a ticket (a warning is printed): the controller moves the threshold at most 8x per epoch with a
two-epoch lag, so a high-volume deployment that starts unsized pays one ticket transaction per round
for a whole epoch or more.

Run the keeper (finalize, credit, close and sweep, all permissionless) as a daemon:

```bash
yarn molpha keeper --interval-seconds 60 \
  --rpc-fallback https://rpc-2.example --priority-fee-micro-lamports 1000
yarn molpha keeper --once   # one pass; exits 2 when the epoch lifecycle is unhealthy
```

It logs one JSON object per line. Health signals: `no-open-epoch` (no epoch covers the cluster
time: rounds cannot be ticketed and income cannot be swept until an overdue epoch is finalized),
`finalize-overdue` (an epoch is more than `--finalize-overdue-seconds`, default 900, past its
ticket deadline: the ticket threshold only adapts in `finalize_epoch`) and `epoch-runway-low`
(the newest epoch ends within `--runway-seconds`, default 7200). Each pass finalizes epochs past
their ticket deadline in order (each finalize creates the account the next one needs), credits
finalized epochs, closes them after their evidence window, and sweeps the open epoch at most every
`--sweep-interval-seconds` (default 3600). The last sweep time is stored in
`~/.config/molpha/keeper/<program>-<wallet>.json` (override with `--state-file`) so `--once` cron
jobs and daemon restarts respect the interval. A failing endpoint is retried on the next
`--rpc-fallback` URL; a program error is not. Catch-up after an outage is two finalizes per pass.
Ticket-marker rent is returned by whoever created the markers (the gateway does it for its own);
`ticket close` closes one by hand.

Create a plan and subscribe:

```bash
yarn molpha plan add \
  --plan-type standard \
  --subscription-price 1000 \
  --max-signers 3 \
  --max-delegates 100

yarn molpha subscription subscribe --plan-id 1
```

Register the Molpha signer, which is the first member (id 0), then a node, and submit an
attestation. The first submit lazy-inits the feed:

```bash
yarn molpha provider register --molpha-signer --authority-wallet <SIGNER_KEYPAIR> \
  --secp-pubkey <HEX> --p2p-key <HEX_OR_BASE58> \
  --pop-sig-r <HEX> --pop-sig-s <HEX>

yarn molpha registry register \
  --secp-pubkey <COMPRESSED_SECP256K1_PUBKEY> \
  --pop-sig-r <32_BYTE_EVEN_NONCE_X_HEX> \
  --pop-sig-s <32_BYTE_RESPONSE_SCALAR_HEX>

yarn molpha attestation submit \
  --source-id <SOURCE_ID_HEX> \
  --registry-version 1 \
  --value <32_BYTE_HEX> \
  --timestamp 1700000123000 \
  --signer-count 1 \
  --signatures-required 1 \
  --signer-seed molpha-cli-e2e-signers
```

`--value` is the 32-byte signed value and the feed stores it as `value_kind = Value`. For a longer
value pass `--raw-value <hex>` (<= 256 bytes) instead: the CLI signs `keccak256(raw)` as the value,
submits the preimage as `raw_value`, and the feed stores the hash as `value_kind = Hash`.
`attestation submit --args <path>` takes the `SubmitAttestationArgs` JSON that `attestation sign`
prints under `submitArgs` (`{ attestation: { payload, signature }, rawValue, coalitionKey }`).
The signature is `{ nodeBitmap, providerKeyId, aggSigS, commitment }`: the bitmap in decimal or `0x`
hex, bit `i` for node slot `i`, and the provider key that signed too, `0` for none.
`coalitionKey` is the affine sum of the signers' secp256k1 keys. When it is missing, `submit` sums it
from the nodes' keys in the registry snapshot the attestation names and the key in the `ProviderKey`
it names. `ticket submit` always derives it that way, and
`slash offence` does too unless the offence JSON already carries `coalitionKeyA` / `coalitionKeyB`
(pair offences) or `coalitionKey` (unsolicited signing). A slash filing's accounts are the guilty
nodes only: the signers both attestations share, or the signers outside the selection.

Node PoP is generated off chain over
`keccak256("MOLPHA_NODE_POP_V1" || program_id || node_id)`. The CLI accepts only the
resulting signature, never the secp256k1 private key.

Rotate a node's signing key. A rotation needs two signatures over one digest, made off chain by the
node operator's own tooling: the node's current key, and a proof of possession by the new key.
`registry rotation-digest` prints the digest; `lib/signing/key-rotation.ts` (`signKeyRotation`) builds
both signatures from the two private keys. The command takes only signatures:

```bash
yarn molpha registry rotation-digest --new-secp-pubkey <NEW_COMPRESSED_SECP256K1_PUBKEY>

yarn molpha registry rotate-key \
  --new-secp-pubkey <NEW_COMPRESSED_SECP256K1_PUBKEY> \
  --old-sig-s <32_BYTE_HEX> \
  --old-sig-commitment <20_BYTE_HEX> \
  --pop-sig-r <32_BYTE_EVEN_NONCE_X_HEX> \
  --pop-sig-s <32_BYTE_RESPONSE_SCALAR_HEX>
```

`account registry-version` prints a snapshot and the node slots it uses.

The signer must be the node owner (`--node-owner-wallet` for a separate keypair). Commands that act
on a node find it by its owner; `--id` names one by member id, and is needed when an owner runs
several. A node can rotate once per `max_settlement_delay_seconds`; each rotation creates a new registry version, so peers
that cache the node list must refresh. `registry show` prints, for each node, the key that
version verifies it with (`signingKey`); `registry node` prints the key it holds now.

Change a provider's key, or the Molpha signer's (`--id 0`), in two steps. The digest and signatures
are made as for a node; the wallet is the provider's authority:

```bash
yarn molpha provider rotation-digest --id <MEMBER_ID> --new-secp-pubkey <NEW_COMPRESSED_SECP256K1_PUBKEY>
yarn molpha provider add-key --id <MEMBER_ID> \
  --new-secp-pubkey <NEW_COMPRESSED_SECP256K1_PUBKEY> \
  --old-sig-s <32_BYTE_HEX> --old-sig-commitment <20_BYTE_HEX> \
  --pop-sig-r <32_BYTE_EVEN_NONCE_X_HEX> --pop-sig-s <32_BYTE_RESPONSE_SCALAR_HEX>

# Both keys work now. Once every chain has the new key and the signer uses it:
yarn molpha provider revoke-key --id <MEMBER_ID> --key-id <OLD_KEY_ID>
```

For a stolen key, `add-key --revoke-current` does both in one transaction.

Inspect accounts:

```bash
yarn molpha account feed --source-id <SOURCE_ID_HEX> --signatures-required 1
yarn molpha account gateway --authority <GATEWAY_AUTHORITY>
yarn molpha account epoch --epoch 0
yarn molpha account ticket-marker --ticket-id <32_BYTE_HEX>
```

Update protocol config (authority only; omitted fields keep current on-chain values):

```bash
yarn molpha admin update-config --min-availability-bps 7500 --target-tickets-per-epoch 4000
```

Gateway, income and epoch rewards:

```bash
yarn molpha gateway register --gateway-authority <GATEWAY_AUTHORITY> --ip 10.0.0.1 --port 8080

# Permissionless: x402 payments and subscriptions land in the treasury (x402 payTo); book
# unswept income into the epoch open now (found automatically).
yarn molpha revenue sweep-treasury

# Submit a sampled round. The gateway's dispatch signature over the round is required; the CLI
# checks the lottery locally and derives roster hints and the coalition key.
yarn molpha ticket submit \
  --source-id <SOURCE_ID_HEX> \
  --timestamp 1700000123000 \
  --signatures-required 3 \
  --registry-version 1 \
  --value <32_BYTE_HEX> \
  --agg-sig ./signature.json \
  --epoch 0 \
  --gateway-authority <GATEWAY_AUTHORITY> \
  --dispatch-sig <64_BYTE_HEX>

# After end + ticket_grace: freeze weights, create epoch + 2, credit every weighted node.
yarn molpha epoch finalize --epoch 0
yarn molpha epoch credit --epoch 0
yarn molpha rewards claim-node

# One epoch length later: roll the residual forward and reclaim rent.
yarn molpha epoch close --epoch 0
yarn molpha ticket close --ticket-id <32_BYTE_HEX>

# Protocol authority: withdraw protocol fees and slashing proceeds.
yarn molpha revenue withdraw-reserve --amount <AMOUNT> --destination <USDC_ACCOUNT>
```

Node deposits retain their cooldown exit path:

```bash
# Run after registry deactivate and the node's cooldown.
yarn molpha registry withdraw-deposit

# Permissionless freeze of a node below the availability floor of a finalized epoch.
yarn molpha slash inactivity --epoch 0 --node-owner <NODE_OWNER>

# File any offence from IDL-shaped JSON (`{ equivocation | unsolicitedSigning | commitmentReuse | nonceReuse | inactivity }`).
# The CLI derives the PunishmentCase PDA from the evidence hash; pass --evidence-hash to assert it.
# Evidence against a superseded registry version expires one max_settlement_delay_seconds window
# after that version's grace ends.
yarn molpha slash offence --args ./offence.json
yarn molpha account punishment-case --evidence-hash <32_BYTE_HEX>

# Restore a frozen node after its freeze window (anyone), or earlier as protocol authority.
yarn molpha registry activate --node-owner <NODE_OWNER>

# Protocol authority: deactivate the target gateway immediately.
yarn molpha gateway deactivate --gateway-authority <GATEWAY_AUTHORITY>
```

Deactivation stops the gateway's dispatch signatures from admitting tickets immediately.

### Admission delay

```bash
# How long a registration waits. With 0 (the default) `register` also activates the member, in the
# same transaction.
yarn molpha registry set-admission-delay --seconds 172800

# With a delay: anyone admits a waiting member once its time has passed; its owner or
# the protocol authority can withdraw it before that.
yarn molpha registry activate --id <MEMBER_ID>
yarn molpha registry cancel --id <MEMBER_ID>
```

### Registry policy

```bash
# What registry versions are published with; an omitted value stays as it is.
yarn molpha registry set-policy --min-signers 4 --redundancy-buffer 3
```

A new `--min-signers` publishes a registry version. A new `--redundancy-buffer` alone publishes
nothing and applies from the next one. Rounds of an older version keep the `min_signers` it was
published with.

## Notes

- Seeds match the current program: `molpha_config`, `molpha_registry`, `molpha_member`, `molpha_feed`,
  `molpha_gateway`, `molpha_epoch`, `molpha_ticket`, etc.
- Feed PDA is `[molpha_feed, source_id, signatures_required, submitter]`. A ticket creates a
  marker keyed by round identity `(source_id, signatures_required, timestamp)`.
- Feeds are created via `init_if_needed` inside `submit_attestation`. `source_id` is a caller-provided
  32-byte identifier.
- USDC accounts are always canonical ATAs derived by the CLI. Reward ATAs are created by the
  program when missing; funded source ATAs must already exist. `slash` creates the reporter USDC
  ATA as a pre-instruction if needed (the program itself does not).
- Subscription payment uses monthly `subscribe` / `extend`.
- Subscription round quotas and delegate request limits are enforced by the gateway at admission;
  nothing on chain consumes them.
- `ticket submit` needs the dispatch signature immediately before the ticket instruction. Pass
  `--dispatch-sig` (from the gateway), or `--gateway-wallet` to sign locally in tests.

Epoch parameters apply to epochs created after an update; existing epochs keep theirs. The
`min_signers` floor of a feed submission or a ticket is the one of the registry version it names.
Updates preserve omitted values.

`init` and `admin update-config` require positive withdrawal cooldown, attestation delay, and node deposit.
Epoch length is 3,600 s to 30 days with a positive grace shorter than the epoch; the ticket target
is 1–8,191; the availability floor is 0–10,000 bps with at least one sample; gateway plus protocol
fee is at most 10,000 bps; challenger bounty is 0–10,000. For `init` and
`registry set-policy`, minimum signers is 3–255 and the redundancy buffer 1–8. Zero reward and base price are allowed. Slot/timestamp deadlines and
the base price plus rewards for 256 signers must not overflow. The CLI checks static
bounds before sending; the program also checks deadlines against its current clock.

Run the CLI tests with `yarn test:cli`.
