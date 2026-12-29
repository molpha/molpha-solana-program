# Dev redeploy

After every merge to `dev`, [`deploy-dev.yml`](../../.github/workflows/deploy-dev.yml) replaces the whole
dev deployment. The program ID stays `dzemhcTeUnUEhDcyUssWP8GfcMCYwKezVg4U1hvdEJe`; everything else is
new, so no change to an account layout ever needs a migration.

| Job | What it does |
|---|---|
| Find the tested build | Takes the `.so` files and the IDL that CI built and tested for that commit |
| Solana program | `redeploy.cjs`: wipe, deploy, initialize, register plan, Molpha signer, nodes, gateway |
| Base Sepolia / Starknet Sepolia verifier | `mirror.cjs`: a verifier that starts as a copy of the finalized registry and provider keys |
| Nodes, gateway, indexer | Runs their deploy workflows with their old state reset |
| Publish the addresses | Writes `dev.json` to the `dev-deployments` branch |

Then run **Smoke test dev** by hand ([`smoke-dev.yml`](../../.github/workflows/smoke-dev.yml)).

## How the wipe works

An upgrade keeps the program's accounts, and `solana program close` would burn the program ID. So the
deploy upgrades the program to [`dev/state-wiper`](../../dev/state-wiper) for a few seconds. That program
sends the USDC of both vaults to the deployer and closes every account the program owns, whatever its
layout. Only when none is left does the deploy upgrade to the new build. The wiper runs only under the
dev program ID and obeys only the upgrade authority.

**Lost on every redeploy:** subscriptions, delegates, feeds, policies, epochs and unclaimed node
rewards on dev, the gateway's queued tickets (the last ones are kept in `previous/` on its host), and
the indexer's database with the archived rounds.

Every redeploy also deploys new verifiers: the registry's root covers when each version was published,
so a new registry has a new root chain, which a verifier of the earlier one could not follow. Read their
addresses from `dev.json` on the `dev-deployments` branch. Only a rerun for the same Solana deployment
keeps a verifier that is already in place.

## The verifiers

A verifier has no owner. It checks at deployment that its data gives Solana's own registry root and
provider log root, and `mirror.cjs` reads both back. From then on it changes only through `syncNodes`
and `syncProviders`, which need Molpha attestations of the two roots.

What it pins for its life is `mirror` in [`dev.json`](dev.json): the ids and documents of the two
sources that read those roots, and the greatest age of an attestation in a sync. The documents name the
`RegistryState` account of the dev program, so they stay the same over redeploys, and provider 0, the
Molpha signer, whose signature every sync needs.
`cli/tests/dev-mirror.cjs` checks that ids, documents and program fit together.

[`relay-dev.yml`](../../.github/workflows/relay-dev.yml) runs the relayer of molpha/sdk (`relayer/`) every
five minutes, which brings the verifiers up to date after a node or provider key changes. **It is off**
until [step 7](#setup) is done. Until then such a change reaches the verifiers only with a redeploy.

## Setup

1. **Deployer key.** Create a new key for dev only; do not use the authority of the main program. It
   becomes the upgrade authority and the protocol authority of dev:

   ```bash
   solana-keygen new --no-bip39-passphrase --outfile ~/dev-deployer.json
   ```

   ```bash
   solana program set-upgrade-authority dzemhcTeUnUEhDcyUssWP8GfcMCYwKezVg4U1hvdEJe --new-upgrade-authority ~/dev-deployer.json --upgrade-authority <current authority keypair> --url devnet
   ```

   Fund it with 15 devnet SOL and 100 devnet USDC (`usdcMint` in [`dev.json`](dev.json)). Node deposits
   come back at the next wipe; each top-up of the smoke wallet takes up to 25 USDC that do not.

2. **Manifest.** The five nodes' keys, with a new Molpha signer added:

   ```bash
   node scripts/dev-deploy/manifest.cjs generated-nodes-dev.json ~/dev-manifest.json
   ```

   Keep the node signing keys equal to `NODE*_SIGNING_KEY` of molpha/molpha-node-client.

3. **Environment `dev-deploy`** of this repository, deployable from the `dev` branch only and without
   required reviewers:

   | Kind | Name | Value |
   |---|---|---|
   | secret | `DEV_DEPLOYER_KEYPAIR` | contents of `~/dev-deployer.json` |
   | secret | `DEV_DEPLOY_MANIFEST` | contents of `~/dev-manifest.json` |
   | secret | `DEV_EVM_DEPLOYER_KEY` | a new key with Base Sepolia ETH; it only pays |
   | secret | `DEV_STARKNET_PRIVATE_KEY` | key of a deployed Starknet Sepolia account with STRK |
   | secret | `DEV_DISPATCH_TOKEN` | fine-grained token: *Actions: read and write* on molpha/gateway, molpha/molpha-node-client and molpha/molpha-solana-indexer |
   | variable | `DEV_STARKNET_ACCOUNT_ADDRESS` | that account; it only pays |
   | variable | `DEV_STARKNET_ACCOUNT_TYPE` | the `--type` of `sncast account import`; default `oz` |
   | variable | `DEV_SMOKE_WALLET` | public key of the smoke wallet, topped up to 25 USDC and 0.5 SOL |
   | secret, optional | `DEV_DEPLOY_RPC_URL`, `DEV_EVM_RPC_URL`, `DEV_STARKNET_RPC_URL` | private RPCs; public ones otherwise |

4. **Environment `dev-smoke`**, also from `dev` only: secret `SMOKE_KEYPAIR` (a new wallet), secret
   `SCENARIOS_TOKEN` if molpha/molpha-scenarios is private (*Contents: read*), optional `SMOKE_RPC_URL`.

5. **Try it by hand**: Actions → Deploy dev → Run workflow.

6. **Turn on automatic deploys**: repository variable `DEV_DEPLOY_ENABLED` = `true`. Do this only when
   the `dev` branches of the nodes, gateway, indexer and both verifiers match this program's formats.
   A program change that breaks a format merges after them, or with the variable off.

7. **Keep the verifiers in sync.** Needs a Molpha signer (`role: molpha-signer` of
   molpha/molpha-node-client) with the keys of the manifest's `molphaSigner`, connected to the dev gateway
   with `signer_ingress` on. Then the environment `relayer-dev`, deployable from `dev` only:

   | Kind | Name | Value |
   |---|---|---|
   | secret | `RELAYER_KEYPAIR` | a wallet with a dev subscription, or a delegate of one. A redeploy ends subscriptions |
   | variable | `RELAYER_SUBSCRIPTION_OWNER` | the subscription's owner, if `RELAYER_KEYPAIR` is a delegate |
   | secret | `EVM_PRIVATE_KEY`, `STARKNET_PRIVATE_KEY` | funded accounts that only pay; the deployers' will do |
   | variable | `STARKNET_ACCOUNT_ADDRESS` | the Starknet account |
   | secret, optional | `SOLANA_RPC_URL`, `EVM_RPC_URL`, `STARKNET_RPC_URL` | private RPCs; public ones otherwise |

   and the repository variable `RELAYER_ENABLED` = `true`.

## When it fails

- **Before "Wipe the old state"**: nothing changed. Fix the cause and rerun.
- **From there on, in the Solana job**: dev is down. Rerun the job; it works from any state.
- **A verifier or a service**: the program is live. Use *Re-run failed jobs*.

`redeploy.cjs --check` runs only the checks. `rehearse.sh` runs the whole Solana part twice on a local
validator; CI does so on every pull request. With `EVM_VERIFIER_SOURCE=<checkout of molpha/evm-verifier>`
and Foundry it also deploys a mirror of that registry to a local anvil, twice: the second run must keep it.
