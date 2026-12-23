"use strict";

// Client of dev/state-wiper: empties the dev program while that program is deployed under its ID.

const {
  PublicKey,
  Transaction,
  TransactionInstruction,
  sendAndConfirmTransaction,
} = require("@solana/web3.js");
const {
  TOKEN_PROGRAM_ID,
  createAssociatedTokenAccountIdempotentInstruction,
  getAssociatedTokenAddressSync,
} = require("@solana/spl-token");

const LOADER_ID = new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111");
// The order is the wiper's `VAULT_OWNER_SEEDS`: the treasury's owner, then the deposit vault's.
const VAULT_OWNER_SEEDS = ["molpha_config", "molpha_registry"];
const IX_CLOSE = 0;
const IX_SWEEP = 1;
// Fits a legacy transaction with room to spare (32 bytes an account, 1,232 in all).
const CLOSE_BATCH = 20;

function programDataAddress(programId) {
  return PublicKey.findProgramAddressSync([programId.toBuffer()], LOADER_ID)[0];
}

function vaults(programId, mint) {
  return VAULT_OWNER_SEEDS.map((seed, index) => {
    const [owner] = PublicKey.findProgramAddressSync(
      [Buffer.from(seed)],
      programId,
    );
    return {
      index,
      owner,
      address: getAssociatedTokenAddressSync(mint, owner, true),
    };
  });
}

function instruction(programId, authority, data, rest) {
  return new TransactionInstruction({
    programId,
    data: Buffer.from(data),
    keys: [
      { pubkey: authority, isSigner: true, isWritable: true },
      {
        pubkey: programDataAddress(programId),
        isSigner: false,
        isWritable: false,
      },
      ...rest.map(([pubkey, isWritable]) => ({
        pubkey,
        isSigner: false,
        isWritable,
      })),
    ],
  });
}

/** Addresses of every account the program owns. */
async function ownedAccounts(connection, programId) {
  const accounts = await connection.getProgramAccounts(programId, {
    commitment: "confirmed",
    dataSlice: { offset: 0, length: 0 },
  });
  return accounts.map(({ pubkey }) => pubkey);
}

/**
 * Sweeps both USDC vaults to the authority and closes every account the program owns.
 * Returns what it removed. Throws unless the program owns nothing at the end.
 */
async function wipe({ connection, authority, programId, mint, log }) {
  const send = (...instructions) =>
    sendAndConfirmTransaction(
      connection,
      new Transaction().add(...instructions),
      [authority],
      { commitment: "confirmed" },
    );

  let sweptUsdc = 0n;
  const destination = getAssociatedTokenAddressSync(mint, authority.publicKey);
  for (const vault of vaults(programId, mint)) {
    const balance = await tokenBalance(connection, vault.address);
    if (balance === null) continue;
    await send(
      createAssociatedTokenAccountIdempotentInstruction(
        authority.publicKey,
        destination,
        authority.publicKey,
        mint,
      ),
      instruction(
        programId,
        authority.publicKey,
        [IX_SWEEP, vault.index],
        [
          [vault.address, true],
          [destination, true],
          [vault.owner, false],
          [TOKEN_PROGRAM_ID, false],
        ],
      ),
    );
    sweptUsdc += balance;
    log(`swept ${balance} USDC base units from ${vault.address.toBase58()}`);
  }

  let closed = 0;
  // An RPC node can lag a slot or two behind the last batch, so list again until nothing is left.
  for (let attempt = 0; attempt < 10; attempt++) {
    const left = await ownedAccounts(connection, programId);
    if (left.length === 0) {
      return { closedAccounts: closed, sweptUsdc: sweptUsdc.toString() };
    }
    if (attempt > 0) await sleep(2_000);
    const existing = await stillThere(connection, left);
    for (let i = 0; i < existing.length; i += CLOSE_BATCH) {
      const batch = existing.slice(i, i + CLOSE_BATCH);
      await send(
        instruction(
          programId,
          authority.publicKey,
          [IX_CLOSE],
          batch.map((pubkey) => [pubkey, true]),
        ),
      );
      closed += batch.length;
      log(`closed ${closed} accounts`);
    }
  }
  const left = await ownedAccounts(connection, programId);
  if (left.length > 0) {
    throw new Error(
      `${left.length} accounts are still owned by the program, first ${left[0].toBase58()}`,
    );
  }
  return { closedAccounts: closed, sweptUsdc: sweptUsdc.toString() };
}

async function stillThere(connection, addresses) {
  const found = [];
  for (let i = 0; i < addresses.length; i += 100) {
    const slice = addresses.slice(i, i + 100);
    const infos = await connection.getMultipleAccountsInfo(slice, "confirmed");
    infos.forEach((info, j) => info && found.push(slice[j]));
  }
  return found;
}

/** Balance in base units, or null when the token account does not exist. */
async function tokenBalance(connection, address) {
  const info = await connection.getAccountInfo(address, "confirmed");
  return info ? info.data.readBigUInt64LE(64) : null;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

module.exports = {
  ownedAccounts,
  programDataAddress,
  sleep,
  tokenBalance,
  vaults,
  wipe,
};
