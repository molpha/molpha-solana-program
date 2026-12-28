"use strict";

/**
 * Preload: repeats an RPC request that the node or the network failed to serve, or left unanswered.
 *
 * One 500 from the RPC node must not stop a redeploy, least of all between the wipe and the end of
 * the setup, when dev is down. redeploy.cjs loads this first and passes it on to every Node process
 * it starts. Repeating is safe: a transaction is sent again with the same signature, so it lands
 * once at most. 429 is left alone, because web3.js already waits and repeats on it.
 *
 * It has to be loaded before @solana/web3.js, which keeps the `fetch` it finds.
 */

const REQUEST_TIMEOUT_MS = 30_000;
const WAITS_MS = [500, 1_500, 4_000];
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** The RPC method only: the URL may carry an API key. */
function methodOf(init) {
  try {
    const body = JSON.parse(init.body);
    return Array.isArray(body) ? `${body[0].method} (batch)` : body.method;
  } catch {
    return "request";
  }
}

const original = globalThis.fetch;

globalThis.fetch = async function retryingFetch(input, init) {
  for (let attempt = 0; ; attempt++) {
    const last = attempt === WAITS_MS.length;
    let failure;
    try {
      const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
      const signal = init?.signal
        ? AbortSignal.any([init.signal, timeout])
        : timeout;
      const response = await original(input, { ...init, signal });
      if (response.status < 500) return response;
      failure = `answered ${response.status}`;
      if (last) {
        console.error(`RPC ${methodOf(init)} ${failure}, ${attempt + 1} times`);
        return response;
      }
      await response.body?.cancel();
    } catch (error) {
      if (init?.signal?.aborted) throw error;
      failure = `failed (${error.cause?.code ?? error.name})`;
      if (last) {
        console.error(`RPC ${methodOf(init)} ${failure}, ${attempt + 1} times`);
        throw error;
      }
    }
    await sleep(WAITS_MS[attempt]);
  }
};
