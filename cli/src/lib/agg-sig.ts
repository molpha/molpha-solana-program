import { hexToBytes, readJsonFile } from "./utils";
import { parseNodeBitmap, SchnorrSignatureBytes } from "./signing/attestation";

function bytesFromField(
  value: string | number[] | Uint8Array,
  expectedLength: number,
  label: string,
): Uint8Array {
  if (typeof value === "string") {
    return hexToBytes(value, expectedLength, label);
  }
  const bytes = Uint8Array.from(value);
  if (bytes.length !== expectedLength) {
    throw new Error(
      `${label} must be ${expectedLength} bytes, got ${bytes.length}`,
    );
  }
  return bytes;
}

/** Parse a JSON `SchnorrSignature` file; omitted `aggSigS` / `commitment` stay unset. */
export function parseSchnorrSignatureJson(
  filePath: string,
): SchnorrSignatureBytes {
  const raw = readJsonFile<{
    aggSigS?: string | number[];
    commitment?: string | number[];
    nodeBitmap: string | number;
    providerKeyId?: number;
  }>(filePath);

  return {
    nodeBitmap: parseNodeBitmap(raw.nodeBitmap),
    providerKeyId: raw.providerKeyId,
    aggSigS: raw.aggSigS
      ? bytesFromField(raw.aggSigS, 32, "agg sig s")
      : undefined,
    commitment: raw.commitment
      ? bytesFromField(raw.commitment, 20, "commitment")
      : undefined,
  };
}
