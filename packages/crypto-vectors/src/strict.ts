import { parseSignature, recoverAddress, type Address, type Hex } from "viem";

/** secp256k1 group order n. Strict policy: s <= n/2, v in {27, 28}. */
const HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

/** Recover the signer of an EIP-712 digest, rejecting high-s and non-27/28 v. */
export async function recoverStrict(digest: Hex, signature: Hex): Promise<Address> {
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) throw new Error("signature must be 65 bytes");
  const v = parseInt(signature.slice(130, 132), 16);
  if (v !== 27 && v !== 28) throw new Error("invalid v");
  const { s } = parseSignature(signature);
  if (BigInt(s) > HALF_N) throw new Error("high-s signature rejected");
  return recoverAddress({ hash: digest, signature });
}
