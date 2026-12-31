// A Bittensor wallet key as the private agent's only credential: its address, its signature, the key of its snapshots
// and the one of its chats.
import { createHash, hkdfSync } from "node:crypto";
import { blake2b } from "@noble/hashes/blake2.js";
import { getPublicKey, secretFromSeed, sign, verify } from "@scure/sr25519";
import { z } from "zod";

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/** Substrate's generic address type, which Bittensor uses. */
const PREFIX = 42;
// Electron's crypto has no blake2b512.
const checksum = (body: Uint8Array) => blake2b(Buffer.concat([Buffer.from("SS58PRE"), body]), { dkLen: 64 }).subarray(0, 2);

export function addressOf(publicKey: Uint8Array): string {
  const body = Buffer.concat([Buffer.from([PREFIX]), publicKey]);
  let value = BigInt(`0x${Buffer.concat([body, checksum(body)]).toString("hex")}`), text = "";
  for (; value > 0n; value /= 58n) text = ALPHABET[Number(value % 58n)] + text;
  return text;
}

/** The public key of a Bittensor address, or null when it is not one, spelled the one way there is. */
export function publicKeyOf(address: string): Buffer | null {
  if (!/^[1-9A-HJ-NP-Za-km-z]{47,48}$/.test(address)) return null;
  let value = 0n;
  for (const letter of address) value = value * 58n + BigInt(ALPHABET.indexOf(letter));
  const bytes = Buffer.from(value.toString(16).padStart(70, "0"), "hex");
  if (bytes.length !== 35) return null;
  const publicKey = bytes.subarray(1, 33);
  return addressOf(publicKey) === address ? publicKey : null;
}

/** An account has two spaces, and a box is opened for one of them until it restarts. The open one has the internet. In the sealed
 * one nothing of the agent's leaves for the web, so it is what a box is where nothing says otherwise. */
export const SPACES = ["sealed", "open"] as const;
export type Space = typeof SPACES[number];
/** Sites an owner may block, on all their computers together. */
export const MAX_BLOCKED = 500;
/** Security: a key for each space, so that a box is handed no key to the other's files. */
const VAULT_KEYS: Record<Space, string> = { sealed: "arbos/private-vault/v1", open: "arbos/private-open-vault/v1" };

/** The key as it is used in one space, the sealed one unless said otherwise. */
export interface Wallet { address: string; sign(text: string): string; space: Space; vaultKey: string; chatKey: string; in(space: Space): Wallet }

export function walletFromSeed(seed: Uint8Array): Wallet {
  const secret = secretFromSeed(seed), address = addressOf(getPublicKey(secret));
  // From the seed and not from a signature: sr25519 signatures are random.
  const derived = (salt: string) => Buffer.from(hkdfSync("sha256", seed, salt, address, 32)).toString("hex");
  const inSpace = (space: Space): Wallet => ({
    address, space,
    sign: (text) => `0x${Buffer.from(sign(secret, Buffer.from(text))).toString("hex")}`,
    vaultKey: derived(VAULT_KEYS[space]),
    // The box is given the vault's key and never this one.
    chatKey: derived("arbos/private-chats/v1"),
    in: inSpace,
  });
  return inSpace("sealed");
}

const keyfileSchema = z.object({ secretSeed: z.string().regex(/^0x[0-9a-fA-F]{64}$/), ss58Address: z.string() });

/** A btcli key file. An encrypted one (a coldkey) is refused: this key signs in often, so it should be a hotkey that
 * holds no funds. */
export function walletFromKeyfile(text: string): Wallet {
  let parsed;
  try { parsed = keyfileSchema.safeParse(JSON.parse(text)); } catch { parsed = undefined; }
  if (!parsed?.success) throw new Error("This is not an unencrypted Bittensor key file with a seed. Use a hotkey, for example ~/.bittensor/wallets/<name>/hotkeys/<hotkey>.");
  const wallet = walletFromSeed(Buffer.from(parsed.data.secretSeed.slice(2), "hex"));
  if (wallet.address !== parsed.data.ss58Address) throw new Error("The key file's address does not belong to its seed.");
  return wallet;
}

/** The same file for a new key, which btcli reads as a hotkey. */
export function keyfileOf(seed: Uint8Array): string {
  const publicKey = `0x${Buffer.from(getPublicKey(secretFromSeed(seed))).toString("hex")}`;
  return JSON.stringify({ accountId: publicKey, publicKey, secretSeed: `0x${Buffer.from(seed).toString("hex")}`, ss58Address: walletFromSeed(seed).address });
}

export function signedBy(address: string, text: string, signature: string): boolean {
  const publicKey = publicKeyOf(address);
  if (!publicKey || !/^0x[0-9a-f]{128}$/.test(signature)) return false;
  try { return verify(Buffer.from(text), Buffer.from(signature.slice(2), "hex"), publicKey); } catch { return false; }
}

/** Bittensor's genesis: a statement for another chain or another service is never one of these. */
export const FINNEY = "0x2f0555cc76fc2840a25a6ea3b9637146806f1f44b090c175ffde2a7e5ab36c03";

export interface OpenStatement { box: string; address: string; nonce: string; expires: number; body: string }
/** The one text that opens a box. The gate rebuilds it from what it knows and compares, so no field can differ. */
export const openStatement = ({ box, address, nonce, expires, body }: OpenStatement): string => [
  "arbos/private-box/v1", "action:open", "request:POST /.private/open", `chain:${FINNEY}`, `box:${box}`, `address:${address}`,
  `nonce:${nonce}`, `expires:${expires}`, `body:${createHash("sha256").update(body).digest("hex")}`,
].join("\n");
