// Rented machines in a private box (docs/arbos/PRIVATE-AGENTS.md, "Rented machines"): what the owner's wallet signs for
// them, and what the door learns from the two companies that rent them out. The door, the owner's connector and the
// agent's server share this.
import { createHash } from "node:crypto";
import { isIPv4 } from "node:net";
import { z } from "zod";

/** Who rents out machines, by the site of its API. */
export const LIUM = "lium.io", TARGON = "api.targon.com";
/** The lists of machines on offer. Security: whole addresses, so that asking for one says nothing. */
export const OFFERS = { [LIUM]: "/api/executors?reliable_only=true", [TARGON]: "/tha/v3/inventory?gpu=true" } as const;
/** What asks Targon for a key, to the byte: the signature covers it. */
export const TARGON_TOKEN = { path: "/tha/v3/me/api-tokens", body: JSON.stringify({ name: "Arbos private" }), receiver: "5ERJLYPFSqWb7pv2NF64AnGjz5dL6DmJrsQ9WjiWy7ANrsJ8" } as const;

/** How far `at` may be from the signer's clock, in seconds. */
const FRESH_S = 600;
/** The one text that signs a wallet in at a site at a time, in unix seconds. Null for anywhere else, or another time than
 * now. Security: the box only says where and when. The signer writes the text, so a box cannot have it sign anything else. */
export function rentalStatement(site: string, address: string, at: number, now = Date.now()): string | null {
  if (!Number.isSafeInteger(at) || Math.abs(now / 1000 - at) > FRESH_S) return null;
  if (site === LIUM) return `Sign in to the Lium API at https://lium.io as hotkey ${address} at ${at}`;
  // btauth/1, whose nonce is a time in nanoseconds: https://bittensor.com/docs/guides/signed-requests
  if (site === TARGON) return ["btauth/1", "sr25519", "POST", TARGON_TOKEN.path, createHash("sha256").update(TARGON_TOKEN.body).digest("hex"), `${at}000000000`, address, TARGON_TOKEN.receiver].join("\n");
  return null;
}

/** Where each says how to reach a machine it rented out. */
const MACHINE = new Map([[LIUM, /^\/api\/pods\/[\w-]{1,64}$/], [TARGON, /^\/tha\/v3\/orgs\/[\w-]{1,64}\/workloads\/[\w-]{1,64}\/state$/]]);
export const tellsOfMachine = (site: string, path: string): boolean => MACHINE.get(site)?.test(path) === true;

const podSchema = z.object({ ssh_connect_cmd: z.string().max(300) }), stateSchema = z.object({ public_ip: z.string(), ssh_port: z.number().int().optional() });
export interface Machine { user: string; host: string; port: number }
/** How to reach that machine, from what the site answered. By its IPv4 address only, which is what both give. */
export function machineOf(site: string, answer: unknown): Machine | null {
  let found: Machine | null = null;
  if (site === LIUM) {
    const [, first, user = "", host = "", last] = /^ssh (?:-p (\d{1,5}) )?([a-z_][a-z0-9_-]{0,31})@([0-9.]+)(?: -p (\d{1,5}))?$/.exec(podSchema.safeParse(answer).data?.ssh_connect_cmd.trim() ?? "") ?? [];
    found = { user, host, port: Number(first ?? last ?? 22) };
  } else if (site === TARGON) {
    const state = stateSchema.safeParse(answer).data;
    if (state) found = { user: "ubuntu", host: state.public_ip, port: state.ssh_port ?? 22 };
  }
  return found && isIPv4(found.host) && found.port > 0 && found.port <= 65_535 ? found : null;
}
