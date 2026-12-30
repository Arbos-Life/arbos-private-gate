// Checks that a machine is the Intel TDX guest it says it is, and that an address is one of our own private boxes
// (docs/arbos/PRIVATE-AGENTS.md, "What is checked"). Every failure throws, with the reason a person can act on.
import { createHash, type X509Certificate } from "node:crypto";
import { getCollateral, getCollateralFromPcs, PHALA_PCCS_URL, Quote, verify as verifyDcap, type Collateral, type TDReport10 } from "@phala/dcap-qvl";
import { z } from "zod";


const hex = (bytes: number) => z.string().regex(new RegExp(`^[0-9a-f]{${bytes * 2}}$`));
const measurementsSchema = z.object({ mrtd: hex(48), rtmr0: hex(48), rtmr1: hex(48), rtmr2: hex(48) }).strict();
/** The boxes this build accepts: one compose, on any of the listed guest images and machine sizes. */
const releaseSchema = z.object({ compose_hash: hex(32), guests: z.array(measurementsSchema).min(1) }).strict();
export type BoxRelease = z.infer<typeof releaseSchema>;

export interface VerifiedGuest { mrtd: string; rtmr0: string; rtmr1: string; rtmr2: string; rtmr3: string; reportData: Buffer; signature: Buffer }
export type QuoteVerifier = (quote: Buffer) => Promise<VerifiedGuest>;

/** The release a build pins (release.json). */
export function pinnedRelease(value: unknown): BoxRelease {
  const parsed = releaseSchema.safeParse(value);
  if (!parsed.success) throw new Error("This build has no published private box release, so no box can be trusted.");
  return parsed.data;
}

export function guestOf(quote: Buffer, collateral: Collateral, nowSecs: number): VerifiedGuest {
  // The library checks the signature chain up to Intel's root, revocation, the collateral's dates, and refuses a guest
  // in debug, profiling or migration mode.
  const { status, report } = verifyDcap(quote, collateral, nowSecs);
  if (status !== "UpToDate") throw new Error(`The machine's TDX platform is not up to date (${status}).`);
  const td: TDReport10 | undefined = report.asTd15Ex()?.base.base ?? report.asTd15()?.base ?? report.asTd10() ?? undefined;
  if (!td) throw new Error("The quote is not from a TDX guest.");
  const text = (value: Uint8Array) => Buffer.from(value).toString("hex");
  return { mrtd: text(td.mrTd), rtmr0: text(td.rtMr0), rtmr1: text(td.rtMr1), rtmr2: text(td.rtMr2), rtmr3: text(td.rtMr3), reportData: Buffer.from(td.reportData), signature: Buffer.from(Quote.parse(quote).authData.data.ecdsaSignature) };
}

/** Verifies a quote against Intel's root. Intel signs and dates the collateral, so where it is fetched from could at most
 * show an older one. Intel is asked first: Phala runs the machines that are judged by it. */
export const verifyQuote: QuoteVerifier = async (quote) => {
  // With a code, as an error of the network has: it says nothing about the machine.
  const collateral = await getCollateralFromPcs(quote).catch(() => getCollateral(PHALA_PCCS_URL, quote)).catch((cause: unknown) => { throw Object.assign(new Error("Intel's statements about the machine could not be fetched.", { cause }), { code: "ENOCOLLATERAL" }); });
  return guestOf(quote, collateral, Math.floor(Date.now() / 1000));
};

/** The one type dstack gives the events it adds to RTMR3. */
const RUNTIME_EVENT = 0x08000001;
const eventSchema = z.object({ imr: z.number().int().min(0).max(3), event_type: z.number().int().min(0).max(0xffffffff),
  digest: z.string().nullish(), event: z.string().max(256), event_payload: z.string().regex(/^(?:[0-9a-f]{2})*$/i) });

/** The payload of the one `compose-hash` event of a log that replays to `rtmr3`. The digests are computed here from the
 * events: a log that only states them could name any compose. */
export function composeHashOf(eventLog: string, rtmr3: string): string {
  const events = z.array(eventSchema).max(4096).parse(JSON.parse(eventLog)).filter((event) => event.imr === 3);
  let register = Buffer.alloc(48);
  for (const event of events) {
    // Security: the digest joins type, name and payload with colons and no lengths. A name holding a colon would let one
    // digest be read as two different events, and another program pass as this one.
    if (event.event_type !== RUNTIME_EVENT || event.event.includes(":")) throw new Error("The box's start-up log holds an event dstack does not write.");
    const type = Buffer.alloc(4);
    type.writeUInt32LE(event.event_type);
    const digest = createHash("sha384").update(type).update(`:${event.event}:`).update(event.event_payload, "hex").digest();
    register = createHash("sha384").update(register).update(digest).digest();
  }
  if (register.toString("hex") !== rtmr3) throw new Error("The box's start-up log does not match its quote.");
  const hashes = events.filter((event) => event.event === "compose-hash");
  if (hashes.length !== 1) throw new Error("The box's start-up log does not name exactly one program.");
  return hashes[0]!.event_payload.toLowerCase();
}

/** How a TLS key is named: the SHA-256 of its public key. */
export const spkiHashOf = (cert: X509Certificate) => createHash("sha256").update(cert.publicKey.export({ format: "der", type: "spki" })).digest("hex");

/** What a box puts in its quote: this nonce and the TLS key it is answering with. Not who owns it: anyone may ask. */
export const boxReportData = (nonce: string, spkiHash: string): Buffer =>
  createHash("sha512").update(["arbos/private-box/v1", nonce, spkiHash].join("\n")).digest();

export const boxEvidenceSchema = z.object({ v: z.literal(1), quote: z.string().regex(/^(?:[0-9a-f]{2}){1,32768}$/i), event_log: z.string().max(1024 * 1024) }).strict();
export type BoxEvidence = z.infer<typeof boxEvidenceSchema>;

/** Resolves only for a machine of this release that put `reportData` in its quote. */
export async function verifyProgram(evidence: BoxEvidence, reportData: Buffer, release: BoxRelease, verify: QuoteVerifier = verifyQuote): Promise<VerifiedGuest> {
  const guest = await verify(Buffer.from(evidence.quote, "hex"));
  // Before the log: the guest writes that itself, so it means nothing until the guest image is known.
  if (!release.guests.some((known) => known.mrtd === guest.mrtd && known.rtmr0 === guest.rtmr0 && known.rtmr1 === guest.rtmr1 && known.rtmr2 === guest.rtmr2)) {
    throw new Error("The box does not run a guest image this build knows.");
  }
  if (composeHashOf(evidence.event_log, guest.rtmr3) !== release.compose_hash) throw new Error("The box does not run the program this build expects.");
  if (!guest.reportData.equals(reportData)) throw new Error("The quote is not for this connection or image.");
  return guest;
}

/** Resolves only for a box of this release that answered `nonce` with the TLS key `spkiHash`. */
export const verifyBox = (evidence: BoxEvidence, expected: { nonce: string; spkiHash: string }, release: BoxRelease, verify?: QuoteVerifier) =>
  verifyProgram(evidence, boxReportData(expected.nonce, expected.spkiHash), release, verify);
