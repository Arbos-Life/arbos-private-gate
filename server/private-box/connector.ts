#!/usr/bin/env node
// Starts a private agent with nothing but a Bittensor hotkey, proves to its owner what is running, and serves the agent's
// own app on this computer (docs/arbos/PRIVATE-AGENTS.md). The desktop app uses it (electron/arbos-private.mjs), and it is
// a command of its own, `arbos-private`.
import { createHash, randomBytes, timingSafeEqual, type X509Certificate } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type OutgoingHttpHeaders, type ServerResponse } from "node:http";
import { Agent, request } from "node:https";
import { isIP, type AddressInfo } from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import type { Duplex } from "node:stream";
import { setTimeout as delay } from "node:timers/promises";
import type { TLSSocket } from "node:tls";
import { parseArgs } from "node:util";
import { z } from "zod";

import { boxEvidenceSchema, pinnedRelease, spkiHashOf, verifyBox, verifyQuote, type BoxRelease, type QuoteVerifier } from "./attest.ts";
import { askedHeaders, joinUpgrade, passAnswer, refuseUpgrade, SESSION_HEADER } from "./proxy.ts";
import published from "./release.json" with { type: "json" };
import { rentalStatement } from "./rentals.ts";
import { createKeyCheck, keyProofSchema, SHOWN_MODELS, type KeyCheck } from "./sealed.ts";
import { ROLLED_BACK } from "./vault.ts";
import { FINNEY, keyfileOf, MAX_BLOCKED, openStatement, publicKeyOf, type Space, SPACES, type Wallet, walletFromKeyfile } from "./wallet.ts";

export { keyfileOf, walletFromKeyfile };

const boxSchema = z.object({ v: z.literal(1), id: z.string().regex(/^pb_[0-9a-f]{32}$/), owner: z.string(), state: z.enum(["creating", "running", "closing", "closed", "failed"]), url: z.url({ protocol: /^https$/ }).nullable(),
  compose_hash: z.string(), usd_per_hour_micros: z.number(), created_at: z.number(), ready_at: z.number().nullable(), closed_at: z.number().nullable(), error: z.string().nullable() }).strict();
type Box = z.infer<typeof boxSchema>;
/** Throws once `signal` ends the wait. */
const pause = (ms: number, signal?: AbortSignal) => delay(ms, undefined, { signal });
/** An answer, and it was no. */
class Refused extends Error {}
/** A failure the desktop app has words of its own for: the box proved nothing, its files are older than ones this
 * computer saw saved, it is no longer there, Arbos offers none, or it rented a machine that it could not stop. For one that Arbos refused, it shows Arbos' words. */
type Kind = "unproven" | "older" | "gone" | "off" | "rented" | "refused";
class Failure extends Error {
  readonly kind: Kind;
  constructor(kind: Kind, message: string) { super(message); this.kind = kind; }
}
export const kindOf = (error: unknown): Kind | null => error instanceof Failure ? error.kind : error instanceof Refused ? "refused" : error instanceof Error && error.cause ? kindOf(error.cause) : null;
/** An error may carry the relay's or the box's words, and those must not steer the terminal. */
const report = (error: unknown) => console.error((error instanceof Error ? error.message : String(error)).replace(/\p{C}/gu, " "));
/** Asks again for three minutes when there is no answer, so that a gap in the network does not end a long start. One
 * unanswered call can take a minute by itself. */
async function patiently<T>(asked: () => Promise<T>, signal?: AbortSignal, again = (error: Error) => !(error instanceof Refused)): Promise<T> {
  for (const since = Date.now(); ; await pause(3_000, signal)) {
    try { return await asked(); } catch (error) { if (!again(error as Error) || Date.now() - since > 3 * 60_000) throw error; }
  }
}
/** Arbos lets a session live for an hour, and starting or saving a large agent can take longer. */
const SESSION_MS = 30 * 60_000;

// ---- Arbos -----------------------------------------------------------------------------------------------------------

const caller = (relay: string) => async <T>(method: string, path: string, schema: z.ZodType<T>, body?: unknown, token?: string): Promise<T> => {
  const response = await fetch(`${relay}${path}`, { method, redirect: "error", signal: AbortSignal.timeout(60_000),
    // What this says it is, so that Arbos does not take its session for an app that cannot read the account's encrypted chats.
    headers: { "x-arbos-client": "private/1", ...(body === undefined ? {} : { "content-type": "application/json" }), ...(token ? { authorization: `Bearer ${token}` } : {}) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  const answer: unknown = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) throw new (response.status < 500 ? Refused : Error)(z.object({ error: z.object({ message: z.string() }) }).safeParse(answer).data?.error.message ?? `Arbos answered ${response.status}.`);
  return schema.parse(answer);
};

/** The wallet's signature in place of a sign-in page: a grant that Arbos trades for a session of `device`. */
async function grant(relay: string, wallet: Wallet, device: string) {
  const call = caller(relay), redirect = "http://127.0.0.1/";
  const verifier = randomBytes(32).toString("base64url"), challenge = createHash("sha256").update(verifier).digest("base64url");
  const { nonce, expires } = await call("POST", "/auth/wallet/challenge", z.object({ nonce: z.string().regex(/^[\w-]{16,128}$/), expires: z.number().int() }));
  // Names the relay it was asked by, so that one relay cannot pass it on to another.
  const statement = ["arbos/wallet-signin/v2", "action:Sign in to Arbos", "request:POST /auth/wallet/verify", `origin:${relay}`, `chain:${FINNEY}`, `address:${wallet.address}`, `redirect:${redirect}`, `device:${device}`, `challenge:${challenge}`, `nonce:${nonce}`, `expires:${expires}`].join("\n");
  const back = await call("POST", "/auth/wallet/verify", z.object({ redirect: z.string() }), { address: wallet.address, statement, signature: wallet.sign(statement), redirect,
    device_name: device, code_challenge: challenge });
  return { code: z.string().parse(new URL(back.redirect).searchParams.get("code")), verifier };
}

/** Signs in to Arbos with the wallet alone. The answers are the relay's: nothing the box is trusted for rests on them. */
export async function signIn(relay: string, wallet: Wallet) {
  const call = caller(relay);
  const enter = async () => {
    const { code, verifier } = await grant(relay, wallet, "Private agent");
    return (await call("POST", "/auth/token", z.object({ access_token: z.string() }), { grant_code: code, code_verifier: verifier })).access_token;
  };
  let token = await enter(), entered = Date.now();
  const authed = async <T>(method: string, path: string, schema: z.ZodType<T>, body?: unknown) => {
    if (Date.now() - entered > SESSION_MS) {
      const old = token;
      token = await enter(); entered = Date.now();
      await call("POST", "/auth/logout", z.unknown(), undefined, old).catch(() => {});
    }
    return call(method, path, schema, body, token);
  };
  return {
    offer: () => authed("GET", "/private/offer", z.object({ enabled: z.boolean(), usd_per_hour_micros: z.number().nullable(), compose_hash: z.string().nullable() })),
    balance: async () => (await authed("GET", "/me", z.object({ credits: z.object({ balance_usd: z.number() }) }))).credits.balance_usd,
    depositAddress: async () => (await authed("GET", "/me/credits/deposit", z.object({ address: z.string().refine((address) => publicKeyOf(address) !== null) }))).address,
    box: async (): Promise<Box | undefined> => (await authed("GET", "/private/boxes", z.object({ boxes: z.array(boxSchema) }))).boxes.find(({ state }) => state === "creating" || state === "running" || state === "closing"),
    /** The same `id` never makes a second box, so a lost answer is asked for again. */
    create: (id: string) => authed("POST", "/private/boxes", boxSchema, { request_id: id, owner: wallet.address }),
    token: async (id: string) => (await authed("POST", `/private/boxes/${id}/token`, z.object({ token: z.string() }))).token,
    /** With `saved`, the box has nothing more to write, and the next one need not wait until it is gone. */
    close: (id: string, saved = false) => authed("DELETE", `/private/boxes/${id}${saved ? "?saved=true" : ""}`, z.null()),
    erase: () => authed("DELETE", "/private/vault", z.null()),
    signOut: () => authed("POST", "/auth/logout", z.unknown()).catch(() => {}),
  };
}
type Arbos = Awaited<ReturnType<typeof signIn>>;

// ---- The box ----------------------------------------------------------------------------------------------------------

/** The agent chooses the names and addresses in the gate's record. This holds the longest one it can make. */
const MAX_ANSWER = 16 * 1024 * 1024;
interface Reply { status: number; body: unknown; cert: X509Certificate | undefined }
const ask = (url: URL, agent: Agent, method = "GET", body?: unknown, headers: OutgoingHttpHeaders = {}, waitMs = 60_000) => new Promise<Reply>((resolve, reject) => {
  const asked = request(url, { agent, method, timeout: waitMs, headers: { ...headers, ...(body === undefined ? {} : { "content-type": "application/json" }) } }, async (res) => {
    try {
      const cert = (res.socket as TLSSocket).getPeerX509Certificate();
      let text = "";
      for await (const chunk of res) if ((text += chunk).length > MAX_ANSWER) throw new Error("The box sent too much.");
      const status = res.statusCode ?? 0;
      let answer: unknown;
      // Something on the way to the box answers in words of its own, as a gateway does while a box is down.
      try { answer = JSON.parse(text); } catch { throw Object.assign(new Error("The box did not answer."), { code: "ENOANSWER" }); }
      resolve({ status, body: answer, cert });
    } catch (error) { reject(error as Error); }
  });
  asked.once("timeout", () => asked.destroy(Object.assign(new Error("The box did not answer."), { code: "ETIMEDOUT" })));
  asked.once("error", reject);
  asked.end(body === undefined ? undefined : JSON.stringify(body));
});

/** An agent that speaks only to the box that proved itself. Throws, having sent nothing but a random number, when the
 * proof does not hold. */
export async function attest(url: string, release: BoxRelease, verify: QuoteVerifier = verifyQuote) {
  const nonce = randomBytes(32).toString("hex"), first = new Agent({ rejectUnauthorized: false });
  try {
    const { status, body, cert } = await ask(new URL(`/.private/attestation?nonce=${nonce}`, url), first);
    if (status === 429 || status >= 500) throw Object.assign(new Error("The box could not be checked now."), { code: "ENOANSWER" });
    if (status !== 200 || !cert) throw new Error("The box did not prove what it is.");
    const spkiHash = spkiHashOf(cert);
    const evidence = boxEvidenceSchema.parse(body);
    const { signature, mrtd } = await verifyBox(evidence, { nonce, spkiHash }, release, verify);
    if (cert.validFromDate.getTime() > Date.now()) throw new Error("This computer's clock is behind. Set it to the right time and try again.");
    // The box's own certificate is now the only authority: a connection to any other key fails before a byte is sent.
    // Said in full, because NODE_TLS_REJECT_UNAUTHORIZED=0 in the owner's shell would otherwise switch this off.
    // The TEE host's gateway finds the box by the name TLS asks for. Node would take that from the page's Host header.
    const { hostname } = new URL(url), servername = isIP(hostname) ? "" : hostname;
    return { spkiHash, nonce, evidence, proved: { signature: signature.toString("hex"), nonce, firmware: mrtd, program: release.compose_hash, connection: spkiHash }, agent: new Agent({ servername, rejectUnauthorized: true, ca: cert.toString(), checkServerIdentity: () => undefined, keepAlive: true, minVersion: "TLSv1.3" }) };
  } finally { first.destroy(); }
}

const modelsSchema = z.array(z.object({ model: z.string().min(1).max(200).regex(/^[\w./:@+-]+$/), at: z.number().int().nonnegative(), proof: keyProofSchema }).strict()).max(SHOWN_MODELS);
/** What a box answered when it was checked, for anyone to check again. */
const proofSchema = z.object({ v: z.literal(1), checked: z.iso.datetime(), nonce: z.string().regex(/^[0-9a-f]{64}$/), tls_key_sha256: z.string().regex(/^[0-9a-f]{64}$/), box: boxEvidenceSchema, models: modelsSchema }).strict();
type ProofFile = z.infer<typeof proofSchema>;
/** Each model used, and why its machine's proof does not hold now, if it does not. */
export interface ModelResult { model: string; at: number; problem: string | null }
export interface Proof { file: ProofFile; models: ModelResult[]; text: string; blocked: string[] }
type ModelCheck = Pick<KeyCheck, "check">;
const judged = (models: ProofFile["models"], keys: ModelCheck): Promise<ModelResult[]> =>
  Promise.all(models.map(async ({ model, at, proof }) => ({ model, at, problem: await keys.check(model, proof).then(() => null, (error: Error) => error.message) })));
const resultText = (release: BoxRelease, key: string, models: ModelResult[]) => `Machine: genuine. Intel signed for it, and its platform is up to date.
Guest image: one this build of arbos-private knows.
Program: the release this build expects, ${release.compose_hash}
The key it answered with: ${key}

${models.map(({ model, at, problem }) => `Model: ${model}, by Chutes, last used ${new Date(at).toISOString()}. ${problem ? `NOT PROVED: ${problem}` : "Its machine proved itself. Which model it runs is Chutes' word."}`).join("\n") || "Model: none used since the box was turned on."}
`;

/** `attest`, telling a box that does not hold from one that could not be asked. */
const proven = (url: string, release: BoxRelease, verify?: QuoteVerifier) => attest(url, release, verify).catch((error: Error) => {
  throw unanswered(error) ? error : new Failure("unproven", error.message);
});

/** Checks the box again, now, and the machine of every model that its agent last used. Throws when the box does not hold. */
export async function proof(at: BoxLink, release: BoxRelease, verify?: QuoteVerifier, keys: ModelCheck = createKeyCheck()): Promise<Proof> {
  const { spkiHash, nonce, evidence, agent } = await proven(at.url, release, verify);
  agent.destroy();
  const { body } = await ask(new URL("/.private/models", at.url), at.agent, "GET", undefined, { [SESSION_HEADER]: at.session });
  const used = z.object({ v: z.literal(1), models: modelsSchema }).parse(body).models, models = await judged(used, keys);
  const door = await doorOf(at);
  const file: ProofFile = { v: 1, checked: new Date().toISOString(), nonce, tls_key_sha256: spkiHash, box: evidence, models: used };
  return { file, models, blocked: door.blocked, text: `This private box was checked at ${file.checked}.

${resultText(release, spkiHash, models)}
${leftText(at, door)}To check it yourself, save the proof and run \`arbos-private check <file>\`. This is what the box answered.

${JSON.stringify(file, null, 2)}
` };
}

/** Checks a proof that somebody saved. It shows that such a box ran and what its models' machines were, not whose it was,
 * nor when: whoever saved the file wrote the time in it. */
export async function checkFile(text: string, release: BoxRelease, verify?: QuoteVerifier, keys: ModelCheck = createKeyCheck()): Promise<{ text: string; holds: boolean }> {
  const file = proofSchema.parse(JSON.parse(text));
  await verifyBox(file.box, { nonce: file.nonce, spkiHash: file.tls_key_sha256 }, release, verify);
  const models = await judged(file.models, keys);
  return { text: resultText(release, file.tls_key_sha256, models), holds: models.every(({ problem }) => !problem) };
}

const doorSchema = z.object({ v: z.literal(1), blocked: z.array(z.string()), renting: z.array(z.string()),
  rents: z.array(z.object({ site: z.string().max(300), at: z.number().int(), agreed: z.boolean() })),
  totals: z.array(z.object({ site: z.string(), opened: z.number(), sent: z.number(), bytes: z.number() })),
  left: z.array(z.object({ at: z.number(), how: z.enum(["opened", "sent", "refused"]), what: z.string(), bytes: z.number() })) });
const doorOf = async ({ url, agent, session }: BoxLink, wait = false) => doorSchema.parse((await ask(new URL(`/.private/door${wait ? "?wait=1" : ""}`, url), agent, "GET", undefined, { [SESSION_HEADER]: session })).body);

/** Asks the owner whether their agent may rent machines at a site with their wallet. Null leaves the question open. */
type Asks = (site: string) => Promise<boolean | null>;
/** Asks the owner about each such site, for as long as `link` gives this box. */
async function answerDoor(link: () => BoxLink | undefined, wallet: Wallet, asks: Asks): Promise<void> {
  for (let at = link(); at; at = link()) {
    try {
      for (const { site, at: when, agreed } of (await doorOf(at, true)).rents) {
        // Security: the wallet signs one of two sentences, which this program writes, and nothing for any other site.
        const known = rentalStatement(site, wallet.address, Math.floor(Date.now() / 1000)) !== null, yes = known && (agreed || await asks(site));
        if (yes === null) continue;
        // The owner may have taken longer than such a sentence holds. The box then asks for a new one.
        const statement = yes ? rentalStatement(site, wallet.address, when) : null;
        await ask(new URL("/.private/door", at.url), at.agent, "POST", { site, yes, ...(statement ? { signature: wallet.sign(statement) } : {}) }, { [SESSION_HEADER]: at.session });
      }
    } catch { await pause(3_000); }
  }
}

/** The site in what a person typed, an address or a name, or null. `www.` goes, so that the whole site is meant. */
export function siteIn(text: string): string | null {
  const typed = text.trim(), url = `https://${isIP(typed) === 6 ? `[${typed}]` : typed.replace(/^https?:\/\//i, "")}`, host = URL.canParse(url) ? new URL(url).hostname.replace(/^www\.(?=.+\.)/, "") : "";
  return host.length <= 253 && /^(?:[a-z0-9_-]+(?:\.[a-z0-9_-]+)+|\[[0-9a-f:]+\])$/.test(host) ? host.replace(/^\[|\]$/g, "") : null;
}

/** Closes a site to the agent, or opens it again, in the box when there is one and for the next. Returns the whole list. */
async function setBlocked(wallet: Wallet, site: string, on: boolean, link?: BoxLink): Promise<string[]> {
  const mine = blockedSites(wallet);
  let blocked: string[];
  if (link) {
    const { status, body } = await ask(new URL("/.private/blocked", link.url), link.agent, "POST", { site, on }, { [SESSION_HEADER]: link.session });
    if (status !== 200) throw new Error(refusalOf(body) ?? "The box did not take it.");
    ({ blocked } = z.object({ blocked: z.array(z.string()) }).parse(body));
  } else {
    blocked = [...mine.read().filter((one) => one !== site), ...(on ? [site] : [])];
    if (blocked.length > MAX_BLOCKED) throw new Error(`You can block ${MAX_BLOCKED} sites.`);
  }
  mine.write(blocked);
  return blocked;
}

/** What went out of the box, by its gate's own account. The agent has no other way out, and cannot write here. */
function leftText({ space }: BoxLink, { blocked, renting, totals, left }: z.infer<typeof doorSchema>): string {
  const lines = left.toReversed().map(({ at, how, what, bytes }) => `${new Date(at).toISOString()}  ${how.padEnd(7)} ${what}${bytes ? ` (${bytes} bytes)` : ""}`);
  return `${space === "sealed" ? "Your agent works offline: its gate opens no site to it." : "Your agent uses the internet, and its gate writes down where it goes and how much it sends."}

Sites you blocked: ${blocked.join(", ") || "none"}

Sites where you let your agent rent machines, until the box is turned off: ${renting.join(", ") || "none"}

What left the box, by the gate's own account. In all, since it was turned on:

${totals.toSorted((a, b) => b.bytes - a.bytes).map(({ site, opened, sent, bytes }) => `${site}  opened ${opened} times, sent to ${sent} times${bytes ? ` (${bytes} bytes)` : ""}`).join("\n") || "Nothing yet."}

The latest, newest first:

${lines.join("\n") || "Nothing yet."}

`.replace(/[^\P{C}\n]/gu, " ");
}

const errorOf = (body: unknown) => z.object({ error: z.object({ type: z.string().optional(), message: z.string() }) }).safeParse(body).data?.error, refusalOf = (body: unknown) => errorOf(body)?.message;

/** Whether an error is the network's, which has a code: that says nothing about what the box is. */
const OLDER = "The box runs on files older than this computer saw saved. Stop it with `arbos-private down --force`, then `arbos-private up --accept-older` starts it from them.";
const unanswered = (error: NodeJS.ErrnoException) => Boolean(error.code ?? (error.cause as NodeJS.ErrnoException | undefined)?.code);

/** What a check of a box went by, in hex: Intel's signature under the quote, the number it had to answer, the firmware and program it runs, and
 * the key of the connection. */
export interface Proved { signature: string; nonce: string; firmware: string; program: string; connection: string }

/** Opens an attested box: signs for this very box and request, and only then hands over the relay token and vault key.
 * `newToken` is asked last, so that a box which proves nothing costs no token. The box starts no agent on files older than `savedAt`.
 * A box that somebody opened is joined in the space it was opened for. One that nobody did becomes the wallet's space, and only
 * where the caller `claims` it: which space a box is, is for the person to choose. */
export async function openBox(url: string, wallet: Wallet, newToken: (proved: Proved) => Promise<string>, release: BoxRelease, verify?: QuoteVerifier, savedAt: (wallet: Wallet) => number = () => 0, claims = true, blocked?: ReturnType<typeof blockedSites>): Promise<Omit<BoxLink, "url">> {
  const { agent, spkiHash, proved } = await proven(url, release, verify);
  const { space, ...challenge } = z.object({ nonce: z.string().regex(/^[0-9a-f]{64}$/), expires: z.number().int(), space: z.enum(SPACES).nullable() }).parse((await ask(new URL("/.private/challenge", url), agent, "POST", {})).body);
  if (!space && !claims) { agent.destroy(); throw new Failure("gone", "The private box is on, and not opened yet. `arbos-private up` opens it."); }
  const token = await newToken(proved), inside = space ? wallet.in(space) : wallet;
  const body = JSON.stringify({ token, space: inside.space, vaultKey: inside.vaultKey, savedAt: savedAt(inside), blocked: blocked?.read() ?? [] });
  const statement = openStatement({ box: spkiHash, address: wallet.address, ...challenge, body });
  const opened = await ask(new URL("/.private/open", url), agent, "POST", { address: wallet.address, statement, signature: wallet.sign(statement), body });
  if (errorOf(opened.body)?.type === "older_files") throw new Failure("older", OLDER);
  if (opened.status !== 200) throw new Error(refusalOf(opened.body) ?? "The box did not open.");
  const { session, blocked: all } = z.object({ session: z.string(), blocked: z.array(z.string()) }).parse(opened.body);
  // With those that another of the owner's computers blocked.
  if (all.length) blocked?.write(all);
  return { agent, space: inside.space, session };
}

export interface BoxLink { url: string; agent: Agent; session: string; space: Space }
export async function boxStatus({ url, agent, session }: BoxLink) {
  const { body } = await ask(new URL("/.private/status", url), agent, "GET", undefined, { [SESSION_HEADER]: session });
  return z.object({ state: z.enum(["locked", "starting", "asking", "open", "failed"]), error: z.string().optional(), saved_at: z.number().nullable() }).parse(body);
}

// ---- This computer ---------------------------------------------------------------------------------------------------

/** When this wallet's newest snapshot in its space known to this computer was made. Arbos keeps the snapshots and could hold the
 * newest back; only the owner's side can remember that there was one. */
export function lastSaved(wallet: Wallet, folder = join(homedir(), ".arbos-private")) {
  const file = join(folder, `${wallet.address}${wallet.space === "sealed" ? "" : `.${wallet.space}`}.json`);
  return {
    read(): number {
      let text: string;
      try { text = readFileSync(file, "utf8"); } catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return 0; throw error; }
      try { return z.object({ savedAt: z.number().int().nonnegative() }).parse(JSON.parse(text)).savedAt; } catch {
        throw new Error(`${file} is damaged. It holds when this computer last saw your agent saved. Delete it to go on without that check.`);
      }
    },
    /** Never takes an older time: that is what a store that was rolled back would show. */
    write(savedAt: number | null) {
      if (!savedAt || savedAt <= this.read()) return;
      mkdirSync(folder, { recursive: true, mode: 0o700 });
      writeFileSync(`${file}.${process.pid}`, JSON.stringify({ savedAt }), { mode: 0o600 });
      renameSync(`${file}.${process.pid}`, file);
    },
    forget() { rmSync(file, { force: true }); },
  };
}

/** The sites this wallet's owner blocked, as this computer knows them. The box is told before its agent starts. */
export function blockedSites(wallet: Wallet, folder = join(homedir(), ".arbos-private")) {
  const file = join(folder, `${wallet.address}.blocked.json`);
  return {
    read(): string[] {
      let text: string;
      try { text = readFileSync(file, "utf8"); } catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return []; throw error; }
      try { return z.array(z.string()).parse(JSON.parse(text)); } catch { throw new Error(`${file} is damaged. It holds the sites you blocked. Delete it to go on without them.`); }
    },
    write(sites: string[]) {
      mkdirSync(folder, { recursive: true, mode: 0o700 });
      writeFileSync(`${file}.${process.pid}`, JSON.stringify(sites), { mode: 0o600 });
      renameSync(`${file}.${process.pid}`, file);
    },
    forget() { rmSync(file, { force: true }); },
  };
}

/** Security: the page is the agent's program too, and on this computer no door stands before it. Whatever rules it came
 * with, it loads from and speaks to the box alone. A browser holds a page to every policy it is given. No policy holds
 * WebRTC or a link to another site, so only the desktop app, which stops both, keeps a dishonest page in. */
const pageRules = (own: string | string[] | undefined, host: string): OutgoingHttpHeaders => ({
  "content-security-policy": `${own ? `${own}, ` : ""}default-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob:; connect-src 'self' ws://${host} data: blob:; form-action 'self'; base-uri 'self'; object-src 'none'`,
  "x-dns-prefetch-control": "off", "referrer-policy": "no-referrer",
});
const notProved = (error: Error) => `${unanswered(error) ? "The box could not be checked now." : "The box did not prove itself."} ${error.message}`;

const COOKIE = "arbos_private";
/** Where a company's sign-in page sends the owner's browser back to (server/mcp-oauth.ts), and what it may bring. */
const SIGN_IN_RETURN = "/mcp-oauth/callback", RETURNED = new Set(["code", "state", "iss", "error"]);
/** Serves the box's app to this computer's browser. Another program or web page here must not get in, so the first
 * visit carries `key`, later ones a strict cookie, and a request for any other host name is refused. */
export function serveLocally(link: () => BoxLink | undefined, relink: () => void, wallet: Wallet, prove: (link: BoxLink) => Promise<string>) {
  // Security: a browser sends a cookie to every port of a host, so on 127.0.0.1 any program here could collect this one.
  // This name is the wallet's own in one space. It stays the same, and so the app keeps its settings in the browser. The
  // open space has another, or its page could read what the sealed one's left there.
  const name = ({ space }: BoxLink) => createHash("sha256").update(`arbos/private-host/v1\n${wallet.in(space).vaultKey}`).digest("hex").slice(0, 32);
  let port = 0;
  const key = randomBytes(32).toString("hex"), cookie = randomBytes(32).toString("hex");
  const equal = (a: string, b: string) => { const [x, y] = [Buffer.from(a), Buffer.from(b)]; return x.length === y.length && timingSafeEqual(x, y); };
  const host = () => { const at = link(); return at ? `${name(at)}.localhost:${port}` : ""; };
  const known = (req: IncomingMessage) => req.headers.host === host() && (!req.headers.origin || req.headers.origin === `http://${host()}`)
    && (req.headers.cookie ?? "").split("; ").some((pair) => pair.startsWith(`${COOKIE}=`) && equal(pair.slice(COOKIE.length + 1), cookie));
  const forward = (req: IncomingMessage, path = req.url) => {
    const { url, agent, session } = link()!;
    // The path goes as it came: read as an address, one that starts with // would name another host.
    return request(new URL(url), { agent, method: req.method, path, headers: { ...askedHeaders(req), ...(req.headers.upgrade ? { connection: "Upgrade", upgrade: req.headers.upgrade } : {}), [SESSION_HEADER]: session } });
  };
  const handle = (req: IncomingMessage, res: ServerResponse) => {
    if (!req.url?.startsWith("/") || !URL.canParse(req.url, "http://127.0.0.1")) { res.writeHead(400); return void res.end(); }
    const url = new URL(req.url, "http://127.0.0.1"), presented = url.searchParams.get("key");
    if (req.method === "GET" && url.pathname === "/" && presented && req.headers.host === host() && equal(presented, key)) {
      res.writeHead(302, { location: "/", "set-cookie": `${COOKIE}=${cookie}; Path=/; HttpOnly; SameSite=Strict`, "cache-control": "no-store", "referrer-policy": "no-referrer" });
      return void res.end();
    }
    if (req.method === "GET" && url.pathname === SIGN_IN_RETURN && req.headers.host === `127.0.0.1:${port}`) {
      // Security: this comes from the owner's ordinary browser, which has no cookie for the page. The box checks the
      // one-time state. The agent's own words must not reach that browser, so only whether it worked does.
      const kept = new URLSearchParams([...url.searchParams].filter(([field]) => RETURNED.has(field)));
      const say = (worked: boolean) => {
        res.writeHead(worked ? 200 : 400, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer" });
        res.end(worked ? "Signed in. You can close this tab and go back to Arbos." : "This sign-in did not work. Close this tab, go back to Arbos and try again.");
      };
      // A box can still be starting: the sign-in began in one that is gone.
      if (!link()) return say(false);
      const returned = forward(req, `${SIGN_IN_RETURN}?${kept}`);
      returned.once("response", (from) => { from.resume(); say(from.statusCode === 200); }).once("error", () => { if (!res.headersSent) say(false); });
      return void returned.end();
    }
    if (!known(req)) { res.writeHead(403, { "content-type": "text/plain; charset=utf-8" }); return void res.end("Open the link that arbos-private printed."); }
    if (req.method === "GET" && url.pathname === "/.private/proof") {
      // Answered here and not by the box: it is this computer that does the checking.
      const say = (status: number, text: string) => { res.writeHead(status, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" }); res.end(text); };
      return void prove(link()!).then((text) => say(200, text), (error: Error) => say(502, notProved(error)));
    }
    // Security: the rest of these are the gate's, and only this program may ask for them: the page is the agent's to write.
    // The same test of the same reading of the path as the gate's.
    if (url.pathname.startsWith("/.private/")) { res.writeHead(404); return void res.end(); }
    const upstream = forward(req);
    upstream.once("response", (from) => {
      if (from.headers[SESSION_HEADER]) relink();
      passAnswer(from, res, pageRules(from.headers["content-security-policy"], host()));
    });
    upstream.once("error", () => {
      if (res.headersSent) return void res.destroy();
      if (res.destroyed) return;
      relink();
      res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "The private box is not answering. Checking it again." }));
    });
    res.once("close", () => upstream.destroy());
    req.pipe(upstream);
  };
  const upgrade = (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    socket.on("error", () => socket.destroy());
    if (!req.url?.startsWith("/") || !URL.canParse(req.url, "http://127.0.0.1") || !known(req)) return refuseUpgrade(socket, "403 Forbidden");
    joinUpgrade(forward(req), socket, head, relink);
  };
  // Both of this computer's addresses: a browser may try either, and another program could sit on the one left out.
  const servers = ["127.0.0.1", "::1"].map((address) => ({ address, server: createServer(handle).on("upgrade", upgrade) }));
  return {
    key,
    /** The page's address, once there is a box. */
    address: () => `http://${host()}`,
    async listen(wanted: number): Promise<void> {
      for (const { address, server } of servers) {
        try { await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(port || wanted, address, resolve); }); } catch (error) {
          // This computer has no IPv6.
          if (address === "::1" && ["EADDRNOTAVAIL", "EAFNOSUPPORT"].includes((error as NodeJS.ErrnoException).code ?? "")) continue;
          throw error;
        }
        port = (server.address() as AddressInfo).port;
      }
    },
    close() { for (const { server } of servers) { server.close(); server.closeAllConnections(); } },
  };
}

// ---- Commands --------------------------------------------------------------------------------------------------------

const HELP = `arbos-private: an agent only you can read, paid for and opened with a Bittensor hotkey

  up      start your private agent, or connect to it, and open it on this computer
          Your agent can use the internet. \`verify\` lists where it went and what it sent.
          --offline starts a separate place instead, with files of its own and no internet.
          --accept-older starts it even when files this computer saw saved are missing
  verify  check the running box again, and list what your agent opened and sent
          --save <file> keeps the proof. It shows which models you used, and when.
  block <site>, unblock <site>  close a site to your agent, or open it again
  check <file>  check such a proof. It needs no wallet and nothing from Arbos
  fund    show the address to send TAO to, and your balance
  down    save the agent and stop the box
          --force stops it without that last save, --erase also deletes everything saved

  --wallet <file>  the hotkey file, for example ~/.bittensor/wallets/default/hotkeys/default
  --port <number>  the port on this computer (default 8717)
  --relay <url>    default https://relay.arbos.life

The hotkey opens and decrypts everything. Keep a copy of it, and keep no funds on it.`;

/** One visit to Arbos. The session is not kept: a connector may run for days, and signs in again when it needs to. */
async function atArbos<T>(relay: string, wallet: Wallet, visit: (arbos: Arbos) => Promise<T>): Promise<T> {
  const arbos = await signIn(relay, wallet);
  try { return await visit(arbos); } finally { await arbos.signOut(); }
}

/** How a box is opened. `signal` ends the wait for it. `recalls` asks the person whether what was saved at that time is the
 * last they did, which a computer that never saw this space saved cannot know. Without it no box is opened that asks. `passed`
 * is told of each step once it is done: the machine answers, it proved itself with these values, the saved files are back. */
interface Opening { passed?: ((step: "computer" | "proof" | "files", proved?: Proved) => void) | undefined; recalls?: ((savedAt: number) => Promise<boolean>) | undefined; claims?: boolean | undefined; acceptOlder?: boolean | undefined; verify?: QuoteVerifier | undefined; keys?: ModelCheck | undefined; signal?: AbortSignal | undefined }

async function connected(arbos: Arbos, wallet: Wallet, release: BoxRelease, box: Box, { acceptOlder = false, recalls, claims, verify, signal, passed }: Opening = {}): Promise<BoxLink> {
  // The token is asked for once the box has proved itself, and not before.
  const url = box.url!, link = { url, ...await openBox(url, wallet, (proved) => { passed?.("proof", proved); return arbos.token(box.id); }, release, verify, (inside) => acceptOlder ? 0 : lastSaved(inside).read(), claims, blockedSites(wallet)) }, seen = lastSaved(wallet.in(link.space));
  for (let since = Date.now(); ; await pause(200, signal)) {
    const { state, error, saved_at } = await patiently(() => boxStatus(link), signal);
    if (state === "open" || state === "starting" && saved_at) passed?.("files");
    if (state === "open") {
      if (acceptOlder) seen.forget();
      // It may have been started from another computer, which could not know of the newer files.
      if ((saved_at ?? 0) < seen.read()) throw new Failure("older", OLDER);
      seen.write(saved_at);
      return link;
    }
    if (state === "asking" && saved_at) {
      if (!acceptOlder && !recalls) { link.agent.destroy(); throw new Failure("gone", "The private box is on, and waits for you to say whether its newest saved files are your last. `arbos-private up` asks you."); }
      if (!acceptOlder && !await recalls!(saved_at)) { link.agent.destroy(); throw new Failure("older", "You worked after the newest save that Arbos shows, so someone may have removed or held back a later one. `arbos-private up --accept-older` starts from what is left."); }
      signal?.throwIfAborted();
      // The person's time to answer is not the box's to start.
      since = Date.now();
      // Refused when another computer answered first, which the next status shows.
      await patiently(() => ask(new URL("/.private/confirm", url), link.agent, "POST", { saved_at }, { [SESSION_HEADER]: link.session }), signal);
    }
    if (state === "failed") throw error === ROLLED_BACK ? new Failure("older", error) : new Error(error ?? "The box did not start.");
    // A large agent takes its time to come back.
    if (Date.now() - since > 60 * 60_000) throw new Error("The box is taking too long to start.");
  }
}

/** A machine runs before its gate does: it still has to fetch the image. Any answer over TLS ends the wait; whether the
 * gate can be trusted is asked after. */
export async function answers(url: string, waitMs = 15 * 60_000, everyMs = 1_000, signal?: AbortSignal): Promise<void> {
  const agent = new Agent({ rejectUnauthorized: false });
  try {
    for (const since = Date.now(); ; await pause(everyMs, signal)) {
      if (await ask(new URL("/.private/status", url), agent).then(() => true, () => false)) return;
      if (Date.now() - since > waitMs) throw new Error("The box is taking too long to start.");
    }
  } finally { agent.destroy(); }
}

/** The account's one box, once one that is being shut down is gone: until then it may still save, and no other can start. */
async function settled(arbos: Arbos, signal?: AbortSignal): Promise<Box | undefined> {
  for (const since = Date.now(); ; await pause(1_000, signal)) {
    const box = await patiently(arbos.box, signal);
    if (box?.state !== "closing") return box;
    if (Date.now() - since > 10 * 60_000) throw new Error("The last box is still shutting down. Try again in a few minutes.");
  }
}

/** Connects to the wallet's box. When there is none it starts one, which costs. With `create` false it only joins one that is open. */
export async function started(arbos: Arbos, wallet: Wallet, release: BoxRelease, { create = true, ...opening }: Opening & { create?: boolean | undefined } = {}): Promise<BoxLink> {
  const { signal } = opening, before = await settled(arbos, signal);
  let box = before;
  if (!box) {
    if (!create) throw new Failure("gone", "No private box is running.");
    const offer = await arbos.offer();
    if (!offer.enabled || offer.usd_per_hour_micros === null) throw new Failure("off", "Arbos is not offering private boxes right now.");
    signal?.throwIfAborted();
    console.log(`Starting a private box at $${(offer.usd_per_hour_micros / 1e6).toFixed(3)} an hour.`);
    const id = crypto.randomUUID();
    box = await patiently(() => arbos.create(id), signal).catch((error: Error) => {
      throw error instanceof Refused ? error : new Error(`${error.message} A box may have started, and costs. \`arbos-private down --force\` stops it.`);
    });
  }
  const { id } = box;
  try {
    for (const since = Date.now(); box?.state !== "running" || !box.url; box = await patiently(arbos.box, signal)) {
      if (!box) throw new Error("The box did not start.");
      if (Date.now() - since > 15 * 60_000) throw new Error("The box is taking too long to start.");
      await pause(1_000, signal);
    }
    await answers(box.url, undefined, undefined, signal);
    opening.passed?.("computer");
    return await connected(arbos, wallet, release, box, { ...opening, claims: create });
  } catch (error) {
    // One this run started would go on costing. One that was there before may hold unsaved work.
    const stopped = !before && await patiently(() => arbos.close(id)).then(() => true, () => false);
    throw new Error(`${(error as Error).message} ${stopped ? "The box was stopped." : "The box may still be running, and costs. `arbos-private down --force` stops it."}`, { cause: error });
  }
}

const fund = async (arbos: Arbos) => console.log(`Balance: $${(await arbos.balance()).toFixed(2)}\nSend TAO to ${await arbos.depositAddress()}\nTransfers are public on the chain: they show which address paid.`);

/** Saves the agent and stops its box. With `force` it stops without that last save. */
async function stopped(arbos: Arbos, wallet: Wallet, release: () => BoxRelease, force: boolean, verify?: QuoteVerifier): Promise<Box | undefined> {
  const box = await arbos.box();
  if (box?.state === "running" && !force) {
    const link = await patiently(() => connected(arbos, wallet, release(), box, { verify, claims: false }), undefined, unanswered).catch((error: Error) => {
      // One that nobody opened since it started holds nothing to save.
      if (kindOf(error) === "gone") return null;
      throw new Error(`${error.message} The box was left running. --force stops it, and keeps what was saved before.`);
    });
    if (!link) { await patiently(() => arbos.close(box.id, true)); return box; }
    // To stop a rented machine, the box may have to sign in once more where the owner already agreed to. Nothing new is asked now.
    let saving = true;
    void answerDoor(() => saving ? link : undefined, wallet, () => pause(1_000).then(() => null));
    const { status, body } = await patiently(() => ask(new URL("/.private/save", link.url), link.agent, "POST", {}, { [SESSION_HEADER]: link.session }, 60 * 60_000), undefined, unanswered).finally(() => { saving = false; });
    link.agent.destroy();
    if (status !== 200) {
      const why = `${refusalOf(body) ?? "The box could not save the agent."} The box was left running. --force stops it, and keeps what was saved before.`;
      throw errorOf(body)?.type === "rental_open" ? new Failure("rented", why) : new Error(why);
    }
    lastSaved(wallet.in(link.space)).write(z.object({ saved_at: z.number().nullable() }).parse(body).saved_at);
  }
  if (box) await patiently(() => arbos.close(box.id, box.state === "running" && !force));
  return box;
}

/** Deletes everything that was saved in either space, once the box is gone. */
const erased = async (arbos: Arbos, wallet: Wallet) => { await settled(arbos); await arbos.erase(); for (const space of SPACES) lastSaved(wallet.in(space)).forget(); blockedSites(wallet).forget(); };

const down = async (arbos: Arbos, wallet: Wallet, force: boolean, erase: boolean) => {
  if (erase) {
    const asked = createInterface({ input: process.stdin, output: process.stdout });
    const said = await asked.question("This deletes your agent and everything it saved. Nobody can bring it back. Type erase to go on: ");
    asked.close();
    if (said.trim() !== "erase") throw new Error("Nothing was stopped or deleted.");
  }
  const box = await stopped(arbos, wallet, () => pinnedRelease(published), force || erase);
  if (erase) await erased(arbos, wallet);
  console.log(erase ? "Stopped, and the saved files are deleted." : !box ? "No private box is running." : force ? "Stopped without a last save. `up` brings back what was saved before." : "Stopped. Your agent is saved, and `up` brings it back.");
};

const verify = async (arbos: Arbos, wallet: Wallet, save?: string) => {
  const release = pinnedRelease(published), box = await arbos.box();
  if (box?.state !== "running" || !box.url) throw new Error("No private box is running.");
  const link = await connected(arbos, wallet, release, box, { claims: false });
  const { text, file } = await proof(link, release);
  if (save) writeFileSync(save, JSON.stringify(file), { mode: 0o600 });
  console.log(text);
  link.agent.destroy();
};

interface Joining extends Opening {
  asks: Asks;
  port: number; create?: boolean | undefined; say: (line: unknown) => void; lost: (error: Error) => void;
}
/** Joins this computer to the wallet's box, starting one when there is none, and keeps it joined when the box restarts.
 * `lost` is told of a box that is gone or can no longer be trusted, and `say` everything worth knowing. */
async function connect({ relay, wallet, release, port, say, lost, asks, ...opening }: Joining & { relay: string; wallet: Wallet; release: BoxRelease }) {
  const { verify, keys } = opening;
  let link: BoxLink | undefined, linking = false, closed = false, watching: NodeJS.Timeout | undefined;
  const close = () => { closed = true; clearInterval(watching); local.close(); link?.agent.destroy(); };
  const relink = async () => {
    if (linking || closed) return;
    linking = true;
    try {
      // A box that restarted has a new key and an empty disk: it proves itself again before it gets anything.
      const next = await atArbos(relay, wallet, async (arbos) => {
        const box = await arbos.box();
        if (box?.state !== "running" || !box.url) throw new Failure("gone", "The private box has stopped. Your agent is saved: run `arbos-private up` to start it again.");
        await answers(box.url);
        // Only the box that this computer was joined to becomes the same space again. Another one is for whoever started it to open.
        return connected(arbos, wallet.in(link!.space), release, box, { verify, claims: box.url === link!.url });
      });
      if (closed) return next.agent.destroy();
      // Opened anew from another computer. The page here is the first space's, and may not become the second's.
      if (next.space !== link!.space) { next.agent.destroy(); throw new Failure("gone", "The private box was turned on for your other space. Run `arbos-private up` to join it."); }
      link?.agent.destroy();
      link = next;
      say("Connected to the box again.");
    } catch (error) {
      say(error);
      // A refusal by Arbos says nothing about the box, and is asked again.
      const kind = kindOf(error);
      if (kind && kind !== "refused" && !closed) lost(error as Error);
    }
    await pause(5_000);
    linking = false;
  };
  /** Security: a box that no longer proves itself is let go of at once. */
  const proved = (at: BoxLink) => proof(at, release, verify, keys).catch((error: unknown) => {
    if (kindOf(error) === "unproven" && !closed) { close(); say(error); lost(error as Error); }
    throw error;
  });
  const local = serveLocally(() => link, () => void relink(), wallet, async (at) => (await proved(at)).text);
  // The port and this computer's own notes come first too. Nobody has the key to this page before it is given out below.
  for (const space of SPACES) lastSaved(wallet.in(space)).read();
  try {
    await local.listen(port);
    const arbos = await signIn(relay, wallet);
    // The person waits for the page, and not for this session to end.
    link = await started(arbos, wallet, release, opening).finally(() => void arbos.signOut());
    const address = local.address(), { space } = link;
    void answerDoor(() => closed ? undefined : link, wallet, asks);
    watching = setInterval(() => { boxStatus(link!).then(({ saved_at }) => lastSaved(wallet.in(space)).write(saved_at)).catch(() => {}); }, 60_000);
    return { space, address, start: `${address}/?key=${local.key}`,
      /** For a window the box has no part in: the page is the agent's, and can draw anything. */
      proof: () => proved(link!),
      block: (site: string, on: boolean) => setBlocked(wallet, site, on, link),
      close };
  } catch (error) { local.close(); throw error; }
}

async function up(relay: string, wallet: Wallet, port: number, acceptOlder: boolean): Promise<void> {
  // First of all: a build that could not trust a box must not have one started and paid for.
  const release = pinnedRelease(published);
  const terminal = createInterface({ input: process.stdin, output: process.stdout });
  const asks: Asks = async (site) => /^y(?:es)?$/i.test((await terminal.question(`Your agent wants to rent machines at ${site}. It signs in there with your key and can spend the balance you have there. That site, and whoever runs a rented machine, can learn anything your agent sends them. Allow it until the box is off? [y/N] `)).trim());
  const recalls = async (at: number) => /^no?$/i.test((await terminal.question(`Your newest save was made at ${new Date(at).toLocaleString()}. This computer never saw your agent saved, so it cannot tell whether a later one is missing. Did you work after that? [Y/n] `)).trim());
  const { space, start, close } = await connect({ relay, wallet, release, port, acceptOlder, asks, recalls, say: (line) => line instanceof Error ? report(line) : console.log(line), lost: () => {} });
  console.log(`The box proved what it runs, and is yours. ${space === "sealed" ? "Your agent works offline here." : "Your agent can use the internet."}\nOpen ${start}\nCtrl+C disconnects. The box keeps working, and costs, until \`arbos-private down\`.`);
  await new Promise<void>((resolve) => { process.once("SIGINT", resolve); terminal.once("SIGINT", resolve); });
  terminal.close();
  close();
}

/** What the desktop app does with a private account. Null in a build that has no published box to trust. */
export function privateAccounts(relay: string, release: BoxRelease | null = Object.keys(published).length ? pinnedRelease(published) : null, verify?: QuoteVerifier, keys?: ModelCheck) {
  return release && {
    /** A session for the app itself and never the box, by the wallet's signature: `device` is its name in the account. */
    enter: (wallet: Wallet, device: string) => grant(relay, wallet, device),
    /** The account as it is now: whether its box is on, its credit, what an hour costs (null when Arbos offers none), and where to send TAO. */
    account: (wallet: Wallet) => atArbos(relay, wallet, async (arbos) => {
      const [box, offer, balance, deposit] = await Promise.all([arbos.box(), arbos.offer(), arbos.balance(), arbos.depositAddress().catch(() => null)]);
      // One that is shutting down is off to its owner. Whatever needs it gone waits for that itself.
      return { on: Boolean(box) && box?.state !== "closing", balance, deposit, price: offer.enabled && offer.usd_per_hour_micros !== null ? offer.usd_per_hour_micros / 1e6 : null };
    }),
    connect: (wallet: Wallet, options: Joining) => connect({ relay, wallet, release, verify, keys, ...options }),
    turnOff: (wallet: Wallet, force = false) => atArbos(relay, wallet, async (arbos) => { await stopped(arbos, wallet, () => release, force, verify); }),
    erase: (wallet: Wallet) => atArbos(relay, wallet, (arbos) => erased(arbos, wallet)),
  };
}

async function main(): Promise<void> {
  const { values, positionals: [command = "help", path] } = parseArgs({ allowPositionals: true, options: { wallet: { type: "string" }, relay: { type: "string", default: "https://relay.arbos.life" }, port: { type: "string", default: "8717" }, force: { type: "boolean", default: false }, erase: { type: "boolean", default: false }, "accept-older": { type: "boolean", default: false }, offline: { type: "boolean", default: false }, save: { type: "string" } } });
  if (command === "check" && path) {
    const { text, holds } = await checkFile(readFileSync(path, "utf8"), pinnedRelease(published));
    console.log(text);
    if (!holds) process.exitCode = 1;
    return;
  }
  const blocks = command === "block" || command === "unblock", site = blocks && path ? siteIn(path) : null;
  if (blocks && !site) throw new Error("Name one site, such as example.com.");
  if (!blocks && !["up", "verify", "fund", "down"].includes(command)) return void console.log(HELP);
  if (!values.wallet) throw new Error("Name your hotkey file with --wallet.");
  const relay = new URL(values.relay).origin;
  if (!relay.startsWith("https://") && !/^http:\/\/(127\.0\.0\.1|localhost)(:|$)/.test(relay)) throw new Error("--relay must be an https address.");
  const wallet = walletFromKeyfile(readFileSync(values.wallet, "utf8"));
  if (command === "up") return up(relay, wallet.in(values.offline ? "sealed" : "open"), Number(values.port), values["accept-older"]);
  if (site) return atArbos(relay, wallet, async (arbos) => {
    const box = await arbos.box(), link = box?.state === "running" && box.url ? await connected(arbos, wallet, pinnedRelease(published), box, { claims: false }).catch((error: Error) => { if (kindOf(error) === "gone") return undefined; throw error; }) : undefined;
    console.log(`Blocked: ${(await setBlocked(wallet, site, command === "block", link)).join(", ") || "none"}`);
    link?.agent.destroy();
  });
  await atArbos(relay, wallet, (arbos) => command === "fund" ? fund(arbos) : command === "verify" ? verify(arbos, wallet, values.save) : down(arbos, wallet, values.force, values.erase));
}

if (import.meta.main) main().catch((error: unknown) => { report(error); process.exitCode = 1; });
