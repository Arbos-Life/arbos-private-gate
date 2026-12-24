#!/usr/bin/env node
// Starts a private agent with nothing but a Bittensor hotkey, proves to its owner what is running, and serves the agent's
// own app on this computer (docs/arbos/PRIVATE-AGENTS.md). The desktop app uses it (electron/arbos-private.mjs), and it is
// a command of its own, `arbos-private`.
import { createHash, randomBytes, timingSafeEqual, type X509Certificate } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type OutgoingHttpHeaders, type ServerResponse } from "node:http";
import { Agent, request } from "node:https";
import type { AddressInfo } from "node:net";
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
import { ROLLED_BACK } from "./vault.ts";
import { FINNEY, keyfileOf, openStatement, publicKeyOf, walletFromKeyfile, type Wallet } from "./wallet.ts";

export { keyfileOf, walletFromKeyfile };

const boxSchema = z.object({ v: z.literal(1), id: z.string().regex(/^pb_[0-9a-f]{32}$/), owner: z.string(), state: z.enum(["creating", "running", "closing", "closed", "failed"]), url: z.url({ protocol: /^https$/ }).nullable(),
  compose_hash: z.string(), usd_per_hour_micros: z.number(), created_at: z.number(), ready_at: z.number().nullable(), closed_at: z.number().nullable(), error: z.string().nullable() }).strict();
type Box = z.infer<typeof boxSchema>;
/** Throws once `signal` ends the wait. */
const pause = (ms: number, signal?: AbortSignal) => delay(ms, undefined, { signal });
/** An answer, and it was no. */
class Refused extends Error {}
/** A failure the desktop app has words of its own for: the box proved nothing, its files are older than ones this
 * computer saw saved, it is no longer there, or Arbos offers none. For one that Arbos refused, it shows Arbos' words. */
type Kind = "unproven" | "older" | "gone" | "off" | "refused";
class Failure extends Error {
  readonly kind: Kind;
  constructor(kind: Kind, message: string) { super(message); this.kind = kind; }
}
export const kindOf = (error: unknown): Kind | null => error instanceof Failure ? error.kind : error instanceof Refused ? "refused" : error instanceof Error && error.cause ? kindOf(error.cause) : null;
/** An error may carry the relay's or the box's words, and those must not steer the terminal. */
const report = (error: unknown) => console.error((error instanceof Error ? error.message : String(error)).replace(/\p{C}/gu, " "));
/** Asks again for three minutes when there is no answer, so that a gap in the network does not end a long start. One
 * unanswered call can take a minute by itself. */
async function patiently<T>(asked: () => Promise<T>, signal?: AbortSignal): Promise<T> {
  for (const since = Date.now(); ; await pause(3_000, signal)) {
    try { return await asked(); } catch (error) { if (error instanceof Refused || Date.now() - since > 3 * 60_000) throw error; }
  }
}
/** Arbos lets a session live for an hour, and starting or saving a large agent can take longer. */
const SESSION_MS = 30 * 60_000;

// ---- Arbos -----------------------------------------------------------------------------------------------------------

/** Signs in to Arbos with the wallet alone. The answers are the relay's: nothing the box is trusted for rests on them. */
export async function signIn(relay: string, wallet: Wallet) {
  const call = async <T>(method: string, path: string, schema: z.ZodType<T>, body?: unknown, token?: string): Promise<T> => {
    const response = await fetch(`${relay}${path}`, { method, redirect: "error", signal: AbortSignal.timeout(60_000),
      headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...(token ? { authorization: `Bearer ${token}` } : {}) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    const answer: unknown = response.status === 204 ? null : await response.json().catch(() => null);
    if (!response.ok) throw new (response.status < 500 ? Refused : Error)(z.object({ error: z.object({ message: z.string() }) }).safeParse(answer).data?.error.message ?? `Arbos answered ${response.status}.`);
    return schema.parse(answer);
  };
  const redirect = "http://127.0.0.1/", device = "Private agent";
  const enter = async () => {
    const verifier = randomBytes(32).toString("base64url"), challenge = createHash("sha256").update(verifier).digest("base64url");
    const { nonce, expires } = await call("POST", "/auth/wallet/challenge", z.object({ nonce: z.string().regex(/^[\w-]{16,128}$/), expires: z.number().int() }));
    // Names the relay it was asked by, so that one relay cannot pass it on to another.
    const statement = ["arbos/wallet-signin/v2", "action:Sign in to Arbos", "request:POST /auth/wallet/verify", `origin:${relay}`, `chain:${FINNEY}`, `address:${wallet.address}`, `redirect:${redirect}`, `device:${device}`, `challenge:${challenge}`, `nonce:${nonce}`, `expires:${expires}`].join("\n");
    const back = await call("POST", "/auth/wallet/verify", z.object({ redirect: z.string() }), { address: wallet.address, statement, signature: wallet.sign(statement), redirect,
      device_name: device, code_challenge: challenge });
    return (await call("POST", "/auth/token", z.object({ access_token: z.string() }), { grant_code: new URL(back.redirect).searchParams.get("code"), code_verifier: verifier })).access_token;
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
    close: (id: string) => authed("DELETE", `/private/boxes/${id}`, z.null()),
    erase: () => authed("DELETE", "/private/vault", z.null()),
    signOut: () => authed("POST", "/auth/logout", z.unknown()).catch(() => {}),
  };
}
type Arbos = Awaited<ReturnType<typeof signIn>>;

// ---- The box ----------------------------------------------------------------------------------------------------------

interface Reply { status: number; body: unknown; cert: X509Certificate | undefined }
const ask = (url: URL, agent: Agent, method = "GET", body?: unknown, headers: OutgoingHttpHeaders = {}, waitMs = 60_000) => new Promise<Reply>((resolve, reject) => {
  const asked = request(url, { agent, method, timeout: waitMs, headers: { ...headers, ...(body === undefined ? {} : { "content-type": "application/json" }) } }, async (res) => {
    try {
      const cert = (res.socket as TLSSocket).getPeerX509Certificate();
      let text = "";
      for await (const chunk of res) if ((text += chunk).length > 2 * 1024 * 1024) throw new Error("The box sent too much.");
      resolve({ status: res.statusCode ?? 0, body: JSON.parse(text), cert });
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
    if (status !== 200 || !cert) throw new Error("The box did not prove what it is.");
    const spkiHash = spkiHashOf(cert);
    const evidence = boxEvidenceSchema.parse(body);
    await verifyBox(evidence, { nonce, spkiHash }, release, verify);
    if (cert.validFromDate.getTime() > Date.now()) throw new Error("This computer's clock is behind. Set it to the right time and try again.");
    // The box's own certificate is now the only authority: a connection to any other key fails before a byte is sent.
    // Said in full, because NODE_TLS_REJECT_UNAUTHORIZED=0 in the owner's shell would otherwise switch this off.
    return { spkiHash, nonce, evidence, agent: new Agent({ rejectUnauthorized: true, ca: cert.toString(), checkServerIdentity: () => undefined, keepAlive: true, minVersion: "TLSv1.3" }) };
  } finally { first.destroy(); }
}

/** Checks the box again, now, and says what was checked, with all that someone else needs to check it for themselves. */
export async function proof(url: string, release: BoxRelease, verify?: QuoteVerifier): Promise<string> {
  const { spkiHash, nonce, evidence, agent } = await attest(url, release, verify);
  agent.destroy();
  return `This private box proved itself at ${new Date().toISOString()}.

Machine: Intel signed its quote just now, and its platform is up to date.
Guest image: one this build of arbos-private knows.
Program: ${release.compose_hash}
This connection's key: ${spkiHash}

To check it yourself, see "What is checked" in docs/arbos/PRIVATE-AGENTS.md. This is what the box answered.

${JSON.stringify({ nonce, tls_key_sha256: spkiHash, ...evidence }, null, 2)}
`;
}

const refusalOf = (body: unknown) => z.object({ error: z.object({ message: z.string() }) }).safeParse(body).data?.error.message;

/** Whether an error is the network's, which has a code: that says nothing about what the box is. */
const unanswered = (error: NodeJS.ErrnoException) => Boolean(error.code ?? (error.cause as NodeJS.ErrnoException | undefined)?.code);

/** Opens an attested box: signs for this very box and request, and only then hands over the relay token and vault key.
 * `newToken` is asked last, so that a box which proves nothing costs no token. The box starts no agent on files older than `savedAt`. */
export async function openBox(url: string, wallet: Wallet, newToken: () => Promise<string>, release: BoxRelease, verify?: QuoteVerifier, savedAt = 0): Promise<{ agent: Agent; session: string }> {
  const { agent, spkiHash } = await attest(url, release, verify).catch((error: Error) => {
    throw unanswered(error) ? error : new Failure("unproven", error.message);
  });
  const token = await newToken();
  const challenge = z.object({ nonce: z.string().regex(/^[0-9a-f]{64}$/), expires: z.number().int() }).parse((await ask(new URL("/.private/challenge", url), agent, "POST", {})).body);
  const body = JSON.stringify({ token, vaultKey: wallet.vaultKey, savedAt });
  const statement = openStatement({ box: spkiHash, address: wallet.address, ...challenge, body });
  const opened = await ask(new URL("/.private/open", url), agent, "POST", { address: wallet.address, statement, signature: wallet.sign(statement), body });
  if (opened.status !== 200) throw new Error(refusalOf(opened.body) ?? "The box did not open.");
  return { agent, session: z.object({ session: z.string() }).parse(opened.body).session };
}

export interface BoxLink { url: string; agent: Agent; session: string }
export async function boxStatus({ url, agent, session }: BoxLink) {
  const { body } = await ask(new URL("/.private/status", url), agent, "GET", undefined, { [SESSION_HEADER]: session });
  return z.object({ state: z.enum(["locked", "starting", "open", "failed"]), error: z.string().optional(), saved_at: z.number().nullable() }).parse(body);
}

// ---- This computer ---------------------------------------------------------------------------------------------------

/** When this wallet's newest snapshot known to this computer was made. Arbos keeps the snapshots and could hold the
 * newest back; only the owner's side can remember that there was one. */
export function lastSaved(wallet: Wallet, folder = join(homedir(), ".arbos-private")) {
  const file = join(folder, `${wallet.address}.json`);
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

const COOKIE = "arbos_private";
/** Serves the box's app to this computer's browser. Another program or web page here must not get in, so the first
 * visit carries `key`, later ones a strict cookie, and a request for any other host name is refused. */
export function serveLocally(link: () => BoxLink, relink: () => void, wallet: Wallet, prove: (url: string) => Promise<string>) {
  // Security: a browser sends a cookie to every port of a host, so on 127.0.0.1 any program here could collect this one.
  // This name is the wallet's own. It stays the same, and so the app keeps its settings in the browser.
  const name = createHash("sha256").update(`arbos/private-host/v1\n${wallet.vaultKey}`).digest("hex").slice(0, 32);
  let port = 0;
  const key = randomBytes(32).toString("hex"), cookie = randomBytes(32).toString("hex");
  const equal = (a: string, b: string) => { const [x, y] = [Buffer.from(a), Buffer.from(b)]; return x.length === y.length && timingSafeEqual(x, y); };
  const host = () => `${name}.localhost:${port}`;
  const known = (req: IncomingMessage) => req.headers.host === host() && (!req.headers.origin || req.headers.origin === `http://${host()}`)
    && (req.headers.cookie ?? "").split("; ").some((pair) => pair.startsWith(`${COOKIE}=`) && equal(pair.slice(COOKIE.length + 1), cookie));
  const forward = (req: IncomingMessage) => {
    const { url, agent, session } = link();
    // The path goes as it came: read as an address, one that starts with // would name another host.
    return request(new URL(url), { agent, method: req.method, path: req.url, headers: { ...askedHeaders(req), ...(req.headers.upgrade ? { connection: "Upgrade", upgrade: req.headers.upgrade } : {}), [SESSION_HEADER]: session } });
  };
  const handle = (req: IncomingMessage, res: ServerResponse) => {
    if (!URL.canParse(req.url ?? "/", "http://127.0.0.1")) { res.writeHead(400); return void res.end(); }
    const url = new URL(req.url ?? "/", "http://127.0.0.1"), presented = url.searchParams.get("key");
    if (req.method === "GET" && url.pathname === "/" && presented && req.headers.host === host() && equal(presented, key)) {
      res.writeHead(302, { location: "/", "set-cookie": `${COOKIE}=${cookie}; Path=/; HttpOnly; SameSite=Strict`, "cache-control": "no-store", "referrer-policy": "no-referrer" });
      return void res.end();
    }
    if (!known(req)) { res.writeHead(403, { "content-type": "text/plain; charset=utf-8" }); return void res.end("Open the link that arbos-private printed."); }
    if (req.method === "GET" && url.pathname === "/.private/proof") {
      // Answered here and not by the box: it is this computer that does the checking.
      const say = (status: number, text: string) => { res.writeHead(status, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" }); res.end(text); };
      return void prove(link().url).then((text) => say(200, text), (error: Error) => say(502, `${unanswered(error) ? "The box could not be checked now." : "The box did not prove itself."} ${error.message}`));
    }
    const upstream = forward(req);
    upstream.once("response", (from) => {
      if (from.headers[SESSION_HEADER]) relink();
      passAnswer(from, res);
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
    if (!URL.canParse(req.url ?? "/", "http://127.0.0.1") || !known(req)) return refuseUpgrade(socket, "403 Forbidden");
    joinUpgrade(forward(req), socket, head, relink);
  };
  // Both of this computer's addresses: a browser may try either, and another program could sit on the one left out.
  const servers = ["127.0.0.1", "::1"].map((address) => ({ address, server: createServer(handle).on("upgrade", upgrade) }));
  return {
    key,
    /** Resolves with the address to open. */
    async listen(wanted: number): Promise<string> {
      for (const { address, server } of servers) {
        try { await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(port || wanted, address, resolve); }); } catch (error) {
          // This computer has no IPv6.
          if (address === "::1" && ["EADDRNOTAVAIL", "EAFNOSUPPORT"].includes((error as NodeJS.ErrnoException).code ?? "")) continue;
          throw error;
        }
        port = (server.address() as AddressInfo).port;
      }
      return `http://${host()}`;
    },
    close() { for (const { server } of servers) { server.close(); server.closeAllConnections(); } },
  };
}

// ---- Commands --------------------------------------------------------------------------------------------------------

const HELP = `arbos-private: an agent only you can read, paid for and opened with a Bittensor hotkey

  up      start your private agent, or connect to it, and open it on this computer
          --accept-older starts it even when files this computer saw saved are missing
  verify  check the running box again and say what was checked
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

/** How a box is opened. `signal` ends the wait for it. */
interface Opening { acceptOlder?: boolean | undefined; verify?: QuoteVerifier | undefined; signal?: AbortSignal | undefined }

async function connected(arbos: Arbos, wallet: Wallet, release: BoxRelease, box: Box, { acceptOlder = false, verify, signal }: Opening = {}): Promise<BoxLink> {
  const url = box.url!, seen = lastSaved(wallet), link = { url, ...await openBox(url, wallet, () => arbos.token(box.id), release, verify, acceptOlder ? 0 : seen.read()) };
  for (const since = Date.now(); ; await pause(1_000, signal)) {
    const { state, error, saved_at } = await patiently(() => boxStatus(link), signal);
    if (state === "open") {
      if (acceptOlder) seen.forget();
      // It may have been started from another computer, which could not know of the newer files.
      if ((saved_at ?? 0) < seen.read()) throw new Failure("older", "The box runs on files older than this computer saw saved. Stop it with `arbos-private down --force`, then `arbos-private up --accept-older` starts it from them.");
      seen.write(saved_at);
      return link;
    }
    if (state === "failed") throw error === ROLLED_BACK ? new Failure("older", error) : new Error(error ?? "The box did not start.");
    // A large agent takes its time to come back.
    if (Date.now() - since > 60 * 60_000) throw new Error("The box is taking too long to start.");
  }
}

/** A machine runs before its gate does: it still has to fetch the image. Any answer over TLS ends the wait; whether the
 * gate can be trusted is asked after. */
export async function answers(url: string, waitMs = 15 * 60_000, everyMs = 5_000, signal?: AbortSignal): Promise<void> {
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
  for (const since = Date.now(); ; await pause(3_000, signal)) {
    const box = await patiently(arbos.box, signal);
    if (box?.state !== "closing") return box;
    if (Date.now() - since > 10 * 60_000) throw new Error("The last box is still shutting down. Try again in a few minutes.");
  }
}

/** Connects to the wallet's box. When there is none it starts one, which costs, unless `create` is false. */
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
      await pause(3_000, signal);
    }
    await answers(box.url, undefined, undefined, signal);
    return await connected(arbos, wallet, release, box, opening);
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
    const link = await connected(arbos, wallet, release(), box, { verify }).catch((error: Error) => { throw new Error(`${error.message} The box was left running. --force stops it, and keeps what was saved before.`); });
    const { status, body } = await ask(new URL("/.private/save", link.url), link.agent, "POST", {}, { [SESSION_HEADER]: link.session }, 60 * 60_000);
    link.agent.destroy();
    if (status !== 200) throw new Error("The box could not save the agent, so it was left running. --force stops it, and keeps what was saved before.");
    lastSaved(wallet).write(z.object({ saved_at: z.number().nullable() }).parse(body).saved_at);
  }
  if (box) await patiently(() => arbos.close(box.id));
  return box;
}

const down = async (arbos: Arbos, wallet: Wallet, force: boolean, erase: boolean) => {
  if (erase) {
    const asked = createInterface({ input: process.stdin, output: process.stdout });
    const said = await asked.question("This deletes your agent and everything it saved. Nobody can bring it back. Type erase to go on: ");
    asked.close();
    if (said.trim() !== "erase") throw new Error("Nothing was stopped or deleted.");
  }
  const box = await stopped(arbos, wallet, () => pinnedRelease(published), force || erase);
  if (erase) { await settled(arbos); await arbos.erase(); lastSaved(wallet).forget(); }
  console.log(erase ? "Stopped, and the saved files are deleted." : !box ? "No private box is running." : force ? "Stopped without a last save. `up` brings back what was saved before." : "Stopped. Your agent is saved, and `up` brings it back.");
};

const verify = async (arbos: Arbos) => {
  const release = pinnedRelease(published), box = await arbos.box();
  if (box?.state !== "running" || !box.url) throw new Error("No private box is running.");
  console.log(await proof(box.url, release));
};

interface Joining extends Opening { port: number; create?: boolean | undefined; say: (line: unknown) => void; lost: (error: Error) => void }
/** Joins this computer to the wallet's box, starting one when there is none, and keeps it joined when the box restarts.
 * `lost` is told of a box that is gone or can no longer be trusted, and `say` everything worth knowing. */
async function connect({ relay, wallet, release, port, say, lost, ...opening }: Joining & { relay: string; wallet: Wallet; release: BoxRelease }) {
  const { verify } = opening;
  let link: BoxLink | undefined, linking = false, closed = false;
  const relink = async () => {
    if (linking || closed) return;
    linking = true;
    try {
      // A box that restarted has a new key and an empty disk: it proves itself again before it gets anything.
      const next = await atArbos(relay, wallet, async (arbos) => {
        const box = await arbos.box();
        if (box?.state !== "running" || !box.url) throw new Failure("gone", "The private box has stopped. Your agent is saved: run `arbos-private up` to start it again.");
        await answers(box.url);
        return connected(arbos, wallet, release, box, { verify });
      });
      if (closed) return next.agent.destroy();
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
  const local = serveLocally(() => link!, () => void relink(), wallet, (url) => proof(url, release, verify));
  // The port and this computer's own notes come first too. Nobody has the key to this page before it is given out below.
  lastSaved(wallet).read();
  try {
    const address = await local.listen(port);
    link = await atArbos(relay, wallet, (arbos) => started(arbos, wallet, release, opening));
    const watching = setInterval(() => { boxStatus(link!).then(({ saved_at }) => lastSaved(wallet).write(saved_at)).catch(() => {}); }, 60_000);
    return { address, start: `${address}/?key=${local.key}`, close() { closed = true; clearInterval(watching); local.close(); link!.agent.destroy(); } };
  } catch (error) { local.close(); throw error; }
}

async function up(relay: string, wallet: Wallet, port: number, acceptOlder: boolean): Promise<void> {
  // First of all: a build that could not trust a box must not have one started and paid for.
  const release = pinnedRelease(published);
  const { start, close } = await connect({ relay, wallet, release, port, acceptOlder, say: (line) => line instanceof Error ? report(line) : console.log(line), lost: () => {} });
  console.log(`The box proved what it runs, and is yours.\nOpen ${start}\nCtrl+C disconnects. The box keeps working, and costs, until \`arbos-private down\`.`);
  await new Promise<void>((resolve) => process.once("SIGINT", resolve));
  close();
}

/** What the desktop app does with a private account. Null in a build that has no published box to trust. */
export function privateAccounts(relay: string, release: BoxRelease | null = Object.keys(published).length ? pinnedRelease(published) : null, verify?: QuoteVerifier) {
  return release && {
    /** The account as it is now: whether its box is on, its credit, what an hour costs (null when Arbos offers none), and where to send TAO. */
    account: (wallet: Wallet) => atArbos(relay, wallet, async (arbos) => {
      const [box, offer, balance, deposit] = await Promise.all([settled(arbos), arbos.offer(), arbos.balance(), arbos.depositAddress().catch(() => null)]);
      return { on: Boolean(box), balance, deposit, price: offer.enabled && offer.usd_per_hour_micros !== null ? offer.usd_per_hour_micros / 1e6 : null };
    }),
    connect: (wallet: Wallet, options: Joining) => connect({ relay, wallet, release, verify, ...options }),
    turnOff: (wallet: Wallet, force = false) => atArbos(relay, wallet, async (arbos) => { await stopped(arbos, wallet, () => release, force, verify); }),
  };
}

async function main(): Promise<void> {
  const { values, positionals: [command = "help"] } = parseArgs({ allowPositionals: true, options: { wallet: { type: "string" }, relay: { type: "string", default: "https://relay.arbos.life" }, port: { type: "string", default: "8717" }, force: { type: "boolean", default: false }, erase: { type: "boolean", default: false }, "accept-older": { type: "boolean", default: false } } });
  if (!["up", "verify", "fund", "down"].includes(command)) return void console.log(HELP);
  if (!values.wallet) throw new Error("Name your hotkey file with --wallet.");
  const relay = new URL(values.relay).origin;
  if (!relay.startsWith("https://") && !/^http:\/\/(127\.0\.0\.1|localhost)(:|$)/.test(relay)) throw new Error("--relay must be an https address.");
  const wallet = walletFromKeyfile(readFileSync(values.wallet, "utf8"));
  if (command === "up") return up(relay, wallet, Number(values.port), values["accept-older"]);
  await atArbos(relay, wallet, (arbos) => command === "fund" ? fund(arbos) : command === "verify" ? verify(arbos) : down(arbos, wallet, values.force, values.erase));
}

if (import.meta.main) main().catch((error: unknown) => { report(error); process.exitCode = 1; });
