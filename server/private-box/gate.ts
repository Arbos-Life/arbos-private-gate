// The private box's front door and its agent's whole outside world (docs/arbos/PRIVATE-AGENTS.md). Two servers:
//  - outward, TLS with a key that exists only in this process and is named in the box's quote: attestation, the owner's
//    sign-in by wallet, and after it the agent's own app;
//  - inward, the "relay" the agent was started with: its account, its models and its model calls, which leave this box
//    sealed. Anything else the agent asks of a relay is refused. Arbos reads one thing the agent wrote, the words of a web
//    search.
import { execFileSync } from "node:child_process";
import { createHash, createHmac, randomBytes, timingSafeEqual, X509Certificate } from "node:crypto";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { createServer, request, type IncomingMessage, type RequestOptions, type ServerResponse } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { dirname } from "node:path";
import type { Duplex } from "node:stream";
import { z } from "zod";

import { boxReportData, spkiHashOf } from "./attest.ts";
import { bounded, type Door, type Found } from "./door.ts";
import { askedHeaders, joinUpgrade, passAnswer, refuseUpgrade, SESSION_HEADER } from "./proxy.ts";
import { TARGON } from "./rentals.ts";
import { openStream, sealRequest, SHOWN_MODELS, wholeAnswer, type KeyCheck, type KeyProof } from "./sealed.ts";
import { ROLLED_BACK, type Vault } from "./vault.ts";
import { MAX_BLOCKED, openStatement, signedBy, type Space, SPACES } from "./wallet.ts";

const CHALLENGE_S = 60, MAX_SESSIONS = 8, MAX_WAITING_QUOTES = 200;
const MAX_MODEL_REQUEST = 6 * 1024 * 1024, MODELS_MS = 5 * 60_000, TRIES = 3;
/** How many machines the relay lets a lease name. */
const MAX_INSTANCES = 256;
const PROVIDER = "chutes/";
/** The model a new agent starts on when Chutes serves it: the relay's own order starts with a very small one. */
const FIRST_MODEL = /deepseek-v[\d.]+-flash(?!.*uncensored)/i;

const openSchema = z.object({ address: z.string().max(64), statement: z.string().max(1024), signature: z.string().max(200), body: z.string().max(160 * 1024) }).strict();
const confirmSchema = z.object({ saved_at: z.number().int().positive() }).strict();
const openBodySchema = z.object({ token: z.string().regex(/^pbx_[0-9a-f]{64}$/), space: z.enum(SPACES), vaultKey: z.string().regex(/^[0-9a-f]{64}$/), savedAt: z.number().int().nonnegative(), blocked: z.array(z.string().max(253)).max(MAX_BLOCKED) }).strict();
const blockSchema = z.object({ site: z.string().max(253), on: z.boolean() }).strict();
const doorSchema = z.object({ site: z.string().max(300), yes: z.boolean(), signature: z.string().regex(/^0x[0-9a-f]{128}$/).optional() }).strict();
/** How long the connector's question for new sites stays open: shorter than what cuts an idle connection. */
const DOOR_WAIT_MS = 25_000;
const usd = z.number().finite();
const selfSchema = z.object({ v: z.literal(1), owner: z.string(), credits: z.object({
  balance_usd: usd, granted_usd: usd, spent_usd: usd, spent_today_usd: usd, daily_cap_usd: usd.nullable(), allow_negative: z.boolean(), machine_today_usd: usd, machine_total_usd: usd,
}).strict() }).strict();
const leaseSchema = z.object({ v: z.literal(1), instance_id: z.string().max(128), e2e_pubkey: z.string().max(4096), nonce: z.string().max(256), expires_at: z.number() }).strict();
/** What the app's credit page reads of its owner's account, with the only query each takes. Arbos answers a box at the same
 * path under `/private`, and the agent's server checks the answer (relayGet). */
const CREDIT_READS = new Map([
  ["/me/credits/deposit", /^$/],
  ["/me/credits/deposit/subnets", /^$/],
  ["/me/credits/deposit/quote", /^\?netuid=\d{1,5}&alpha=\d{1,12}(?:\.\d{1,9})?$/],
  ["/me/credits/spend", /^\?days=30$/],
]);
/** What the page's owner may ask Arbos the worth of in a day. Security: the amount is the agent's to choose, and Arbos reads it. */
const DAY_QUOTES = 100;
/** How many model calls the agent may make at once and in a day. Security: Arbos sees each one, so their number can speak too. */
const MAX_CALLS = 16, DAY_CALLS = 20_000;
const foundSchema = z.object({ results: z.array(z.object({ title: z.string(), url: z.string().url().regex(/^https?:\/\//i), snippet: z.string(), published: z.string().optional() }).strict()).max(10) }).strict();
const refusalSchema = z.object({ error: z.object({ type: z.string().max(64), message: z.string().max(1000) }) });

/** A refusal in the words and shape every Arbos client already reads. */
class Refusal extends Error {
  readonly status: number;
  readonly type: string;
  constructor(status: number, type: string, message: string) { super(message); this.status = status; this.type = type; }
}

export interface GateOptions {
  /** Arbos, which carries ciphertext and takes payment. */
  relay: string;
  /** The agent's server inside the box, and where the values it starts with are written. */
  agent: string;
  agentEnvFile: string;
  /** Asks the TDX module for a quote over 64 bytes. */
  quote: (reportData: Buffer) => Promise<{ quote: string; event_log: string }>;
  vault: Vault;
  keys: Omit<KeyCheck, "check">;
  /** The agent's way to the web, which the owner answers for. */
  door: Door;
  now?: () => number;
  log?: (line: string) => void;
}
export type GateState = "locked" | "starting" | "asking" | "open" | "failed";

const sha256 = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
const same = (a: string, b: string) => timingSafeEqual(Buffer.from(sha256(a)), Buffer.from(sha256(b)));
const bearer = (req: IncomingMessage) => /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1] ?? "";
const answer = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
  res.end(JSON.stringify(body));
};
async function readBody(req: IncomingMessage, limit: number): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    if ((size += chunk.length) > limit) throw new Refusal(413, "too_large", "The request is too large.");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}
const parse = <T>(schema: z.ZodType<T>, text: string): T => {
  try { return schema.parse(JSON.parse(text)); } catch { throw new Refusal(400, "invalid_request", "The request is not one this box accepts."); }
};

/** A key and certificate made now and kept in memory. Clients trust the key because the quote names it, and
 * the certificate says nothing else of use. */
function makeTls(): { key: string; cert: string; spkiHash: string } {
  const pem = execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "-", "-out", "-", "-days", "3650", "-subj", "/CN=arbos-private-box"], { windowsHide: true, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  const cert = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/.exec(pem)![0];
  const key = /-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----/.exec(pem)![0];
  return { key, cert, spkiHash: spkiHashOf(new X509Certificate(cert)) };
}

export function createGate(options: GateOptions) {
  const { relay, vault, keys } = options, now = options.now ?? Date.now, log = options.log ?? console.log;
  const tls = makeTls();
  // What the agent's server holds: good at this gate only, and unknown outside this box.
  const boxToken = `abx_${randomBytes(32).toString("hex")}`, proxyToken = `apx_${randomBytes(8).toString("hex")}.${randomBytes(32).toString("hex")}`;
  /** Which of the owner's spaces this box is, from when they first open it until it restarts. */
  let space: Space | null = null;
  let owner: string | null = null, state: GateState = "locked", failure = "", relayToken = "", vaultKey = "";
  const sessions: string[] = [];
  let used = { day: 0, quotes: 0, calls: 0 }, calling = 0;
  /** Counts one more today, and says whether that is still within the most there may be. */
  const within = (what: "quotes" | "calls", most: number) => {
    const day = Math.floor(now() / 86_400_000);
    if (used.day !== day) used = { day, quotes: 0, calls: 0 };
    return ++used[what] <= most;
  };
  const kept = new Map<string, { at: number; answer: Promise<unknown> }>();
  /** What proved the machine that each of the models last used ran on, for the owner to check again. */
  const proved = new Map<string, { model: string; at: number; proof: KeyProof }>();

  // Nothing is kept for a challenge until its signature is good, so a stranger who asks for many cannot use them up.
  const challengeKey = randomBytes(32), spent = new Map<string, number>();
  const nonceFor = (expires: number, random = randomBytes(16).toString("hex")) => random + createHmac("sha256", challengeKey).update(`${random}:${expires}`).digest("hex").slice(0, 32);

  /** What Arbos says of the owner's account, asked once a minute at most. Security: it would otherwise see the order and pace
   * of the agent's questions, and an agent could speak by those. A failure is kept as long, or Arbos could turn this off by one. */
  const askAccount = <T>(path: string, schema: z.ZodType<T>): Promise<T> => {
    const last = kept.get(path);
    if (last && now() - last.at < 60_000) return last.answer as Promise<T>;
    const answer = askRelay(path, schema);
    kept.set(path, { at: now(), answer });
    answer.catch(() => {});
    return answer;
  };

  let quoting: Promise<unknown> = Promise.resolve(), waiting = 0;
  /** One quote at a time, in turn: a stranger who asks for many slows the owner down and does not shut them out. */
  const prove = (nonce: string) => {
    if (waiting >= MAX_WAITING_QUOTES) throw new Refusal(429, "busy", "Too many requests. Try again in a minute.");
    waiting++;
    const proof = quoting.then(async () => ({ v: 1, ...await options.quote(boxReportData(nonce, tls.spkiHash)) })).finally(() => { waiting--; });
    quoting = proof.catch(() => {});
    return proof;
  };

  /** One call to Arbos with this box's token. A refusal keeps its words: the agent's app knows how to show them. */
  const callRelay = async (path: string, init: RequestInit = {}): Promise<Response> => {
    let response: Response;
    try {
      response = await fetch(`${relay}${path}`, { redirect: "error", ...init, headers: { ...init.headers as Record<string, string>, authorization: `Bearer ${relayToken}` } });
    } catch { throw new Refusal(503, "unreachable", "Arbos cannot be reached right now. Try again in a minute."); }
    if (response.ok) return response;
    const refusal = refusalSchema.safeParse(await response.json().catch(() => null));
    throw new Refusal(response.status, refusal.success ? refusal.data.error.type : "refused", refusal.success ? refusal.data.error.message : `Arbos answered ${response.status}.`);
  };
  const askRelay = async <T>(path: string, schema: z.ZodType<T>, body?: unknown): Promise<T> => {
    const response = await callRelay(path, { signal: AbortSignal.timeout(20_000), ...(body === undefined ? {} : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }) });
    const parsed = schema.safeParse(await response.json().catch(() => null));
    if (!parsed.success) throw new Refusal(502, "invalid_response", "Arbos sent an answer this box does not accept.");
    return parsed.data;
  };
  let models: Promise<Awaited<ReturnType<KeyCheck["models"]>>> | null = null, modelsAt = 0;
  /** The list there is, while a new one is fetched: that takes half a minute. */
  const readModels = () => {
    if (models && now() - modelsAt <= MODELS_MS) return models;
    const before = models;
    modelsAt = now();
    const fresh = keys.models().then((found) => {
      // The agent's app knows each model by its provider too.
      const listed = found.map((model) => ({ ...model, id: `${PROVIDER}${model.id}` }));
      return models = Promise.resolve([...listed.filter(({ id }) => FIRST_MODEL.test(id)), ...listed.filter(({ id }) => !FIRST_MODEL.test(id))]);
    }).catch(() => { models = before; throw new Refusal(503, "provider_unavailable", "Chutes cannot be reached right now. Try again in a minute."); });
    if (!before) return models = fresh;
    fresh.catch(() => {});
    return before;
  };

  // ---- Inward ------------------------------------------------------------------------------------------------------

  const complete = async (req: IncomingMessage, res: ServerResponse) => {
    const body = parse(z.looseObject({ model: z.string(), stream: z.boolean().optional() }), await readBody(req, MAX_MODEL_REQUEST));
    const model = (await readModels()).find(({ id }) => id === body.model);
    if (!model) throw new Refusal(404, "model_not_found", "This model is not available privately. Choose another model.");
    const gone = new AbortController();
    res.once("close", () => gone.abort());
    let events: AsyncGenerator<string> | undefined, first: IteratorResult<string> | undefined;
    for (let attempt = 1; !first; attempt++) {
      try {
        const instances = await keys.machines(model.chuteId, attempt === TRIES);
        if (!instances.length) throw new Refusal(503, "provider_unavailable", "No machine that can prove what it runs serves this model right now. Choose another model.");
        const lease = await askRelay("/private/e2e/lease", leaseSchema, { chute_id: model.chuteId, instances: instances.slice(0, MAX_INSTANCES) });
        // Security: nothing is encrypted to a key before its machine has proved itself.
        const proof = await keys.accept(model.chuteId, lease.instance_id, lease.e2e_pubkey);
        const sealed = sealRequest(lease.e2e_pubkey, { ...body, model: model.id.slice(PROVIDER.length), stream: true, stream_options: { include_usage: true } });
        const response = await callRelay("/private/e2e/invoke", { method: "POST", signal: gone.signal, body: new Uint8Array(sealed.body),
          headers: { "content-type": "application/octet-stream", "x-chute-id": model.chuteId, "x-instance-id": lease.instance_id, "x-e2e-nonce": lease.nonce } });
        events = openStream(response.body!, sealed.answerKey);
        first = await events.next();
        proved.delete(model.id);
        proved.set(model.id, { model: model.id.slice(PROVIDER.length), at: now(), proof });
        if (proved.size > SHOWN_MODELS) proved.delete(proved.keys().next().value!);
      } catch (error) {
        // The first two are about this one instance: the next lease may be for another.
        const refused = error instanceof Refusal && error.status < 500 && error.type !== "lease_spent" && error.type !== "provider_busy";
        if (gone.signal.aborted || refused || attempt === TRIES) throw error instanceof Refusal ? error : new Refusal(503, "provider_unavailable", error instanceof Error ? error.message : "The model could not answer.");
        log(`gate: model call attempt ${attempt} failed: ${error instanceof Error ? error.message : "error"}`);
      }
    }
    const all = (async function* () { if (!first.done) { yield first.value; yield* events!; } })();
    if (!body.stream) {
      // The parser's own error would put a piece of the answer in this gate's log.
      return answer(res, 200, await wholeAnswer(all).catch(() => { throw new Refusal(503, "provider_unavailable", "The model could not answer."); }));
    }
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store" });
    try {
      for await (const event of all) res.write(`data: ${event}\n\n`);
      res.end("data: [DONE]\n\n");
    } catch (error) {
      res.end(`data: ${JSON.stringify({ error: { type: "provider_unavailable", message: error instanceof Error ? error.message : "The model could not answer." } })}\n\n`);
    }
  };

  const inward = async (req: IncomingMessage, res: ServerResponse) => {
    const route = `${req.method} ${req.url?.split("?")[0]}`, token = bearer(req);
    const agent = same(token, boxToken), engine = agent || same(token, proxyToken);
    if (!engine || !owner) throw new Refusal(401, "unauthorized", "Unauthorized.");
    if (route === "POST /proxy/v1/chat/completions") {
      if (calling >= MAX_CALLS) throw new Refusal(429, "busy", "This box is making as many model calls as it can at once. Try again in a moment.");
      if (!within("calls", DAY_CALLS)) throw new Refusal(429, "busy", "This box made its share of model calls today. Try again tomorrow.");
      calling++;
      return complete(req, res).finally(() => { calling--; });
    }
    if (route === "GET /proxy/v1/models") return answer(res, 200, { object: "list", data: (await readModels()).map(({ id }) => ({ id, name: id.split("/").at(-1) })) });
    if (agent && route === "GET /box/proxy-token") return answer(res, 200, { v: 1, proxy_token: proxyToken });
    if (agent && route === "GET /box/rent") {
      const asked = new URL(req.url!, "http://gate").searchParams, { status, body } = await options.door.ask(asked.get("site") ?? "", Number(asked.get("at") ?? NaN));
      return answer(res, status, body);
    }
    if (agent && route === "GET /me") {
      const { credits } = await askAccount("/private/self", selfSchema);
      return answer(res, 200, { user: { id: owner, name: `${owner.slice(0, 6)}…${owner.slice(-4)}` }, credits, device: null, limits: null, features: null, machine: null, privacy: null });
    }
    const { pathname, search } = new URL(req.url ?? "/", "http://gate"), query = agent && req.method === "GET" ? CREDIT_READS.get(pathname) : undefined;
    if (query) {
      if (!query.test(search)) throw new Refusal(400, "bad_request", "This is not a question this box asks Arbos.");
      if (pathname.endsWith("/quote")) {
        if (space !== "open") throw new Refusal(403, "sealed", "Offline, this computer asks Arbos nothing that your agent could choose. Go back online to look this up, or send TAO.");
        if (!within("quotes", DAY_QUOTES)) throw new Refusal(429, "busy", "This box asked for the worth of enough amounts today. Try again tomorrow.");
      }
      const path = pathname.replace("/me/credits", "/private") + search;
      return answer(res, 200, await (pathname.endsWith("/quote") ? askRelay : askAccount)(path, z.unknown()));
    }
    req.resume();
    throw new Refusal(404, "not_in_private_box", "This is not available in a private box.");
  };

  // ---- Outward -----------------------------------------------------------------------------------------------------

  const agentUrl = new URL(options.agent);
  const toAgent = (req: Pick<RequestOptions, "method" | "path" | "headers">) => request({ host: agentUrl.hostname, port: agentUrl.port, ...req });
  const healthy = () => fetch(`${options.agent}/api/health`, { signal: AbortSignal.timeout(3_000) }).then((response) => response.ok, () => false);
  let agentSession: Promise<string> | null = null;
  /** The owner's session at the agent's own server, which knows this gate as its relay. */
  const signInToAgent = () => agentSession ??= (async () => {
    const response = await fetch(`${options.agent}/api/auth/arbos`, { method: "POST", headers: { authorization: `Bearer ${boxToken}` }, signal: AbortSignal.timeout(10_000) });
    return z.object({ token: z.string() }).parse(await response.json()).token;
  })().catch(() => { agentSession = null; throw new Refusal(503, "starting", "The agent is starting. Try again in a moment."); });

  /** Security: none is left out in silence. */
  const block = (sites: string[]) => {
    if (new Set(sites).size > MAX_BLOCKED) throw new Refusal(409, "too_many", `More than ${MAX_BLOCKED} sites are blocked. Unblock one first.`);
    options.door.owner.block(sites);
  };

  /** The owner is turning the box off, and nothing would stop a machine that has no end of its own after that. */
  const endRentals = async () => {
    const asked = async () => {
      const { status } = await fetch(`${options.agent}/api/arbos/compute/person/end`, { method: "POST", headers: { authorization: `Bearer ${await signInToAgent()}`, "content-type": "application/json" }, body: "{}", signal: AbortSignal.timeout(240_000) });
      if (status === 401) agentSession = null;
      return status;
    };
    const status = await asked().then((first) => first === 401 ? asked() : first).catch(() => 0);
    if (status === 409) throw new Refusal(409, "rental_open", "Your agent could not check for and stop a machine it rented at Targon. One that still runs goes on costing. If you blocked targon.com, unblock it first.");
    // An agent that does not answer is saved all the same, unless it was let in where it could have left a machine.
    if (status !== 200 && options.door.owner.state().renting.includes(TARGON)) throw new Refusal(409, "rental_open", "Your agent did not answer, so a machine it rented at Targon may still be running.");
  };

  /** Set while the box waits for its owner to say that its newest saved files are the ones they left. */
  let question: { at: number; settle: (error?: Error) => void } | null = null;
  const asks = (at: number) => new Promise<void>((resolve, reject) => {
    state = "asking";
    question = { at, settle(error) { question = null; state = "starting"; if (error) reject(error); else resolve(); } };
  });

  const start = async (space: Space, savedAt: number) => {
    state = "starting";
    try {
      const self = await askRelay("/private/self", selfSchema);
      if (self.owner !== owner) throw new Error("Arbos opened this box for another wallet.");
      const listed = readModels().catch(() => {});
      await vault.open(space, relayToken, vaultKey, savedAt, asks);
      // The agent's server asks for the models as it starts, and does not wait long.
      await listed;
      mkdirSync(dirname(options.agentEnvFile), { recursive: true });
      writeFileSync(`${options.agentEnvFile}.new`, `ARBOS_BOX_TOKEN=${boxToken}\nARBOS_USER_ID=${owner}\nARBOS_PRIVATE_SPACE=${space}\n`, { mode: 0o600 });
      renameSync(`${options.agentEnvFile}.new`, options.agentEnvFile);
      for (const since = Date.now(); !await healthy();) {
        if (Date.now() - since > 180_000) throw new Error("The agent did not start.");
        await new Promise((resolve) => setTimeout(resolve, 200));
      }
      state = "open";
    } catch (error) {
      state = "failed";
      failure = error instanceof Error ? error.message : "The box did not start.";
      log(`gate: not started: ${failure}`);
    }
  };

  const open = async (req: IncomingMessage, res: ServerResponse) => {
    const { address, statement, signature, body } = parse(openSchema, await readBody(req, 384 * 1024));
    const nonce = /^nonce:([0-9a-f]{64})$/m.exec(statement)?.[1] ?? "", expires = Number(/^expires:(\d{1,12})$/m.exec(statement)?.[1]);
    const refused = new Refusal(401, "unauthorized", "This wallet did not open the box.");
    // The statement must be, to the byte, the one this box would write for this request.
    if (!same(nonce, nonceFor(expires, nonce.slice(0, 32))) || expires * 1000 <= now() || spent.has(nonce) || statement !== openStatement({ box: tls.spkiHash, address, nonce, expires, body }) || !signedBy(address, statement, signature)) throw refused;
    if (owner !== null && owner !== address) throw refused;
    for (const [old, until] of spent) if (until * 1000 <= now()) spent.delete(old);
    spent.set(nonce, expires);
    const secrets = parse(openBodySchema, body);
    // Security: also after a start that failed. The files of one space may be here already, and the door stays as it is.
    if (space && secrets.space !== space) throw new Refusal(409, "other_space", "This box is on for your other space. Turn it off first.");
    if (vaultKey && secrets.vaultKey !== vaultKey && state !== "failed") throw new Refusal(409, "vault_key", "This box was opened with another storage key.");
    // Before anything of the agent's runs. Another of the owner's computers may know of more, and takes none away.
    const { owner: side } = options.door;
    block([...side.state().blocked, ...secrets.blocked]);
    owner = address;
    space = secrets.space;
    if (space === "open") options.door.open();
    relayToken = secrets.token;
    vaultKey = secrets.vaultKey;
    if (state === "locked" || state === "failed") void start(space, secrets.savedAt);
    else vault.retoken(relayToken);
    // Another of the owner's computers, which saw this space saved before, answers for them.
    if (question && secrets.savedAt) question.settle(question.at < secrets.savedAt ? new Error(ROLLED_BACK) : undefined);
    // It runs already, from files older than this computer saw. What it saved since looks newer.
    else if (!vault.follows(secrets.savedAt)) throw new Refusal(409, "older_files", "The box runs on files older than this computer saw saved.");
    const session = randomBytes(32).toString("hex");
    sessions.push(sha256(session));
    if (sessions.length > MAX_SESSIONS) sessions.shift();
    answer(res, 200, { v: 1, session, blocked: side.state().blocked });
  };

  const signedIn = (req: IncomingMessage) => {
    const presented = req.headers[SESSION_HEADER];
    const hash = Buffer.from(sha256(typeof presented === "string" ? presented : ""));
    return sessions.some((session) => timingSafeEqual(Buffer.from(session), hash));
  };

  const outward = async (req: IncomingMessage, res: ServerResponse) => {
    // Any other form is an address of its own, which the agent's server could read in another way than this does.
    if (!req.url?.startsWith("/")) throw new Refusal(400, "invalid_request", "Bad request.");
    const url = new URL(req.url ?? "/", "https://box"), route = `${req.method} ${url.pathname}`;
    if (route === "GET /.private/attestation") {
      const nonce = url.searchParams.get("nonce") ?? "";
      if (!/^[0-9a-f]{64}$/.test(nonce)) throw new Refusal(400, "invalid_request", "nonce must be 64 hex digits.");
      return answer(res, 200, await prove(nonce));
    }
    if (route === "POST /.private/challenge") {
      req.resume();
      const expires = Math.floor(now() / 1000) + CHALLENGE_S;
      return answer(res, 200, { nonce: nonceFor(expires), expires, space });
    }
    if (route === "POST /.private/open") return open(req, res);
    if (!signedIn(req)) {
      // Tells the connector that it is this gate that does not know it, and not the agent: it then opens the box again.
      res.setHeader(SESSION_HEADER, "unknown");
      throw new Refusal(401, "unauthorized", "Unauthorized.");
    }
    if (route === "GET /.private/status") return answer(res, 200, { v: 1, state, ...(state === "failed" ? { error: failure } : {}), saved_at: question?.at ?? vault.savedAt() });
    if (route === "POST /.private/confirm") {
      const { saved_at } = parse(confirmSchema, await readBody(req, 1024));
      if (question?.at !== saved_at) throw new Refusal(409, "not_asked", "The box is not waiting for that answer.");
      question.settle();
      return answer(res, 200, { v: 1 });
    }
    if (route === "POST /.private/save") {
      req.resume();
      if (state === "open") await endRentals();
      await vault.save();
      return answer(res, 200, { v: 1, saved_at: vault.savedAt() });
    }
    if (route === "GET /.private/models") return answer(res, 200, { v: 1, models: [...proved.values()].reverse() });
    // Security: only the connector reaches these. It answers every /.private/ path of the owner's page itself, so the
    // agent's own page cannot say yes for its owner.
    if (route === "GET /.private/door") {
      const { owner: side } = options.door;
      if (url.searchParams.has("wait") && !side.state().rents.length) await Promise.race([side.changed(), new Promise((done) => setTimeout(done, DOOR_WAIT_MS).unref())]);
      return answer(res, 200, { v: 1, ...side.state(), totals: url.searchParams.has("wait") ? [] : side.totals(), left: url.searchParams.has("wait") ? [] : side.left() });
    }
    if (route === "POST /.private/door") {
      const { site, yes, signature } = parse(doorSchema, await readBody(req, 4 * 1024));
      return answer(res, 200, { v: 1, known: options.door.owner.answer(site, yes, signature) });
    }
    if (route === "POST /.private/blocked") {
      const { site, on } = parse(blockSchema, await readBody(req, 4 * 1024)), others = options.door.owner.state().blocked.filter((one) => one !== site);
      block(on ? [...others, site] : others);
      return answer(res, 200, { v: 1, blocked: options.door.owner.state().blocked });
    }
    if (url.pathname.startsWith("/.private/")) throw new Refusal(404, "not_found", "Not found.");
    if (state !== "open") throw new Refusal(503, "starting", "The agent is starting. Try again in a moment.");
    const session = await signInToAgent();
    const upstream = toAgent({ method: req.method, path: req.url, headers: { ...askedHeaders(req), authorization: `Bearer ${session}` } });
    upstream.once("response", (from) => {
      // The owner signed out in the app. A page is then sent to sign in at Arbos, which nobody can from here: load it again instead.
      const signedOut = from.headers.location?.startsWith("/api/auth/arbos/start") === true;
      if (from.statusCode === 401 || signedOut) agentSession = null;
      if (signedOut) from.headers.location = "/";
      passAnswer(from, res);
    });
    upstream.once("error", () => res.headersSent ? res.destroy() : answer(res, 502, { error: { type: "agent_down", message: "The agent is not answering. Try again in a moment." } }));
    res.once("close", () => upstream.destroy());
    req.pipe(upstream);
  };

  const upgrade = async (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    socket.on("error", () => socket.destroy());
    if (!signedIn(req) || state !== "open") return refuseUpgrade(socket, "401 Unauthorized");
    const session = await signInToAgent();
    joinUpgrade(toAgent({ method: "GET", path: req.url, headers: { ...askedHeaders(req), connection: "Upgrade", upgrade: req.headers.upgrade, authorization: `Bearer ${session}` } }), socket, head, () => { agentSession = null; });
  };

  const guarded = (handler: (req: IncomingMessage, res: ServerResponse) => Promise<unknown>) => (req: IncomingMessage, res: ServerResponse) => {
    handler(req, res).catch((error: unknown) => {
      const refusal = error instanceof Refusal ? error : new Refusal(500, "internal", "Something went wrong in the box.");
      if (refusal !== error) log(`gate: ${error instanceof Error ? error.message : "error"}`);
      if (res.headersSent) res.destroy(); else answer(res, refusal.status, { error: { type: refusal.type, message: refusal.message } });
    });
  };
  const outer = createTlsServer({ key: tls.key, cert: tls.cert, minVersion: "TLSv1.3" }, guarded(outward));
  outer.on("upgrade", (req, socket, head) => { upgrade(req, socket, head).catch(() => socket.destroy()); });
  const inner = createServer(guarded(inward));
  inner.maxConnections = 200;
  bounded(inner);
  return { outer, inner, spkiHash: tls.spkiHash, state: () => state,
    /** Asks for the models before there is an owner to wait for them. The list is the same for everyone. */
    prepare: () => { readModels().catch(() => {}); },
    /** For the door. */
    find: async (query: string): Promise<Found[]> => (await askRelay("/private/search", foundSchema, { query })).results.map(({ snippet, ...one }) => ({ ...one, text: snippet })) };
}
