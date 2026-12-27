// Private inference: a chat completion encrypted to one attested Chutes instance, so that everything between this box
// and that instance, the relay included, carries only ciphertext. The wire format is Chutes' own (its MIT-licensed
// e2ee transport): ML-KEM-768, HKDF-SHA256, ChaCha20-Poly1305 over gzipped JSON.
import { createCipheriv, createDecipheriv, createHash, createPublicKey, decapsulate, encapsulate, generateKeyPairSync, hkdfSync, randomBytes, type KeyObject } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { gzipSync } from "node:zlib";
import { z } from "zod";

import { verifyQuote, type QuoteVerifier } from "./attest.ts";

/** What precedes the 1184 raw bytes in an ML-KEM-768 public key's DER. */
const ML_KEM_768_SPKI = Buffer.from("308204b2300b0609608648016503040402038204a100", "hex");
const KEM_CIPHERTEXT = 1088, IV = 12, TAG = 16;
const sha256 = (...parts: (string | Buffer)[]) => parts.reduce((hash, part) => hash.update(part), createHash("sha256")).digest();
const derive = (shared: Buffer, ciphertext: Buffer, info: string) => Buffer.from(hkdfSync("sha256", shared, ciphertext.subarray(0, 16), info, 32));

export interface SealedRequest { body: Buffer; answerKey: KeyObject }

export function sealRequest(publicKey: string, payload: Record<string, unknown>): SealedRequest {
  const raw = Buffer.from(publicKey, "base64");
  if (raw.length !== 1184) throw new Error("The model's key is not an ML-KEM-768 key.");
  const answer = generateKeyPairSync("ml-kem-768");
  const { sharedKey, ciphertext } = encapsulate(createPublicKey({ key: Buffer.concat([ML_KEM_768_SPKI, raw]), format: "der", type: "spki" }));
  const answerPublic = answer.publicKey.export({ format: "der", type: "spki" }).subarray(ML_KEM_768_SPKI.length).toString("base64");
  const iv = randomBytes(IV), cipher = createCipheriv("chacha20-poly1305", derive(sharedKey, ciphertext, "e2e-req-v1"), iv, { authTagLength: TAG });
  // Security: stored, not compressed. A compressed length tells whoever sees it how much of the text repeats itself.
  const sealed = Buffer.concat([cipher.update(gzipSync(JSON.stringify({ ...payload, e2e_response_pk: answerPublic }), { level: 0 })), cipher.final()]);
  return { body: Buffer.concat([ciphertext, iv, sealed, cipher.getAuthTag()]), answerKey: answer.privateKey };
}

function openChunk(key: Buffer, chunk: string): string {
  const raw = Buffer.from(chunk, "base64");
  if (raw.length < IV + TAG) throw new Error("The model sent a sealed piece that is too short.");
  const decipher = createDecipheriv("chacha20-poly1305", key, raw.subarray(0, IV), { authTagLength: TAG });
  decipher.setAuthTag(raw.subarray(-TAG));
  return Buffer.concat([decipher.update(raw.subarray(IV, -TAG)), decipher.final()]).toString("utf8");
}

/** The `data:` payloads of an event stream. */
async function* eventData(stream: AsyncIterable<Uint8Array>): AsyncGenerator<string> {
  const decoder = new TextDecoder();
  let rest = "";
  for await (const chunk of stream) {
    rest += decoder.decode(chunk, { stream: true });
    if (rest.length > 16 * 1024 * 1024) throw new Error("The model sent too long a line.");
    const lines = rest.split("\n");
    rest = lines.pop()!;
    for (const line of lines) if (line.startsWith("data:")) yield line.slice(5).trim();
  }
  if (rest.startsWith("data:")) yield rest.slice(5).trim();
}

/** The model's own events, opened. The relay sits on this stream, so nothing it could add in the clear is passed on:
 * only what decrypts, and the end, which must follow the model's own `[DONE]` or finish. */
export async function* openStream(stream: AsyncIterable<Uint8Array>, answerKey: KeyObject): AsyncGenerator<string> {
  let key: Buffer | null = null, finished = false;
  const seen = new Set<string>();
  for await (const data of eventData(stream)) {
    if (data === "[DONE]") break;
    let event: Record<string, unknown>;
    try { event = z.record(z.string(), z.unknown()).parse(JSON.parse(data)); } catch { throw new Error("The model sent an answer that is not sealed."); }
    if (typeof event.e2e_init === "string") {
      if (key) throw new Error("The model started its answer twice.");
      const ciphertext = Buffer.from(event.e2e_init, "base64");
      if (ciphertext.length !== KEM_CIPHERTEXT) throw new Error("The model sent a sealed key of the wrong size.");
      key = derive(decapsulate(answerKey, ciphertext), ciphertext, "e2e-stream-v1");
    } else if (typeof event.e2e === "string") {
      if (!key) throw new Error("The model sent a sealed piece before its key.");
      // Security: the pieces are not numbered, so only a repeated one can be told. A dropped one cannot (PRIVATE-AGENTS.md).
      const iv = Buffer.from(event.e2e, "base64").subarray(0, IV).toString("hex");
      if (seen.has(iv)) throw new Error("A piece of the model's answer came twice.");
      seen.add(iv);
      for (const line of openChunk(key, event.e2e).split("\n")) {
        const opened = line.startsWith("data:") ? line.slice(5).trim() : "";
        if (opened === "[DONE]") finished = true;
        else if (opened) { finished ||= /"finish_reason"\s*:\s*"/.test(opened); yield opened; }
      }
    } else if (event.e2e_error !== undefined || event.error !== undefined) throw new Error("The model could not answer. Try again.");
  }
  // Security: a relay that cut the stream would otherwise pass a part of an answer off as all of it.
  if (!finished) throw new Error("The model's answer was cut off.");
}

const measurementSchema = z.object({ version: z.string(), gpu_count: z.number().int(), mrtd: z.string(), rtmr0: z.string(), rtmr1: z.string(), rtmr2: z.string(), rtmr3: z.string() });
const workloadSchema = z.object({ image_digest: z.string().regex(/^sha256:[0-9a-f]{64}$/), chute_id: z.string(), config_id: z.string() });
const machineSchema = z.object({
  instance_id: z.string().regex(/^[\w-]{1,128}$/), quote: z.string(), workload: workloadSchema.nullish(), gpu_evidence_raw: z.string().nullish(), nvswitch_evidence_raw: z.string().nullish(),
});
const evidenceSchema = z.object({ evidence: z.array(machineSchema).max(1000) });
type Evidence = z.infer<typeof machineSchema>;

/** All that shows that a machine runs a model and holds a key, for anyone to check again. */
export const keyProofSchema = z.object({ chute_id: z.uuid(), nonce: z.string().regex(/^[0-9a-f]{64}$/), public_key: z.string().max(4096), evidence: machineSchema.strict() }).strict();
export type KeyProof = z.infer<typeof keyProofSchema>;
/** Of how many models the gate keeps the last proof. One can be over 100 KB, and the connector reads 2 MB at most. */
export const SHOWN_MODELS = 8;

const catalogSchema = z.object({ data: z.array(z.object({ id: z.string().min(1).max(200), chute_id: z.uuid().nullish(), confidential_compute: z.boolean().nullish() })).max(5000) });

/** The first half of an instance's report data: its key and our nonce, and what it runs. */
function expectedBinding({ workload, gpu_evidence_raw: gpus, nvswitch_evidence_raw: switches }: Evidence, chuteId: string, key: Buffer): Buffer {
  if (!workload || gpus == null || switches == null || workload.chute_id !== chuteId) throw new Error("The model's machine does not prove what it runs.");
  return sha256(key, Buffer.from(workload.image_digest.slice(7), "hex"), sha256(workload.chute_id), sha256(workload.config_id), sha256(gpus), sha256(switches));
}

const gpusSchema = z.array(z.object({ certificate: z.string(), evidence: z.string(), arch: z.enum(["HOPPER", "BLACKWELL"]) })).min(1).max(16);
const verdictSchema = z.tuple([z.tuple([z.literal("JWT"), z.string()]), z.record(z.string(), z.string())]);
const overallSchema = z.object({ "x-nvidia-overall-att-result": z.literal(true), eat_nonce: z.string() });
/** `dbgstat` is what tells a confidential GPU from one in its developer mode, whose memory the host can read. */
const gpuSchema = z.object({ measres: z.literal("success"), secboot: z.literal(true), dbgstat: z.literal("disabled"), eat_nonce: z.string(), ueid: z.string().min(1) });
const claimsOf = (token: string): unknown => JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8"));

/** Security: on Chutes' guest images before 1.6 the container writes the report data itself, so one model's machine could
 * pass as another's. */
const provesModel = (version: string) => { const [major = 0, minor = 0] = version.split(".").map(Number); return major > 1 || (major === 1 && minor >= 6); };

const KEEP_MS = 60 * 60_000, AGAIN_MS = 30_000;
const EVIDENCE_TIMEOUT_MS = 75_000;

/** Chutes proves a busy model about once a minute, to everyone together, and says how long to wait. */
class Busy extends Error {
  readonly waitMs: number;
  constructor(waitMs: number) { super("The proof of the model's machine was asked for too often. Try again in a minute."); this.waitMs = waitMs; }
}

/** Decides whether an instance's key may be encrypted to. Evidence comes from Chutes over its own TLS, never through the
 * relay, and one fetch covers every instance of a model. NVIDIA judges the GPUs. */
export function createKeyCheck({ base = "https://api.chutes.ai", catalog = "https://llm.chutes.ai", nvidia = "https://nras.attestation.nvidia.com", fetchImpl = fetch, verify = verifyQuote, now = Date.now }: { base?: string; catalog?: string; nvidia?: string; fetchImpl?: typeof fetch; verify?: QuoteVerifier; now?: () => number } = {}) {
  type Fetched = { at: number; nonce: string; evidence: Evidence[]; rows: z.infer<typeof measurementSchema>[] };
  const fetched = new Map<string, Promise<Fetched>>(), accepted = new Map<string, { until: number; proof: KeyProof }>();
  const read = async <T>(url: string, schema: z.ZodType<T>, init: RequestInit = {}): Promise<T> => {
    const response = await fetchImpl(url, { redirect: "error", signal: AbortSignal.timeout(EVIDENCE_TIMEOUT_MS), ...init });
    if (response.status === 429) throw new Busy(Math.min(Number(response.headers.get("retry-after")) || 30, 60) * 1000);
    if (!response.ok) throw new Error(`${new URL(url).hostname} answered ${response.status}.`);
    return schema.parse(await response.json());
  };
  const catalogued = async () => (await read(`${catalog}/v1/models`, catalogSchema)).data.flatMap(({ id, chute_id, confidential_compute }) => confidential_compute && chute_id ? [{ id, chuteId: chute_id }] : []);
  const images = async () => (await read(`${base}/servers/tdx/measurements`, z.array(measurementSchema))).filter(({ version }) => provesModel(version));
  const ask = (chuteId: string): Promise<Fetched> => {
    const asked = (async () => {
      const nonce = randomBytes(32).toString("hex");
      const [{ evidence }, rows] = await Promise.all([read(`${base}/chutes/${encodeURIComponent(chuteId)}/evidence?nonce=${nonce}`, evidenceSchema), images()]);
      return { at: now(), nonce, evidence: evidence.filter(({ workload }) => workload), rows };
    })();
    fetched.set(chuteId, asked);
    asked.catch(() => { if (fetched.get(chuteId) === asked) fetched.delete(chuteId); });
    return asked;
  };
  const known = async (chuteId: string, maxAge = KEEP_MS): Promise<Fetched> => {
    const held = await (fetched.get(chuteId) ?? ask(chuteId));
    return now() - held.at > maxAge ? ask(chuteId) : held;
  };
  /** As `known`, for a call that cannot do without: waits while Chutes is too busy. */
  const patient = async (chuteId: string, maxAge?: number): Promise<Fetched> => {
    for (let tries = 3; ; tries--) try { return await known(chuteId, maxAge); } catch (error) {
      if (!(error instanceof Busy) || tries === 1) throw error;
      await delay(error.waitMs);
    }
  };
  /** Resolves when NVIDIA says these are `count` confidential GPUs of its own that signed `nonce`. The answer's
   * signatures are not checked again: it comes from NVIDIA itself, over its TLS. */
  const checkGpus = async (raw: string, count: number, nonce: string) => {
    const gpus = gpusSchema.parse(JSON.parse(raw));
    const [[, overall], each] = await read(`${nvidia}/v4/attest/gpu`, verdictSchema, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ nonce, arch: gpus[0]!.arch, claims_version: "3.0", evidence_list: gpus.map(({ evidence, certificate }) => ({ evidence, certificate })) }) });
    const claims = Object.values(each).map((token) => gpuSchema.safeParse(claimsOf(token)).data), verdict = overallSchema.safeParse(claimsOf(overall)).data;
    // A machine may lend one of its GPUs to a small model and says so by showing one.
    if (verdict?.eat_nonce !== nonce || claims.some((gpu) => gpu?.eat_nonce !== nonce) || new Set(claims.map((gpu) => gpu?.ueid)).size !== gpus.length || (gpus.length !== count && gpus.length !== 1)) {
      throw new Error("NVIDIA does not vouch for the model's GPUs.");
    }
  };
  const holds = async ({ chute_id, nonce, public_key, evidence }: KeyProof, rows: Fetched["rows"]) => {
    const guest = await verify(Buffer.from(evidence.quote, "base64"));
    const row = rows.find((row) => (["mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"] as const).every((name) => row[name].toLowerCase() === guest[name]));
    if (!row) throw new Error("The model's machine runs no image of Chutes' that proves its model.");
    const key = sha256(nonce, public_key);
    if (!guest.reportData.subarray(0, 32).equals(expectedBinding(evidence, chute_id, key))) throw new Error("The model's key does not belong to its machine.");
    await checkGpus(evidence.gpu_evidence_raw!, row.gpu_count, key.toString("hex"));
  };
  let last = new Set<string>();
  return {
    /** The confidential models that some machine can prove it runs, and the chute that serves each. Security: from Chutes
     * itself, because whoever answers this decides which model a name stands for. */
    async models(): Promise<{ id: string; chuteId: string }[]> {
      const listed = await catalogued();
      const proved = await Promise.all(listed.map(({ chuteId }) => known(chuteId).then(({ evidence }) => evidence.length > 0, (error: unknown) => {
        if (!(error instanceof Busy)) return null;
        // Listed without its proof, so that a box starts on it at once. It is fetched meanwhile, and no call is made before it holds.
        void patient(chuteId).catch(() => {});
        return true;
      })));
      // One whose proof could not be asked for stays if it had one: the agent moves chats off a model that is gone, for good.
      const kept = listed.filter(({ chuteId }, i) => proved[i] ?? last.has(chuteId));
      if (!kept.length && proved.includes(null)) throw new Error("Chutes gives no proof of any model.");
      last = new Set(kept.map(({ chuteId }) => chuteId));
      return kept;
    },
    /** The machines that can prove they run this model. `again` asks anew, for when none of those last known is up. */
    machines: async (chuteId: string, again = false): Promise<string[]> => (await patient(chuteId, again ? AGAIN_MS : KEEP_MS)).evidence.map(({ instance_id }) => instance_id),
    /** Resolves with what proved the key, once it did. */
    async accept(chuteId: string, instanceId: string, publicKey: string): Promise<KeyProof> {
      const id = `${chuteId}\n${instanceId}\n${publicKey}`, before = accepted.get(id);
      if (before && before.until > now()) return before.proof;
      const { at, nonce, rows, evidence: all } = await patient(chuteId), evidence = all.find((entry) => entry.instance_id === instanceId);
      if (!evidence) throw new Error("Chutes has no proof for this machine.");
      const proof = { chute_id: chuteId, nonce, public_key: publicKey, evidence };
      await holds(proof, rows);
      for (const [old, { until }] of accepted) if (until <= now()) accepted.delete(old);
      accepted.set(id, { until: at + KEEP_MS, proof });
      return proof;
    },
    /** Resolves when a proof that somebody kept holds for the model of this name, by what Chutes lists now. */
    async check(model: string, proof: KeyProof): Promise<void> {
      const [listed, rows] = await Promise.all([catalogued(), images()]);
      if (!listed.some(({ id, chuteId }) => id === model && chuteId === proof.chute_id)) throw new Error("Chutes does not list this model for that machine.");
      await holds(proof, rows);
    },
  };
}
export type KeyCheck = ReturnType<typeof createKeyCheck>;

type Delta = { role?: string; content?: string | null; reasoning_content?: string | null; tool_calls?: { index?: number; id?: string; type?: string; function?: { name?: string; arguments?: string } }[] };
/** One whole completion from its stream, for a caller that did not ask for a stream. */
export async function wholeAnswer(events: AsyncIterable<string>): Promise<Record<string, unknown>> {
  let head: Record<string, unknown> = {}, usage: unknown;
  const choices = new Map<number, { message: Record<string, unknown> & { content: string | null }; finish_reason: string | null; calls: NonNullable<Delta["tool_calls"]> }>();
  for await (const event of events) {
    const chunk = JSON.parse(event) as { id?: string; created?: number; model?: string; usage?: unknown; choices?: { index?: number; delta?: Delta; finish_reason?: string | null }[] };
    head = { id: chunk.id ?? head.id, created: chunk.created ?? head.created, model: chunk.model ?? head.model };
    usage = chunk.usage ?? usage;
    for (const { index = 0, delta = {}, finish_reason } of chunk.choices ?? []) {
      const choice = choices.get(index) ?? { message: { role: "assistant", content: null }, finish_reason: null, calls: [] };
      choices.set(index, choice);
      if (delta.content) choice.message.content = (choice.message.content ?? "") + delta.content;
      if (delta.reasoning_content) choice.message.reasoning_content = String(choice.message.reasoning_content ?? "") + delta.reasoning_content;
      for (const part of delta.tool_calls ?? []) {
        const call = choice.calls[part.index ?? 0] ??= { id: part.id, type: "function", function: { name: "", arguments: "" } };
        call.id ??= part.id;
        call.function!.name += part.function?.name ?? "";
        call.function!.arguments += part.function?.arguments ?? "";
      }
      choice.finish_reason = finish_reason ?? choice.finish_reason;
    }
  }
  return { ...head, object: "chat.completion", ...(usage ? { usage } : {}),
    choices: [...choices].map(([index, { message, finish_reason, calls }]) => ({ index, message: { ...message, ...(calls.length ? { tool_calls: calls.filter(Boolean) } : {}) }, finish_reason })) };
}
