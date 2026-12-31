// The program that holds the keys of end-to-end encrypted chats, started and spoken to in JSON lines.
import { spawn } from "node:child_process";
import fs from "node:fs";

export class HelperError extends Error {
  /** `kind`: the helper's (`refused`, `keys`, `homeserver`, `bad_request`, …), or `gone` when it is not running. */
  constructor(kind, refusal = null) { super(`helper ${kind}${refusal ? ` ${refusal}` : ""}`); this.kind = kind; this.refusal = refusal; }
}

const MAX_REQUEST_BYTES = 64 * 1024, MAX_LINE = 4 * 1024 * 1024;
/** The helper's environment: only what networking needs (Windows' Winsock and certificate store read SystemRoot), and a
 * proxy or certificate file the person set. Security: never the app's own environment whole. */
const HELPER_ENV = ["SystemRoot", "windir", "TEMP", "TMP", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR",
  "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"];

/** Start the helper with the Matrix session `GET /me/matrix` gave this device and the store key. Resolves once the
 * client runs, with `userId` the account it runs as: `call(op, args)` asks it, `onEvent(fn)` hears rooms, timeline, link and device-linked events, `stop()`
 * ends it. Security: the session and the key go on stdin, never in the arguments or the environment, and the helper's
 * stderr is not kept. */
export function startHelper({ binary, session, storeDir, storeKey, makesIdentity = false, env = process.env, spawnImpl = spawn }) {
  const kept = Object.fromEntries(HELPER_ENV.filter((name) => typeof env[name] === "string").map((name) => [name, env[name]]));
  const child = spawnImpl(binary, [], { stdio: ["pipe", "pipe", "ignore"], env: kept, windowsHide: true });
  const waiting = new Map(), listeners = new Set();
  let next = 1, buffer = "", gone = false, exit;
  const exited = new Promise((done) => { exit = done; });
  const end = () => {
    gone = true;
    for (const { reject } of waiting.values()) reject(new HelperError("gone"));
    waiting.clear();
    exit();
  };
  child.on("exit", end);
  child.on("error", end);
  child.stdin.on("error", () => {});
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    buffer += chunk;
    if (buffer.length > MAX_LINE * 4) { child.kill(); return; }
    let at;
    while ((at = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, at); buffer = buffer.slice(at + 1);
      let message;
      try { message = JSON.parse(line); } catch { continue; }
      if (typeof message?.event === "string") { for (const listen of listeners) listen(message); continue; }
      const pending = waiting.get(message?.id);
      if (!pending) continue;
      waiting.delete(message.id);
      if (message.ok === true) pending.resolve(message.value);
      else pending.reject(new HelperError(String(message.error?.kind ?? "error").slice(0, 32), typeof message.error?.refusal === "string" ? message.error.refusal.slice(0, 32) : null));
    }
  });
  const send = (op, args = {}) => new Promise((resolve, reject) => {
    if (gone) return reject(new HelperError("gone"));
    const id = next++;
    const line = JSON.stringify({ ...args, id, op });
    // The helper's LinesCodec rejects longer requests without their id.
    if (Buffer.byteLength(line) > MAX_REQUEST_BYTES) return reject(new HelperError("bad_request"));
    waiting.set(id, { resolve, reject });
    child.stdin.write(`${line}\n`);
  });
  const helper = {
    call: send,
    onEvent(listen) { listeners.add(listen); return () => listeners.delete(listen); },
    running: () => !gone,
    /** Resolves when the process has ended, however it ended. */
    exited,
    /** Ends it: stdin closes, and a helper still running after 3 s is killed. Resolves once it has exited, or after 5 s. */
    stop() {
      listeners.clear(); child.stdin.end();
      setTimeout(() => { if (!gone) child.kill(); }, 3_000).unref?.();
      return Promise.race([exited, new Promise((done) => setTimeout(done, 5_000).unref?.())]);
    },
  };
  return send("start", { ...session, store_dir: storeDir, store_key: storeKey, ...(makesIdentity ? { makes_identity: true } : {}) })
    .then((started) => Object.assign(helper, { userId: String(started?.user_id ?? "") }), (error) => { helper.stop(); throw error; });
}

/** After sign-out: the helper ends, then the key file goes (alone it makes the store unreadable), then the store. A
 * delete that fails (Windows keeps a file that is still open) is left for the next sign-out and never stops this one. */
export async function forgetKeys({ helper, keyFile, storeDir, files = fs }) {
  await helper?.stop();
  for (const target of [keyFile, storeDir]) {
    try { files.rmSync(target, { recursive: true, force: true }); } catch {}
  }
}
