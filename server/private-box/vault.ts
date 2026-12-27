// The agent's files, kept as encrypted restic snapshots at Hippius through the relay's restic endpoint. restic encrypts
// here, so the relay and Hippius hold ciphertext. https://restic.readthedocs.io
import { spawn } from "node:child_process";
import { existsSync, lstatSync, readdirSync, renameSync, rmSync } from "node:fs";
import { join } from "node:path";

/** The databases at the top of the agent's data folder that its server keeps open, and the folder their copies go in. */
export const DATABASES = ["messages.db", "runtime.db", "bursts.db"];
export const STAGE = "backup-stage";
/** What says that the agent's server is running, and on which machine. Put back on the next one, it would keep the server
 * there from starting, as if two ran on the same files. */
const RUNNING = ["openmausbot-server.lease", ".openmausbot-server-child"];

export interface Vault {
  /** Puts back the newest snapshot, or makes the store when there is none, then saves on a timer. Refuses when the newest
   * is older than `savedAt`, which the owner saw before: the store has been rolled back. */
  open(token: string, key: string, savedAt: number): Promise<void>;
  /** The relay replaced this box's token. */
  retoken(token: string): void;
  /** Saves what is there now, also when another save is under way. */
  save(): Promise<void>;
  /** When the newest snapshot was made, in unix milliseconds. */
  savedAt(): number | null;
  close(): Promise<void>;
}

export interface VaultOptions {
  relay: string;
  /** The folder kept: the agent's home. */
  home: string;
  /** The agent's data folder inside it, which holds the live databases. */
  data: string;
  /** snapshot.ts, or the bundle of it. */
  snapshot: string;
  restic?: string;
  everyMs?: number;
  log?: (line: string) => void;
}

/** restic's exit code for "there is no repository here"; any other failure must never be taken for an empty store. */
const NO_REPOSITORY = 10;
/** For a repository another key opens. */
const WRONG_KEY = 12;
/** And for "saved, but a file could not be read": an agent at work deletes files while they are being saved. */
const SAVED_IN_PART = 3;
const KEEP = ["--keep-last", "12", "--keep-hourly", "24", "--keep-daily", "14", "--keep-weekly", "8"];
/** In saves by the timer, and at its first of each boot. An owner who is turning the box off does not wait for it. */
const PRUNE_EVERY = 100;
/** A restic that hangs would otherwise stop every later save. */
const RUN_MS = 60 * 60_000;
export const ROLLED_BACK = "The newest saved files are gone: this computer has seen later ones, so someone may have removed or held them back. `arbos-private up --accept-older` starts from what is left.";

interface Snapshot { id: string; at: number }

export function createVault(options: VaultOptions): Vault {
  const { home, data } = options, log = options.log ?? console.log;
  const stage = join(data, STAGE);
  let token = "", key = "", last: Snapshot | null = null, unshown = "", timer: NodeJS.Timeout | undefined, saves = 0, saving: Promise<void> | null = null;

  /** As the folder's owner, so that what is put back is the agent's own again and this root process never opens its files. */
  const run = (command: string, args: string[], env: NodeJS.ProcessEnv = {}) => new Promise<{ code: number | null; out: string }>((resolve, reject) => {
    const { uid, gid } = lstatSync(home);
    const child = spawn(command, args, { ...(process.getuid?.() === 0 ? { uid, gid } : {}), stdio: ["ignore", "pipe", "pipe"], timeout: RUN_MS, windowsHide: true, env: { PATH: process.env.PATH, HOME: "/tmp", ...env } });
    let out = "", err = "";
    child.stdout.on("data", (chunk) => { out = (out + chunk).slice(-1024 * 1024); });
    child.stderr.on("data", (chunk) => { err = (err + chunk).slice(-4_000); });
    child.once("error", reject);
    child.once("close", (code) => { if (code) log(`vault: ${args[0]} ended with ${code}: ${err.trim().split("\n").at(-1) ?? ""}`); resolve({ code, out }); });
  });
  // Its cache, sealed as the store is, stays in the gate. Without one it asks Arbos for every folder's list on its own.
  const restic = (...args: string[]) => run(options.restic ?? "restic", [...args, "--retry-lock", "2m"], {
    RESTIC_REPOSITORY: `rest:${options.relay}/private/vault/`, RESTIC_PASSWORD: key, RESTIC_REST_USERNAME: "box", RESTIC_REST_PASSWORD: token,
  });
  const must = async (what: string, result: Promise<{ code: number | null; out: string }>, also?: number) => {
    const { code, out } = await result;
    if (code !== 0 && code !== also) throw new Error(what);
    return out;
  };
  /** The newest snapshot the store shows. */
  const newest = async (): Promise<Snapshot | null> => {
    const kept = JSON.parse(await must("The box could not read its storage.", restic("snapshots", "--latest", "1", "--host", "box", "--json"))) as { id: string; time: string }[] | null;
    return (kept ?? []).map(({ id, time }) => ({ id, at: Date.parse(time) })).sort((a, b) => b.at - a.at)[0] ?? null;
  };

  const save = async (prune: boolean) => {
    // A live database is copied by SQLite itself, and its live files are left out: read while it is written to, a copy
    // of them may not open. A database that could not be staged goes as it is, rather than not at all.
    const staged = existsSync(data) ? (await run(process.execPath, [options.snapshot, data])).out.split("\n").filter((name) => DATABASES.includes(name)) : [];
    const live = staged.flatMap((name) => [name, `${name}-wal`, `${name}-shm`].flatMap((file) => ["--exclude", join(data, file)]));
    const out = await must("The box could not save its files.", restic("backup", home, "--json", "--host", "box", "--skip-if-unchanged", "--exclude", join(home, ".cache"), "--exclude", join(home, ".npm"), ...RUNNING.flatMap((name) => ["--exclude", join(data, name)]), ...live), SAVED_IN_PART);
    // restic names the snapshot it made, or none when nothing changed since the last. A store that does not show that one
    // has lost it, or holds it back, and a later save that changes nothing does not make up for it.
    unshown = /"snapshot_id":"([0-9a-f]{8,64})"/.exec(out)?.[1] ?? unshown;
    const shown = await newest();
    if (!shown || !shown.id.startsWith(unshown) || shown.at < (last?.at ?? 0)) throw new Error("The box saved its files, but its storage does not show them.");
    unshown = "";
    last = shown;
    if (prune && saves++ % PRUNE_EVERY === 0) await restic("forget", "--host", "box", ...KEEP, "--prune");
  };

  /** One at a time. A save that is under way may have passed a file that changed since, so it does not stand in for this one. */
  const saveNow = (prune = false) => {
    const mine: Promise<void> = (saving ?? Promise.resolve()).catch(() => {}).then(() => save(prune)).finally(() => { if (saving === mine) saving = null; });
    return saving = mine;
  };

  const vault: Vault = {
    async open(newToken, newKey, savedAt) {
      token = newToken; key = newKey;
      // Already open, and only what came after it failed: the box's own files are the newest there are.
      if (timer) return;
      const { code } = await restic("cat", "config");
      if (code === NO_REPOSITORY && savedAt) throw new Error(ROLLED_BACK);
      if (code === NO_REPOSITORY) await must("The box could not make its storage. If this wallet has nothing saved, `arbos-private down --erase` clears what is in the way.", restic("init"));
      else if (code === WRONG_KEY) throw new Error("This account's saved files belong to another wallet. Open the box with that one.");
      else if (code !== 0) throw new Error("The box could not open its storage.");
      // A box that crashed left its lock behind, and there is only ever one box a wallet.
      await restic("unlock", "--remove-all");
      const shown = await newest();
      if ((shown?.at ?? 0) < savedAt) throw new Error(ROLLED_BACK);
      if (shown) {
        // By its id: asked for "the latest", the store could show another one than it just did.
        await must("The box could not put its files back.", restic("restore", shown.id, "--target", "/"));
        for (const name of existsSync(stage) ? readdirSync(stage) : []) {
          if (!DATABASES.includes(name)) continue;
          for (const sidecar of ["-wal", "-shm"]) rmSync(join(data, name + sidecar), { force: true });
          renameSync(join(stage, name), join(data, name));
        }
        last = shown;
      }
      // Only from here on: a save before this point would put an empty box on top of the owner's files.
      timer = setInterval(() => { if (!saving) saveNow(true).catch((error: Error) => log(`vault: ${error.message}`)); }, options.everyMs ?? 5 * 60_000);
    },
    retoken(newToken) { token = newToken; },
    save: () => timer ? saveNow() : Promise.reject(new Error("The box is not open.")),
    savedAt: () => last?.at ?? null,
    async close() { if (timer) { clearInterval(timer); await saveNow(); } },
  };
  return vault;
}
