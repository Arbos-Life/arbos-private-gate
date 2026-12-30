// The agent's files, kept as encrypted restic snapshots at Hippius through the relay's restic endpoint. restic encrypts
// here, so the relay and Hippius hold ciphertext. https://restic.readthedocs.io
import { spawn } from "node:child_process";
import { existsSync, lstatSync, readdirSync, renameSync, rmSync } from "node:fs";
import { join } from "node:path";

import type { Space } from "./wallet.ts";

/** The databases at the top of the agent's data folder that its server keeps open, and the folder their copies go in. */
export const DATABASES = ["messages.db", "runtime.db", "bursts.db"];
export const STAGE = "backup-stage";
/** The random bytes that fill up a save, at the top of the folder that is kept. */
export const PADDING = ".save-padding";
/** Where the files wait until it is known that they are the newest. */
const ARRIVING = ".arriving";
/** What says that the agent's server is running, and on which machine. Put back on the next one, it would keep the server
 * there from starting, as if two ran on the same files. */
const RUNNING = ["openmausbot-server.lease", ".openmausbot-server-child"];

export interface Vault {
  /** Puts back the newest snapshot, or makes the store when there is none, then saves on a timer. Refuses when the newest
   * is older than `savedAt`, which the owner saw before: the store has been rolled back. An owner whose computer saw none,
   * with 0, is asked: nothing is put back before `asks` resolves, given when the newest was made. */
  open(space: Space, token: string, key: string, savedAt: number, asks: (newest: number) => Promise<void>): Promise<void>;
  /** The relay replaced this box's token. */
  retoken(token: string): void;
  /** Saves what is there now, also when another save is under way. */
  save(): Promise<void>;
  /** When the newest snapshot was made, in unix milliseconds. */
  savedAt(): number | null;
  /** Whether what is here came after what a computer saw saved at that time: put back from it or a newer one, or saved here.
   * The newest save cannot tell. It is new even when the box started from old files. */
  follows(savedAt: number): boolean;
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

/** Where the relay keeps each space's store (docs/arbos/PRIVATE-AGENTS.md). */
const STORES: Record<Space, string> = { sealed: "vault", open: "open-vault" };
/** restic's exit code for "there is no repository here"; any other failure must never be taken for an empty store. */
const NO_REPOSITORY = 10;
/** For a repository another key opens. */
const WRONG_KEY = 12;
/** And for "saved, but a file could not be read": an agent at work deletes files while they are being saved. */
const SAVED_IN_PART = 3;
const MB = 1024 ** 2;
/** What a save is filled up to, so that Arbos cannot tell from its size what was done. Above the last one, to a multiple of it. */
const SIZES = [1, 4, 16, 64].map((size) => size * MB);
/** restic's own files about a save, which come on top of what it says it will add. */
const OVERHEAD = 16 * 1024;
/** How many random bytes to add to a save of `added` bytes. */
export const padding = (added: number) => {
  const least = added + OVERHEAD, top = SIZES.at(-1)!;
  return (SIZES.find((size) => size >= least) ?? Math.ceil(least / top) * top) - least;
};
const KEEP = ["--keep-last", "12", "--keep-hourly", "24", "--keep-daily", "14", "--keep-weekly", "8"];
/** In saves by the timer, and at its first of each boot. An owner who is turning the box off does not wait for it. */
const PRUNE_EVERY = 100;
/** A restic that hangs would otherwise stop every later save. */
const RUN_MS = 60 * 60_000;
export const ROLLED_BACK = "The newest saved files are gone: this computer has seen later ones, so someone may have removed or held them back. `arbos-private up --accept-older` starts from what is left.";

interface Snapshot { id: string; at: number }

export function createVault(options: VaultOptions): Vault {
  const { home, data } = options, log = options.log ?? console.log;
  const stage = join(data, STAGE), arriving = join(home, ARRIVING);
  let store = "", token = "", key = "", last: Snapshot | null = null, base: number | null = null, timer: NodeJS.Timeout | undefined, saves = 0, saving: Promise<void> | null = null, locked = false;
  const own = new Set<number>();

  /** As the folder's owner, so that what is put back is the agent's own again and this root process never opens its files. */
  const run = (command: string, args: string[], env: NodeJS.ProcessEnv = {}) => new Promise<{ code: number | null; out: string }>((resolve, reject) => {
    const { uid, gid } = lstatSync(home);
    const child = spawn(command, args, { ...(process.getuid?.() === 0 ? { uid, gid } : {}), stdio: ["ignore", "pipe", "pipe"], timeout: RUN_MS, windowsHide: true, env: { PATH: process.env.PATH, HOME: "/tmp", TZ: "UTC", ...env } });
    let out = "", err = "";
    child.stdout.on("data", (chunk) => { out = (out + chunk).slice(-1024 * 1024); });
    child.stderr.on("data", (chunk) => { err = (err + chunk).slice(-4_000); });
    child.once("error", reject);
    child.once("close", (code) => { if (code) log(`vault: ${args[0]} ended with ${code}: ${err.trim().split("\n").at(-1) ?? ""}`); resolve({ code, out }); });
  });
  // Its cache, sealed as the store is, stays in the gate. Without one it asks Arbos for every folder's list on its own.
  const restic = (...args: string[]) => run(options.restic ?? "restic", [...args, "--retry-lock", "2m"], {
    RESTIC_REPOSITORY: `rest:${options.relay}/private/${store}/`, RESTIC_PASSWORD: key, RESTIC_REST_USERNAME: "box", RESTIC_REST_PASSWORD: token,
  });
  const must = async (what: string, result: Promise<{ code: number | null; out: string }>, also?: number) => {
    const { code, out } = await result;
    if (code !== 0 && code !== also) throw new Error(what);
    return out;
  };
  // What only reads takes no lock: there is only ever one box a wallet, and a lock is five more trips to Arbos.
  const listing = () => restic("snapshots", "--no-lock", "--latest", "1", "--host", "box", "--json");
  const newestOf = (listed: string): Snapshot | null => {
    const kept = JSON.parse(listed) as { id: string; time: string }[] | null;
    return (kept ?? []).map(({ id, time }) => ({ id, at: Date.parse(time) })).sort((a, b) => b.at - a.at)[0] ?? null;
  };

  /** What `restore` says it put back. */
  const restoredFrom = (said: string): Snapshot => {
    const [, id, day, time] = /^restoring snapshot ([0-9a-f]{8,64}) of .* at (\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d(?:\.\d{1,9})?) \+0000 UTC /m.exec(said) ?? [];
    if (!id) throw new Error("The box could not tell which files it put back.");
    return { id, at: Date.parse(`${day}T${time}Z`) };
  };

  const save = async (prune: boolean) => {
    if (locked) locked = (await restic("unlock", "--remove-all")).code !== 0;
    // A live database is copied by SQLite itself, and its live files are left out: read while it is written to, a copy
    // of them may not open. A database that could not be staged goes as it is, rather than not at all.
    const staged = existsSync(data) ? (await run(process.execPath, [options.snapshot, data])).out.split("\n").filter((name) => DATABASES.includes(name)) : [];
    const live = staged.flatMap((name) => [name, `${name}-wal`, `${name}-shm`].flatMap((file) => ["--exclude", join(data, file)]));
    const backup = async (...more: string[]) => must("The box could not save its files.", restic("backup", home, "--json", "--host", "box", "--exclude", join(home, ".cache"), "--exclude", join(home, ".npm"), ...RUNNING.flatMap((name) => ["--exclude", join(data, name)]), ...live, ...more), SAVED_IN_PART);
    // Also when nothing changed: a save that is not made says so. One that cannot be filled up, on a full disk, is made as it is.
    // The last filling is replaced, so it does not count: after a save that failed it would, and show that one's size.
    const filling = join(home, PADDING), added = Number(/"data_added_packed":(\d{1,15})\b/.exec(await backup("--dry-run", "--exclude", filling))?.[1] ?? 0);
    await run("sh", ["-c", 'head -c "$1" /dev/urandom > "$2" || { rm -f "$2"; exit 1; }', "sh", String(padding(added)), filling]);
    const made = /"snapshot_id":"([0-9a-f]{8,64})"/.exec(await backup())?.[1], shown = newestOf(await must("The box could not read its storage.", listing()));
    // A store that does not show the snapshot that restic made has lost it, or holds it back.
    if (!made || !shown?.id.startsWith(made) || shown.at < (last?.at ?? 0)) throw new Error("The box saved its files, but its storage does not show them.");
    last = shown;
    own.add(shown.at);
    if (prune && saves++ % PRUNE_EVERY === 0) await restic("forget", "--host", "box", ...KEEP, "--prune");
  };

  /** One at a time. A save that is under way may have passed a file that changed since, so it does not stand in for this one. */
  const saveNow = (prune = false) => {
    const mine: Promise<void> = (saving ?? Promise.resolve()).catch(() => {}).then(() => save(prune)).finally(() => { if (saving === mine) saving = null; });
    return saving = mine;
  };

  const vault: Vault = {
    async open(space, newToken, newKey, savedAt, asks) {
      store = STORES[space]; token = newToken; key = newKey;
      // Already open, and only what came after it failed: the box's own files are the newest there are.
      if (timer) return;
      // Into a folder of its own, by one restic that also says which snapshot it is. A list first, and then a restic of its own
      // for the files, would open the store twice, and that is most of what an owner waits for here.
      rmSync(arriving, { recursive: true, force: true });
      const { code, out } = await restic("restore", `latest:${home}`, "--no-lock", "--host", "box", "--target", arriving);
      if (code === NO_REPOSITORY && savedAt) throw new Error(ROLLED_BACK);
      if (code === NO_REPOSITORY) await must("The box could not make its storage. If you have nothing saved in either of your spaces, `arbos-private down --erase` clears what is in the way.", restic("init"));
      else if (code === WRONG_KEY) throw new Error("This account's saved files belong to another wallet. Open the box with that one.");
      // It fails in the same way for a store with nothing in it, which only the list can tell from files that did not come.
      else if (code !== 0 && newestOf(await must("The box could not open its storage.", listing()))) throw new Error("The box could not put its files back.");
      const shown = code === 0 ? restoredFrom(out) : null;
      if ((shown?.at ?? 0) < savedAt) throw new Error(ROLLED_BACK);
      if (shown && !savedAt) await asks(shown.at);
      if (shown) {
        for (const name of readdirSync(arriving)) {
          rmSync(join(home, name), { recursive: true, force: true });
          renameSync(join(arriving, name), join(home, name));
        }
        rmSync(arriving, { recursive: true });
        for (const name of existsSync(stage) ? readdirSync(stage) : []) {
          if (!DATABASES.includes(name)) continue;
          for (const sidecar of ["-wal", "-shm"]) rmSync(join(data, name + sidecar), { force: true });
          renameSync(join(stage, name), join(data, name));
        }
        last = shown;
      }
      base = shown?.at ?? 0;
      // A box that crashed left its lock behind. The first save removes it, so that the owner does not wait for that here.
      locked = code !== NO_REPOSITORY;
      // Only from here on: a save before this point would put an empty box on top of the owner's files.
      timer = setInterval(() => { if (!saving) saveNow(true).catch((error: Error) => log(`vault: ${error.message}`)); }, options.everyMs ?? 5 * 60_000);
    },
    retoken(newToken) { token = newToken; },
    save: () => timer ? saveNow() : Promise.reject(new Error("The box is not open.")),
    savedAt: () => last?.at ?? null,
    follows: (savedAt) => base === null || savedAt <= base || own.has(savedAt),
    async close() { if (timer) { clearInterval(timer); await saveNow(); } },
  };
  return vault;
}
