// The vault runs this as the agent's user before each save: `snapshot.js <data folder>`. It copies each database that
// the agent's server has open into the stage and prints the names it copied. SQLite makes the copy, because a database
// in WAL mode is two files that change at different moments.
import { chmodSync, lstatSync, mkdirSync, renameSync, rmSync, statfsSync } from "node:fs";
import { join } from "node:path";
import { backup, DatabaseSync } from "node:sqlite";

import { DATABASES, STAGE } from "./vault.ts";

const GB = 1024 ** 3;
/** Every page in one step, as the largest rate Node takes: in steps, a busy writer would make the copy start over. */
const ONE_STEP = 2_147_483_647;

const data = process.argv[2]!, stage = join(data, STAGE);
const size = (path: string) => lstatSync(path, { throwIfNoEntry: false })?.size ?? 0;
rmSync(stage, { recursive: true, force: true });
mkdirSync(stage, { mode: 0o700 });
for (const name of DATABASES) {
  const source = join(data, name), partial = join(stage, `${name}.partial`), live = lstatSync(source, { throwIfNoEntry: false });
  if (!live?.isFile()) continue;
  try {
    const { bavail, blocks, bsize } = statfsSync(data);
    if (bavail * bsize - live.size - size(`${source}-wal`) < Math.max(GB, blocks * bsize * 0.05)) throw new Error("the disk is too full for a copy");
    const db = new DatabaseSync(source, { readOnly: true, timeout: 5_000 });
    try { await backup(db, partial, { rate: ONE_STEP }); } finally { db.close(); }
    const copy = new DatabaseSync(partial);
    try { copy.exec("PRAGMA journal_mode = DELETE"); } finally { copy.close(); }
    chmodSync(partial, live.mode & 0o777);
    renameSync(partial, join(stage, name));
    console.log(name);
  } catch (error) {
    for (const path of [partial, `${partial}-journal`]) rmSync(path, { force: true });
    console.error(`${name}: ${error instanceof Error ? error.message : "not copied"}`);
  }
}
