// The first code of Arbos that runs, on every start. A private account runs all of Arbos that is not public in a jail that
// macOS enforces (jail.sb). What is in the jail reaches one address, the door's (door.mjs), and the door is public.
//
//   this process: starts the door, then becomes the jailed app, in place
//   the door:     holds the key, checks the box, asks the questions, encrypts the chats
//   the jail:     the window, and everything else of Arbos
//
// Security: this file, and all that it and door.mjs load, is public. It loads nothing else before the jail is on.
import { app } from "electron";
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const DOOR = "--arbos-door=", JAILED = "--arbos-jailed=", PRIVATE = "--arbos-private";
const PORT = 8717;
const given = (name) => process.argv.find((arg) => arg.startsWith(name))?.slice(name.length);
/** A run from source names its folder first. */
export const appArgs = app.isPackaged ? [] : [app.getAppPath()];

/** Whether this process is the jailed one, and where its door is. */
export const doorAt = () => given(JAILED) ?? null;
/** Starts Arbos again, for a private account. */
export function openPrivate() { app.relaunch({ args: [...appArgs, ...process.argv.filter((arg) => arg.startsWith("--user-data-dir=")), PRIVATE] }); app.quit(); }

const answers = (at) => new Promise((done) => { const socket = net.connect(at, () => { socket.destroy(); done(true); }).on("error", (error) => done(error.code)); });
/** The page keeps its settings by its address, so the port is the same each time, unless another program has it. */
const freePort = (wanted) => new Promise((done, failed) => {
  const server = net.createServer().once("error", () => wanted ? freePort(0).then(done, failed) : failed(new Error("no port")));
  server.listen(wanted, "127.0.0.1", () => { const { port } = server.address(); server.close(() => done(port)); });
});

/** Runs `rest`, all of Arbos that is not public, in this process, once it may. */
export async function start(rest) {
  const local = !app.isPackaged && process.env.ARBOS_DESKTOP === "0";
  if (process.platform !== "darwin" || local) return rest();
  const own = app.commandLine.hasSwitch("user-data-dir") ? app.getPath("userData") : path.join(app.getPath("appData"), "Arbos App");
  if (doorAt()) {
    // Security: a jail that did not take hold is found here, before anything that is not public runs. A connection that the
    // jail stops ends in EPERM. Any other end means that it went out.
    if (await answers({ host: "127.0.0.1", port: 1 }) === "EPERM") return rest();
    console.error("Arbos: the jail is not on");
    return app.exit(1);
  }
  if (given(DOOR)) {
    const [port, folder] = JSON.parse(given(DOOR));
    // Electron is ready only once the app's first file has run, so this is not waited for.
    return void import("./door.mjs").then(({ openDoor }) => openDoor({ port, folder, own })).catch((error) => { console.error("[door]", error); app.exit(1); });
  }

  // Short, because the address of a socket has at most 104 letters.
  const folder = path.join(fs.realpathSync(os.tmpdir()), "arbos"), door = path.join(folder, "door"), screen = path.join(own, "private-screen");
  // One is running: it comes to the front.
  if (await answers(door) === true) return app.exit(0);
  // The last run's helpers may still be ending.
  const clear = (left) => fs.rmSync(left, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  clear(folder);
  if (!process.argv.includes(PRIVATE) && !fs.existsSync(path.join(own, "arbos-private-key.bin"))) {
    // Security: Arbos runs outside of the jail from here on, and finds nothing that it left inside.
    clear(screen);
    if (fs.existsSync(path.join(own, "arbos-session.bin"))) return rest();
    return void import("./welcome.mjs").then(({ welcome }) => welcome({ normal: rest, secret: openPrivate }));
  }
  fs.mkdirSync(folder, { mode: 0o700 });
  fs.mkdirSync(screen, { recursive: true, mode: 0o700 });
  const port = await freePort(PORT);
  spawn(process.execPath, [...appArgs, `--user-data-dir=${own}`, DOOR + JSON.stringify([port, folder])], { stdio: ["ignore", "inherit", "inherit"], detached: true }).unref();
  const rules = fs.readFileSync(new URL("./jail.sb", import.meta.url), "utf8");
  const names = { PORT: `localhost:${port}`, APP: path.resolve(fs.realpathSync(process.execPath), "../../.."), CODE: app.getAppPath(), HOME: fs.realpathSync(os.homedir()), OWN: fs.realpathSync(own), SCREEN: fs.realpathSync(screen), FOLDER: folder };
  // Chromium's own sandbox cannot be put inside this one. The key of its cookies would come from the keychain, which is shut.
  process.execve("/usr/bin/sandbox-exec", ["sandbox-exec", "-p", rules, ...Object.entries(names).flatMap(([name, value]) => ["-D", `${name}=${value}`]),
    process.execPath, ...appArgs, "--no-sandbox", "--use-mock-keychain", `--user-data-dir=${names.SCREEN}`, JAILED + door], { ...process.env, TMPDIR: folder });
}
