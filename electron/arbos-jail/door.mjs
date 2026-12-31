// The door of a private account on a Mac: the one program that the jailed app (jail.sb) can reach, and all that goes out goes
// through it. It holds the wallet's key, checks the box before anything is sent there (server/private-box/connector.ts),
// asks the person what only they may decide, puts files where they say, and encrypts the chats with other people.
// Security: the app on the other side may ask for anything, at any time. What it says here is never believed or shown as
// this program's own words, and whatever opens, saves or deletes something is asked of the person here.
import { app, autoUpdater, clipboard, dialog, Menu, Notification, safeStorage, session, shell } from "electron";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as connector from "../../dist-server/private-box/connector.js";
import { createAccount, createChatsRelay } from "../arbos-chats-relay.mjs";
import { forgetKeys, startHelper } from "../arbos-helper.mjs";
import { startMacUpdates } from "../arbos-mac-update.mjs";
import { createPrivateChats } from "../arbos-private-chats.mjs";
import { createKeyStore, createPrivate, keyFolder, readKeyfile } from "../arbos-private.mjs";
import { createProofs } from "./proof.mjs";
import { appArgs } from "./start.mjs";
import { intlTag, t } from "./words.mjs";

const RELAY = !app.isPackaged && /^http:\/\/(?:localhost|127\.0\.0\.1):\d+$/.test(process.env.ARBOS_RELAY_URL ?? "") ? process.env.ARBOS_RELAY_URL : "https://relay.arbos.life";
/** A proxy that is not there: what goes through it goes nowhere. */
const NOWHERE = { mode: "fixed_servers", proxyRules: "http://127.0.0.1:1", proxyBypassRules: "<-loopback>" };
/** Room for the longest chat message, in which JSON may write one byte as six. */
const MAX_LINE = 256 * 1024;

export async function openDoor({ port, folder, own }) {
  // It has windows of its own only for questions. The Dock's icon is the app's.
  app.setActivationPolicy("accessory");
  const at = (name) => path.join(own, name), home = (name) => path.join(app.getPath("home"), name);
  let jailed = null, chats = null, updates = null, busy = false, leaving = false, then = () => app.exit(0);

  const tell = (message) => { if (jailed?.writable) jailed.write(`${JSON.stringify(message)}\n`); };
  const state = () => { const { label, enabled } = updates?.item() ?? {}; tell({ do: "state", signedIn: priv.signedIn(), joined: priv.joined(), update: label ? { label, enabled } : null }); };
  /** Brings the jailed app's window to the front. */
  const front = () => tell({ do: "front" });
  /** A question, over the app. After it the app is in front again. */
  async function ask(options) {
    app.focus({ steal: true });
    try { return await dialog.showMessageBox(options); } finally { front(); }
  }
  /** Ends the jailed app, and with it this program. `next` comes last. */
  function leave(next) { leaving = true; then = next; tell({ do: "quit" }); }

  /** Resolves with whether the person chose a place for it. */
  async function save(name, message, write) {
    app.focus({ steal: true });
    const { filePath } = await dialog.showSaveDialog({ message, defaultPath: name });
    if (filePath) write(filePath);
    front();
    return Boolean(filePath);
  }
  const note = (text) => (filePath) => fs.writeFileSync(filePath, text, { mode: 0o600 });

  const proofs = createProofs({ t, lang: intlTag, draw: (page) => tell({ do: "proof", page }), copy: (text) => clipboard.writeText(text) });

  const priv = createPrivate({
    connector, relay: RELAY, t, ask, proofs, port, changed: state,
    show(page) { state(); tell({ do: "page", page }); },
    showBox({ address, start, space }) { state(); tell({ do: "box", address, start, space }); },
    store: createKeyStore({ file: at("arbos-private-key.bin"), safeStorage }),
    copy: (text) => clipboard.writeText(text),
    async pickKey() {
      app.focus({ steal: true });
      const { filePaths } = await dialog.showOpenDialog({ defaultPath: keyFolder(app.getPath("home")), properties: ["openFile", "showHiddenFiles"] });
      front();
      return readKeyfile(filePaths[0]);
    },
    saveKey: (keyfile) => save(home("arbos-private-key.json"), t("native.arbos.private.choose.keep"), note(keyfile)),
    saveProof: (text) => save(home("arbos-private-proof.json"), undefined, note(text)),
    /** The account is gone from this Mac. Arbos starts as it does for anyone, and first clears what the jailed app left (start.mjs). */
    async left() {
      await chats.signOut();
      leave(() => { app.relaunch({ args: [...appArgs, `--user-data-dir=${own}`] }); app.exit(0); });
    },
  });

  /** One of these at a time: more, while a question is open, is dropped. */
  async function alone(work) {
    if (busy) return;
    busy = true;
    try { await work(); } finally { busy = false; }
  }
  const agreed = async (message, yes) => (await ask({ type: "warning", message, buttons: [yes, t("native.common.cancel")], defaultId: 1, cancelId: 1 })).response === 0;
  async function openLink(url) {
    if (typeof url !== "string" || url.length > 4096 || !URL.canParse(url)) return;
    const to = new URL(url);
    if (to.username || to.password || !["https:", "http:", "mailto:"].includes(to.protocol)) return;
    // Of a mail address only who it is to: the rest could carry a letter.
    const plain = to.protocol === "mailto:" ? `mailto:${to.pathname.split(",")[0]}` : to.href;
    if (await priv.mayOpen(plain)) await shell.openExternal(plain).catch(() => {});
  }
  /** Puts a file that the app downloaded from the box where the person says. */
  async function keep({ file, name }) {
    if (typeof file !== "string" || !/^[a-f0-9]{16}$/.test(file) || typeof name !== "string") return;
    const from = path.join(folder, "files", file);
    // Security: a link in its place would have this program read another file for the app.
    const open = fs.openSync(from, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      const { nlink } = fs.fstatSync(open);
      if (!fs.fstatSync(open).isFile() || nlink !== 1 || fs.realpathSync(from) !== from) return;
      // eslint-disable-next-line no-control-regex
      const plain = path.basename(name.replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "")).replace(/^\.+/, "").slice(0, 200) || "download";
      await save(path.join(app.getPath("downloads"), plain), undefined, (to) => {
        const out = fs.openSync(to, "w", 0o600), piece = Buffer.alloc(1 << 20);
        try { for (let got; (got = fs.readSync(open, piece, 0, piece.length, null));) fs.writeSync(out, piece, 0, got); } finally { fs.closeSync(out); }
      });
    } finally { fs.closeSync(open); fs.rmSync(from, { force: true }); }
  }

  const asks = {
    front,
    home: () => priv.signedIn() ? priv.home() : priv.tap("choose"),
    async tap({ name }) {
      if (typeof name !== "string") return;
      // Asked here too: the app draws the screen with this button, and could tap it unseen.
      if (name === "older" && !await agreed(t("native.arbos.private.failure.older"), t("native.arbos.private.failure.openOlder"))) return;
      await priv.tap(name);
    },
    off: () => alone(priv.turnOff), space: () => alone(priv.switchSpace), proof: () => priv.verified(), block: ({ site, on }) => priv.block(site, on !== false), "proof-save": () => alone(proofs.save), "proof-copy": ({ what }) => proofs.copy(what), "sign-out": () => alone(priv.signOut),
    open: ({ url }) => alone(() => openLink(url)),
    save: (message) => alone(() => keep(message)),
    pick: ({ many }) => alone(async () => {
      app.focus({ steal: true });
      const { filePaths } = await dialog.showOpenDialog({ properties: ["openFile", ...many === true ? ["multiSelections"] : []] });
      front();
      if (filePaths.length) tell({ do: "files", files: filePaths });
    }),
    async chats({ id, name, given }) {
      if (!Number.isSafeInteger(id) || typeof name !== "string" || !Array.isArray(given)) return;
      tell({ do: "answer", id, ...await chats.ask(name, ...given).then((value) => ({ value }), () => ({ refused: true })) });
    },
    update: () => updates?.item().click(),
    /** Quitting leaves the box on, but waits for one that is being turned off, or it would go on costing. */
    async quit() { const stopping = priv.stopping(); if (!stopping || await stopping) leave(then); else front(); },
  };
  function hear(line) {
    let message;
    try { message = JSON.parse(line); } catch { return; }
    if (message && typeof message === "object" && Object.hasOwn(asks, message.ask)) void Promise.resolve(asks[message.ask](message)).catch((error) => console.error("[door]", error.message));
  }

  /** The account's encrypted chats. Security: their session, their keys and the program that uses them stay here. The jailed app
   * is given what it draws, and asks for the rest by name. */
  function createChats() {
    const kept = (name) => createKeyStore({ file: at(name), safeStorage });
    const signedIn = kept("arbos-private-session.bin"), key = kept("arbos-private-chats-key.bin"), storeDir = at("private-chats");
    const program = app.isPackaged ? path.join(process.resourcesPath, "arbos-private-chats") : process.env.ARBOS_PRIVATE_CHATS ?? fileURLToPath(new URL("../../private-chats/core/target/release/arbos-private-chats", import.meta.url));
    const relay = createChatsRelay({ relay: RELAY, client: `desktop/${app.getVersion()}` });
    let notice = null;
    return createPrivateChats({
      screen: { view: (view) => tell({ do: "view", view }), rows: (chat, rows) => tell({ do: "rows", chat, rows }), open: () => { front(); tell({ do: "chats" }); } },
      relay, t, copy: (text) => clipboard.writeText(text), wallet: priv.wallet, enter: priv.enter,
      account: createAccount({ relay, store: {
        read: async () => signedIn.exists() ? signedIn.read().then((text) => ({ status: "ok", session: JSON.parse(text) }), () => ({ status: "unavailable" })) : { status: "empty" },
        write: (now) => signedIn.write(JSON.stringify(now)), clear: signedIn.clear,
      } }),
      keys: {
        ready: key.exists,
        /** Made on first use. Null where this computer has no safe place for it. */
        async get() {
          if (key.exists()) return key.read();
          const made = randomBytes(32).toString("hex");
          return await key.write(made) ? made : null;
        },
        start: ({ homeserver, user_id, access_token, device_id }, storeKey) => startHelper({ binary: program, session: { homeserver, user_id, access_token, device_id }, storeDir, storeKey }),
        forget: (helper) => forgetKeys({ helper, keyFile: at("arbos-private-chats-key.bin"), storeDir }),
      },
      notify(body, open) {
        notice?.close();
        notice = new Notification({ title: "Arbos", body });
        notice.on("click", open);
        notice.show();
      },
    });
  }

  app.on("window-all-closed", () => {});
  app.on("activate", front);
  app.on("web-contents-created", (_event, contents) => {
    contents.setWebRTCIPHandlingPolicy("disable_non_proxied_udp");
    contents.on("will-attach-webview", (event) => event.preventDefault());
    contents.setWindowOpenHandler(() => ({ action: "deny" }));
  });
  await app.whenReady();
  // Security: no page here needs an address or a name looked up.
  app.configureHostResolver({ secureDnsMode: "secure", secureDnsServers: ["https://127.0.0.1:1/dns-query"] });
  await session.defaultSession.setProxy(NOWHERE);
  Menu.setApplicationMenu(Menu.buildFromTemplate([{ role: "appMenu" }, { role: "editMenu" }, { role: "windowMenu" }]));
  chats = createChats();
  if (app.isPackaged) updates = startMacUpdates({ arch: process.arch, version: app.getVersion(), ask, t, refresh: state, cautious: () => true,
    updater: { on: (name, heard) => autoUpdater.on(name, heard), setFeedURL: (feed) => autoUpdater.setFeedURL(feed), checkForUpdates: () => autoUpdater.checkForUpdates(),
      quitAndInstall: () => leave(() => autoUpdater.quitAndInstall()) } });
  fs.mkdirSync(path.join(folder, "files"), { mode: 0o700, recursive: true });

  net.createServer((socket) => {
    socket.on("error", () => {});
    // The first is the app. Another is a second start of Arbos, which only wants the window in front.
    if (jailed) { front(); return void socket.destroy(); }
    jailed = socket;
    let rest = "";
    socket.setEncoding("utf8").on("data", (chunk) => {
      const lines = (rest + chunk).split("\n");
      rest = lines.pop();
      if (rest.length > MAX_LINE) return void socket.destroy();
      for (const line of lines) hear(line);
    });
    socket.once("close", async () => {
      // One that ended by itself, too: a box that is being turned off is waited for first.
      if (!leaving) await priv.stopping()?.catch(() => {});
      updates?.stop();
      chats.close();
      priv.close();
      then();
    });
    state();
    if (priv.signedIn()) chats.resume();
  }).listen(path.join(folder, "door"));
}
