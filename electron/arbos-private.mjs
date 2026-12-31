// A private account in the app, without Electron in it: the owner's key, kept by the operating system's credential store, and
// the app's own screens from choosing a key to the box's page. The checks of the box and the way to it are the connector's
// (server/private-box/connector.ts), bundled into the app: nothing the box says is believed here.
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { setTimeout as pause } from "node:timers/promises";

/** The same port each time, so that the page keeps its settings. */
const PORT = 8717;
const MAX_KEYFILE = 64 * 1024;
/** Most boxes are on by now. Arbos gives one that is not another machine after five minutes. */
const SLOW_MS = 3 * 60_000;
/** How many of the steps on the page are done once the connector has passed one of its own. */
const PASSED = { computer: 1, proof: 3, files: 4 };
/** What Electron (43) says when the Keychain is not ready yet. Any other failure there can be a prompt that the person closed. */
const NOT_YET = "safeStorage.decryptStringAsync is temporarily unavailable. Please try again.";

/** The owner's key file at rest, encrypted by the credential store (Keychain, DPAPI, libsecret). Security: with no such
 * store it is not kept, and never written in the clear. */
export function createKeyStore({ file, safeStorage, files = fs, platform = process.platform, sleep = pause }) {
  const available = async () => (await safeStorage.isAsyncEncryptionAvailable())
    && (platform !== "linux" || safeStorage.getSelectedStorageBackend() !== "basic_text");
  return {
    exists: () => files.existsSync(file),
    /** The key file's text. Throws for one that cannot be read now. */
    async read() {
      let text;
      for (let tries = 0; text === undefined; tries++) {
        try {
          if (!(await available())) throw new Error("no credential store");
          text = (await safeStorage.decryptStringAsync(files.readFileSync(file))).result;
        } catch (error) {
          if (tries === 4 || (platform === "darwin" && error.message !== NOT_YET)) throw new Error("the key cannot be read");
          await sleep(100 * 2 ** tries);
        }
      }
      const kept = JSON.parse(text);
      if (kept?.v !== 1 || typeof kept.keyfile !== "string") throw new Error("the key cannot be read");
      return kept.keyfile;
    },
    /** False when this computer has no credential store. */
    async write(keyfile) {
      if (!(await available())) return false;
      const temporary = `${file}.${process.pid}.tmp`;
      files.mkdirSync(path.dirname(file), { recursive: true });
      files.writeFileSync(temporary, await safeStorage.encryptStringAsync(JSON.stringify({ v: 1, keyfile })), { mode: 0o600 });
      files.renameSync(temporary, file);
      return true;
    },
    clear() { files.rmSync(file, { force: true }); },
  };
}

/** The key file the person chose, or null when they chose none. One too large to be a key reads as empty. */
export const readKeyfile = (file, files = fs) => file ? files.statSync(file).size <= MAX_KEYFILE ? files.readFileSync(file, "utf8") : "" : null;

/** Where to look for a key file: beside the person's wallets, or in the home folder, where a key made here is saved. */
export const keyFolder = (home, files = fs) => { const wallets = path.join(home, ".bittensor", "wallets"); return files.existsSync(wallets) ? wallets : home; };

const usd = (amount) => `$${amount.toFixed(2)}`;
/** A price, with a tenth of a cent when it has one: rounded, it could show less than what is charged. */
const rate = (amount) => { const exact = amount.toFixed(3); return `$${exact.endsWith("0") ? exact.slice(0, -1) : exact}`; };

/** The private account's screens. `show` draws one of the app's own pages, `showBox` the box's page at `link.start`, and
 * `closeBox` takes that away. `pickKey`, `saveKey` and `saveProof` ask the person for a file. `proofs` shows them a proof. `left` is told once the account is gone
 * from this computer, and `changed` when one is there. A tap
 * on a page comes back to `tap` without its `private-`. `port` is the one port where the box's page may be, when there is only one. */
export function createPrivate({ connector, relay, store, t, show, showBox, ask, pickKey, saveKey, saveProof, proofs, copy, changed, left, port = null, random = randomBytes, sleep = (ms) => pause(ms, undefined, { ref: false }) }) {
  const accounts = connector?.privateAccounts(relay) ?? null;
  let wallet = null, link = null, now = null, page = null;
  /** The space the person turned on here. Null where this app only joined a box, in the space it was opened for: `link.space`. */
  let wanted = null;
  /** The work under way, what ends it while it is the opening of a box, and the turning off that a quit has to wait for. */
  let running = null, joining = null, stopping = null, asking = false, checking = false, shown = null;
  let looks = 0;

  const draw = (next) => { page = next; return show(next); };
  const warn = (message) => ask({ type: "warning", message });
  /** One thing at a time: a window opened again while it runs shows its page. Resolves with whether it went through. */
  function during(title, note, work) {
    if (running) return void show(page);
    draw({ kind: "opening", title, note });
    return running = work().then(() => true, (error) => {
      if (!joining?.signal.aborted) fail(error);
      return false;
    }).finally(() => { running = joining = null; });
  }
  const button = (action, label) => ({ action: `private-${action}`, label });
  const retry = () => button("home", t("native.arbos.failure.retry")), off = () => button("off", t("native.arbos.private.turnOff.button")), leave = () => button("sign-out", t("native.arbos.signOut")), wipe = () => button("erase", t("native.arbos.private.erase.button"));
  function fail(error) {
    const [note, ...actions] = {
      off: [t("native.arbos.private.failure.notOffered"), retry()],
      refused: [(error?.cause ?? error)?.message, retry(), leave()],
      unproven: [t("native.arbos.private.failure.unproven"), retry(), off()],
      older: [t("native.arbos.private.failure.older"), retry(), button("older", t("native.arbos.private.failure.openOlder")), off()],
    }[connector.kindOf(error)] ?? [t("native.arbos.private.failure.other"), retry(), off()];
    draw({ kind: "failure", title: t("native.arbos.private.failure.title"), note, actions });
  }

  const choose = () => draw({ kind: "private", title: t("native.arbos.private.choose.title"), note: t("native.arbos.private.choose.note"),
    actions: [button("new", t("native.arbos.private.choose.create")), button("file", t("native.arbos.private.choose.file"))], below: [button("back", t("native.arbos.private.back"))] });

  /** Whether this computer last saw the offline space saved. A note that cannot be read stops the start itself (`connect`). */
  const wasOffline = () => { try { const [offline, web] = ["sealed", "open"].map((space) => connector.lastSaved(wallet.in(space)).read()); return offline > web; } catch { return false; } };
  /** What a page has while the computer is off. With `enough` credit it can be turned on. */
  const rest = (enough, ...more) => ({
    ...enough ? { actions: [button("start", t("native.arbos.private.off.start"))] } : {},
    more: { label: t("native.arbos.private.more"), actions: [...enough ? [{ ...button("start-offline", t("native.arbos.private.space.offline")), note: t(wasOffline() ? "native.arbos.private.space.before" : "native.arbos.private.space.offlineNote") }] : [], ...more, wipe(), leave()] } });
  function drawOff() {
    const { balance, price, deposit } = now, title = t("native.arbos.private.off.title");
    if (price === null) draw({ kind: "private", title, note: t("native.arbos.private.failure.notOffered"), ...rest(false), actions: [retry()] });
    else if (balance < price) void fund();
    else draw({ kind: "private", title, note: t("native.arbos.private.off.note", { balance: usd(balance), price: rate(price) }), ...rest(true, ...deposit ? [button("fund", t("native.arbos.private.fund.button"))] : []) });
  }
  /** Where to send TAO, and "Turn on" once there is enough. */
  function drawFund(copied = false) {
    const { balance, price, deposit } = now, enough = balance >= price;
    return draw({ kind: "fund", title: t("native.arbos.private.fund.title"), note: t("native.arbos.private.fund.note", { price: rate(price) }), back: enough ? button("home", t("native.arbos.private.back")) : null, still: true,
      copy: deposit && { ...button("copy", t(copied ? "native.arbos.private.fund.copied" : "native.arbos.private.fund.copy")), text: deposit, done: copied },
      status: balance > 0 ? t("native.arbos.private.fund.have", { balance: usd(balance) }) : t("native.arbos.private.fund.how"),
      actions: deposit ? [] : [retry()], fine: enough ? "" : t("native.arbos.private.fund.public"), ...rest(enough) });
  }
  async function fund() {
    drawFund();
    const mine = ++looks, here = () => mine === looks && page.kind === "fund";
    // Each look is a sign-in, so there is one every 15 seconds, and after an hour one every 5 minutes.
    for (let look = 0; here(); look++) {
      await sleep(look < 240 ? 15_000 : 5 * 60_000);
      const next = here() && await accounts.account(wallet).catch(() => null);
      if (!next || !here() || next.balance === now.balance && next.price === now.price) continue;
      now = next;
      if (now.price === null) drawOff(); else drawFund();
    }
  }
  async function copyDeposit() {
    copy(now.deposit);
    drawFund(true);
    const mine = page;
    await sleep(2_000);
    if (page === mine) drawFund();
  }

  /** What opening a box goes through. The chip and the program are proved in one answer (attest in server/private-box/connector.ts). */
  const steps = (proved) => {
    const checked = (...values) => proved ? values : [];
    return [
      { now: t("native.arbos.private.starting.computer"), done: t("native.arbos.private.starting.computerDone"), note: t("native.arbos.private.starting.computerNote") },
      { now: t("native.arbos.private.starting.chip"), done: t("native.arbos.private.starting.chipDone"), note: t("native.arbos.private.starting.chipNote"), proofs: checked([t("native.arbos.private.proof.signature"), proved?.signature], [t("native.arbos.private.proof.nonce"), proved?.nonce]) },
      { now: t("native.arbos.private.starting.program"), done: t("native.arbos.private.starting.programDone"), proofs: checked([t("native.arbos.private.proof.program"), proved?.program], [t("native.arbos.private.proof.firmware"), proved?.firmware], [t("native.arbos.private.proof.connection"), proved?.connection]) },
      { now: t("native.arbos.private.starting.files"), done: t("native.arbos.private.starting.filesDone"), note: t("native.arbos.private.starting.filesNote") },
      { now: t("native.arbos.private.starting.agent"), done: t("native.arbos.private.starting.agentDone") },
    ];
  };

  /** Opens the box. While that lasts, the person can turn it off. */
  async function join(options, space = "sealed") {
    joining = new AbortController();
    const mine = joining, below = [wanted ? button("off", t("native.arbos.private.starting.stop")) : off()], { title } = page;
    let at = 0, proved = null;
    const progress = () => draw({ kind: "opening", title, note: page.note, below, steps: { at, list: steps(proved) } });
    progress();
    const all = { port: port ?? PORT, signal: mine.signal, say() {}, ...options,
      // Only what the connector saw done is shown as done, and a box that it asks anew takes none of it back.
      passed(step, values) {
        if (mine.signal.aborted || PASSED[step] <= at) return;
        at = PASSED[step]; proved ??= values;
        progress();
      },
      // Security: this app's own question, which nothing in the box can draw or answer.
      asks: (site) => confirm(t("native.arbos.private.rent.title", { site }), t("native.arbos.private.rent.detail"), t("native.arbos.private.site.button"), { no: t("native.arbos.link.notNow"), safe: 1 }),
      // A computer that never saw this space saved cannot tell whether a newer save is missing. The person may.
      recalls: async (savedAt) => (await ask({ type: "question", message: t("native.arbos.private.newest.title", { time: new Date(savedAt).toLocaleString(undefined, { dateStyle: "long", timeStyle: "short" }) }),
        detail: t("native.arbos.private.newest.detail"), buttons: [t("native.arbos.private.newest.open"), t("native.arbos.private.newest.later")], defaultId: 0, cancelId: 1 })).response === 0,
      lost(error) {
      link?.close(); link = null;
      if (connector.kindOf(error) === "gone") void home(); else fail(error);
    } };
    const inside = wallet.in(space);
    link = await accounts.connect(inside, all).catch((error) => {
      if (error?.code === "EADDRINUSE" && port === null) return accounts.connect(inside, { ...all, port: 0 });
      throw error;
    });
    showBox(link);
  }
  async function start(space, acceptOlder = false) {
    wanted = space;
    const went = await during(t("native.arbos.private.starting.title"), "", () => {
      const work = join({ acceptOlder }, space), mine = joining;
      void sleep(SLOW_MS).then(() => { if (joining === mine && !mine.signal.aborted && !link) draw({ ...page, note: t("native.arbos.private.starting.slow") }); });
      return work;
    });
    // Another computer turned the other space on first.
    if (went && link && link.space !== space) await switchSpace();
  }
  async function home(acceptOlder = false) {
    if (link && !running) return void showBox(link);
    await during(t("native.arbos.private.opening"), "", async () => {
      try { await owner(); } catch {
        return void draw({ kind: "failure", title: t("native.arbos.private.failure.title"), note: t("native.arbos.private.failure.key"), actions: [retry(), leave()] });
      }
      now = await accounts.account(wallet);
      if (!now.on) return void drawOff();
      wanted = null;
      // Joining costs nothing new. One that went off meanwhile, or that nobody opened yet, waits for the person to choose its space.
      try { await join({ create: false, acceptOlder }); } catch (error) {
        if (connector.kindOf(error) !== "gone") throw error;
        drawOff();
      }
    });
  }
  const readKey = async () => connector.walletFromKeyfile(await store.read());
  const owner = async () => wallet ??= await readKey();

  const openOutside = (url) => confirm(t("native.arbos.private.outside.title", { site: new URL(url).host }), t("native.arbos.private.outside.detail", { url }), t("native.arbos.private.outside.button"), { safe: 1 });
  /** With `safe` 1 the no is the default. `grave` is for what cannot be taken back. */
  const confirm = async (message, detail, yes, { no = t("native.common.cancel"), safe = 0, grave = false } = {}) =>
    (await ask({ type: grave ? "warning" : "question", message, detail, buttons: [yes, no], defaultId: safe, cancelId: 1 })).response === 0;
  /** Asks, ends an opening under way, and does `work`, told whether there is no open box to save. Resolves with whether it went through. */
  async function closing({ title, detail, unopened, yes, ...how }, work) {
    const opening = joining, turningOff = t("native.arbos.private.turningOff");
    if (asking || stopping || running && !opening) return false;
    asking = true;
    try { if (!await confirm(title, opening ? unopened : detail, yes, how)) return false; } finally { asking = false; }
    opening?.abort();
    if (running) draw({ kind: "opening", title: turningOff });
    // From here on a quit waits. An opening takes a moment to end: a box it just asked for is there to be turned off then.
    stopping = (async () => {
      try { await running; return await during(turningOff, "", () => work(Boolean(opening) && !link)); } finally { stopping = null; }
    })();
    return stopping;
  }
  /** True once the box is off: saved, unless `force` or the person says that it need not be. */
  async function stop(force) {
    link?.close(); link = null;
    try { await accounts.turnOff(wallet, force); return true; } catch (error) {
      if (force) throw error;
      const rented = connector.kindOf(error) === "rented";
      const { response } = await ask({ type: "warning", message: t(rented ? "native.arbos.private.stillRented.title" : "native.arbos.private.notSaved.title"),
        detail: t(rented ? "native.arbos.private.stillRented.detail" : "native.arbos.private.notSaved.detail"),
        buttons: [t("native.common.cancel"), t("native.arbos.private.notSaved.button")], defaultId: 0, cancelId: 0 });
      if (response !== 1) return false;
      await accounts.turnOff(wallet, true);
      return true;
    }
  }
  async function turnOff() {
    const starting = joining && wanted;
    const went = await closing({ title: t(starting ? "native.arbos.private.starting.stopTitle" : "native.arbos.private.turnOff.title"), detail: t("native.arbos.private.turnOff.detail"),
      unopened: t("native.arbos.private.turnOff.unopened"), yes: t(starting ? "native.arbos.private.starting.stop" : "native.arbos.private.turnOff.button") }, stop);
    if (went) await home();
  }
  /** What the person is asked before the other space is turned on in place of this one. The box's page can ask for the one with the web, so Cancel is the default there. */
  const spaceQuestion = (space) => space === "open"
    ? { title: t("native.arbos.private.space.toOpen.title"), detail: `${t("native.arbos.private.space.toOpen.detail")}\n\n${t("native.arbos.private.space.seen")}`, yes: t("native.arbos.private.space.toOpen.button"), safe: 1 }
    : { title: t("native.arbos.private.space.toSealed.title"), detail: t("native.arbos.private.space.toSealed.detail"), yes: t("native.arbos.private.space.toSealed.button") };
  /** Saves this space and turns it off, then turns the other one on: each has a machine of its own. */
  async function switchSpace() {
    if (!link) return;
    const space = link.space === "open" ? "sealed" : "open";
    let off = false;
    if (!await closing(spaceQuestion(space), async (force) => { off = await stop(force); })) return;
    await (off ? start(space) : home());
  }
  /** Checks the box and the models it used, now, and shows what holds (arbos-jail/proof.mjs). Security: on a screen that
   * nothing in the box can draw. A box that does not hold is let go of, and `lost` shows why. */
  async function verified() {
    const mine = link;
    if (!mine || checking) return;
    checking = true;
    proofs.show({ proof: null });
    try {
      const proof = await mine.proof().catch(() => null);
      if (link !== mine) return proofs.close();
      if (!proof) { proofs.close(); return void await warn(t("native.arbos.private.verified.later")); }
      shown = { of: mine, proof, space: mine.space, blocked: proof.blocked, save: () => saveProof(JSON.stringify(proof.file)).catch(() => warn(t("native.arbos.private.verified.notSaved"))) };
      proofs.show(shown);
    } finally { checking = false; }
  }
  /** Closes a site to the agent, or opens it again, from the screen that `verified` shows. Security: the app in the jail can ask for
   * this too, so the person is asked before one is opened. */
  async function block(typed, on) {
    const mine = link, site = typeof typed === "string" ? connector.siteIn(typed) : null;
    if (!mine || mine.space !== "open" || shown?.of !== mine || asking) return;
    if (!site) return void await warn(t("native.arbos.private.block.notSite"));
    asking = true;
    try {
      if (!on && !await confirm(t("native.arbos.private.unblock.title", { site }), t("native.arbos.private.unblock.detail"), t("native.arbos.private.chats.unblock"), { safe: 1 })) return;
      const blocked = await mine.block(site, on);
      if (link === mine) proofs.show(shown = { ...shown, blocked });
    } catch { await warn(t("native.arbos.private.block.failed")); } finally { asking = false; }
  }
  /** Deletes what is saved, which only a box that is off no longer adds to. */
  async function erase() {
    if (running || asking) return;
    asking = true;
    try { if (!await confirm(t("native.arbos.private.erase.title"), t("native.arbos.private.erase.detail"), t("native.arbos.private.erase.button"), { safe: 1, grave: true })) return; } finally { asking = false; }
    if (!await during(t("native.arbos.private.erase.doing"), "", () => accounts.erase(wallet))) return;
    await ask({ type: "info", message: t("native.arbos.private.erase.done") });
    await home();
  }
  async function signOut() {
    let gone = false;
    const went = await closing({ title: t("native.arbos.private.signOut.title"), detail: t("native.arbos.private.signOut.detail"),
      unopened: t("native.arbos.private.signOut.unopened"), yes: t("native.arbos.signOut"), grave: true }, async (force) => {
      wallet ??= await readKey().catch(() => null);
      // Null when nothing could turn it off: the key cannot be read, or Arbos does not answer or refuses it.
      const stopped = wallet && await stop(force).catch(() => null);
      if (stopped === false || stopped === null && !await confirm(t("native.arbos.private.stillOn.title"), t("native.arbos.private.stillOn.detail"), t("native.arbos.private.stillOn.button"), { safe: 1, grave: true })) return;
      store.clear();
      wallet = null; now = null; gone = true;
      await left();
    });
    if (went && !gone) await home();
  }

  async function adopt(keyfile) {
    if (keyfile === null) return;
    let chosen;
    try { chosen = connector.walletFromKeyfile(keyfile); } catch { return void await warn(t("native.arbos.private.choose.notKey")); }
    if (!await store.write(keyfile).catch(() => false)) return void await warn(t("native.arbos.private.choose.noStore"));
    wallet = chosen;
    changed();
    await home();
  }
  /** A key made here is kept only once the person has a copy: nobody else could ever give it back to them. */
  async function create() {
    const keyfile = connector.keyfileOf(random(32));
    if (await saveKey(keyfile)) await adopt(keyfile);
  }
  const withFile = (work) => () => work().catch(() => warn(t("native.arbos.private.choose.badFile")));

  const taps = { choose, new: withFile(create), file: withFile(async () => adopt(await pickKey())), back: () => left(), home, start: () => start("open"), "start-offline": () => start("sealed"), older: () => wanted ? start(wanted, true) : home(true),
    fund, copy: copyDeposit, off: turnOff, erase, "sign-out": signOut };
  return {
    /** Whether this build can trust a private box at all. */
    offered: () => accounts !== null,
    signedIn: () => accounts !== null && store.exists(),
    home, turnOff, switchSpace, signOut, verified, block,
    /** The owner's key, for the app's own use. Throws for one that cannot be read now. */
    wallet: owner,
    /** A grant for a session of the app itself, named `device`. */
    enter: (from, device) => accounts.enter(from, device),
    /** Whether there is a box to check. */
    joined: () => link !== null,
    /** Whether to open an address that the box's page asked for. That page is the agent's to write, and an address can carry
     * what the agent knows. From the sealed space none opens, and the person can take a copy of it. */
    mayOpen: async (url) => {
      if (link?.space === "open") return openOutside(url);
      if (await confirm(t("native.arbos.private.sealedLink.title"), t("native.arbos.private.sealedLink.detail", { url }), t("native.arbos.private.sealedLink.button"), { safe: 1 })) copy(url);
      return false;
    },
    /** While a box is being turned off, what a quit has to wait for, or the box stays on and costs. Resolves with whether
     * it went through. */
    stopping: () => stopping,
    async tap(name) { if (accounts && Object.hasOwn(taps, name)) await taps[name](); },
    close() { link?.close(); link = null; },
  };
}
