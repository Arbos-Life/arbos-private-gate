// The encrypted chats of a private account (docs/arbos/PRIVATE-AGENTS.md), on a session of the app's own at the relay. The
// account's box is not in it. This holds the session and the keys' helper, and arbos-private-pages.mjs draws them: on a Mac
// this runs in the door (arbos-jail/door.mjs) and that in the jailed app, which is given rows to draw and asks for the rest.
import { randomBytes } from "node:crypto";
import { setTimeout as pause } from "node:timers/promises";

import { CHAT_ID, MATRIX_ID, RelayError } from "./arbos-chats-relay.mjs";
import { roomOf } from "./arbos-secure/rows.mjs";

const RETRY_MS = 60_000;

/** Why the chats do not open, when the app has words for it: `why` is a key of `REASONS`. */
class Closed extends Error { constructor(why) { super(why); this.why = why; } }
const REASONS = { computer: "native.arbos.chat.unavailable", encryption_unavailable: "native.arbos.private.chats.notYet",
  wallet_accounts_only: "native.arbos.private.chats.otherAccount", locked: "native.arbos.private.chats.locked" };

/** `account` is a second account of the relay's client, with a store of its own; `wallet` reads the owner's key, and `enter`
 * has it sign in. `keys` are the helper's: `ready()` whether they were ever made, `get()` the store's key or null, `start` and
 * `forget`. `notify` shows a system notification. `screen` is what draws them: `view` gets all but the messages each time it
 * changes, `rows` a chat's, for one whose rows it asked for, and `open` when the person asked for them from elsewhere. */
export function createPrivateChats({ screen, relay, account, wallet, enter, keys, t, copy, notify, random = randomBytes, sleep = pause }) {
  let looking = false, helper = null, starting = null, again = null, era = 0;
  /** What is shown: `ask` before the person's yes, `opening`, `failed` with `why`, or `chats`. */
  let step = "ask", why = null, address = null;
  let chats = [], rooms = new Map(), asked = 0;
  /** The people the person blocked. A direct chat with one is not listed, and says nothing of what they write. */
  let blocked = [];
  /** Set while the settings are on screen in place of the chat: `{ from, problem }`, `from` as `relay.messagesFrom` has it. */
  let settings = null;
  /** The newest message of each chat that this app has heard of, and the chats with one the person has not looked at. The
   * homeserver counts neither. Messages from before `since`, when the chats first opened, are not news. */
  let since = 0;
  const newest = new Map(), unread = new Set();
  /** The chat the person chose last, and those whose rows are drawn. */
  let chosen = null, choices = 0;
  const drawn = new Map(), found = new Map();
  /** The others in the open chat as the helper has them, `{ everyone, people: [{ user_id, code, state }] }`: `everyone` is
   * false while it may not know them all. Null until it has answered, and with a helper from before there were safety codes. */
  let safety = null, looks = 0;
  /** Set while the codes are on screen in place of the chat: `{ people, problem }`, with the codes as the homeserver has them now. */
  let comparing = null;
  const begun = () => account.signedIn() || keys.ready();

  /** A session for this app by the wallet's signature. Security: a new session is a new device, so the store of the one
   * before goes first. The name says which app and not whose computer, and its ending keeps two computers apart: the relay
   * signs out a device whose name another one takes. */
  async function signIn(owner, current) {
    await keys.forget(null);
    const key = await keys.get();
    if (!current()) return keys.forget(null);
    if (!key) throw new Closed("computer");
    const session = await relay.trade(await enter(owner, `Private chats ${random(2).toString("hex").toUpperCase()}`));
    if (!current()) return void await relay.signOut(session.accessToken).catch(() => {});
    await account.adopt(session);
  }
  /** The account's chat identity, made on its first computer and given back to every other by the wallet alone. Security:
   * never made over one that is there. */
  async function unlock(started, { address, chatKey }) {
    const credential_id = `wallet:${address}`;
    for (let left = 20; ; left--) {
      const state = await started.call("backup");
      let refused = null;
      if (state === "off") {
        try { return void await started.call("create_identity", { wrap_key: chatKey, credential_id }); } catch (error) {
          if (error.refusal !== "IdentityExists" && error.refusal !== "NoIdentity") throw error;
          refused = error;
        }
      }
      if (state === "on") {
        // Asking finishes storing a wrap that was cut off. Where there is none at all, the helper makes another way back; one that
        // could not be made now is made at the next start. Security: no answer is not the answer that there is none.
        const wraps = await started.call("recovery_wraps").catch(() => null);
        if (Array.isArray(wraps) && !wraps.length) await started.call("create_identity", { wrap_key: chatKey, credential_id }).catch(() => {});
        return;
      }
      const wraps = await started.call("recovery_wraps");
      const mine = Array.isArray(wraps) && wraps.find((wrap) => wrap?.credential_id === credential_id);
      if (typeof mine?.wrapped === "string") return void await started.call("recover_with_wrap", { credential_id, wrapped: mine.wrapped, wrap_key: chatKey });
      if (!refused || (!left && refused.refusal === "IdentityExists")) throw new Closed("locked");
      if (!left) throw refused;
      // A computer that was just started is still making the identity, and is refused until it has.
      await sleep(500);
    }
  }

  async function open(current) {
    const owner = await wallet();
    address = owner.address;
    if (!account.signedIn()) {
      const kept = await account.restore();
      if (kept === "unreadable") throw new Error("the session cannot be read");
      if (kept === "out") await signIn(owner, current);
    }
    if (!current()) return;
    if (!await account.ask(relay.useHomeserver)) throw new Closed("encryption_unavailable");
    const session = await account.ask(relay.matrix), key = await keys.get();
    if (!key) throw new Closed("computer");
    if (!current()) return;
    const started = await keys.start(session, key);
    try {
      // Also when the person has left meanwhile: an identity whose way back was never stored closes the account's chats for good.
      await unlock(started, owner);
      if (!current()) return void await started.stop();
    } catch (error) { await started.stop(); throw error; }
    helper = started;
    since ||= Date.now();
    started.onEvent((event) => { if (helper === started) hear(event); });
    void started.exited.then(() => { if (helper === started) { drop(); fail(new Error("the helper ended")); } });
    hear({ event: "rooms", snapshot: await started.call("snapshot") });
    [chats, blocked] = await Promise.all([account.ask(relay.encryptedChats), account.ask(relay.blocked)]);
  }
  /** Opens the chats, once at a time. */
  function start() {
    if (starting || helper) return;
    clearTimeout(again);
    const mine = era, current = () => mine === era;
    step = "opening"; draw();
    const run = starting = open(current).then(() => { if (current() && helper) { step = "chats"; draw(); } }, (error) => { if (current()) { drop(); fail(error); } })
      .finally(() => { if (starting === run) starting = null; });
  }
  function fail(error) {
    why = error instanceof Closed ? error.why : error instanceof RelayError && Object.hasOwn(REASONS, error.kind) ? error.kind : null;
    step = "failed"; draw();
    if (why) return;
    // One with no words of its own passes by itself, like a computer that is not online yet when the app starts.
    console.error("[private chats] did not open:", error instanceof RelayError ? error.kind : error.message);
    again = setTimeout(start, RETRY_MS).unref?.();
  }
  /** Everything of the helper goes with it. */
  function drop() {
    const old = helper;
    helper = null; chats = []; blocked = []; settings = null; rooms = new Map(); found.clear(); drawn.clear();
    leave();
    return old?.stop();
  }

  /** Who a direct chat is with. */
  const other = (chat) => (chat?.direct ? chat.people.find((one) => one.id !== account.userId()) : null);
  const silent = (id) => blocked.some((one) => one.id === other(chats.find((chat) => chat.id === id))?.id);
  function hear(event) {
    // The relay may have ended the session, and signing in again is the wallet's to do.
    if (event.event === "connection" && !event.connected) return void refresh();
    if (event.event !== "rooms" || !Array.isArray(event.snapshot?.people)) return;
    // Security: only what is encrypted is ever listed or opened, whatever the relay says of it.
    rooms = new Map(event.snapshot.people.filter((one) => one?.encrypted === true && CHAT_ID.test(one.chat_id) && MATRIX_ID.test(one.room_id))
      .map((one) => [one.chat_id, { room: one.room_id, at: Number(one.last_ts) || 0, mine: one.last_sender === `user:${account.userId()}` }]));
    let fresh = null;
    for (const [id, { at, mine }] of rooms) {
      if (at <= (newest.get(id) ?? since)) continue;
      newest.set(id, at);
      if (!mine && !silent(id)) { unread.add(id); fresh = id; }
    }
    if (fresh && !looking) notify(t("native.arbos.private.chats.message"), () => { choose(fresh); screen.open(); });
    if ([...rooms.keys()].some((id) => !chats.some((chat) => chat.id === id))) void refresh();
    read();
    draw();
    void look();
  }
  /** The chats' names, again. */
  async function refresh() {
    const mine = ++asked, from = helper;
    try {
      const named = await account.ask(relay.encryptedChats);
      if (mine === asked && helper === from) { chats = named; draw(); }
    } catch {
      if (helper && helper === from && !account.signedIn()) { await drop(); start(); }
    }
  }
  function read() { if (looking && rooms.has(chosen) && !comparing && !settings && unread.delete(chosen)) draw(); }

  function choose(id) {
    choices++;
    leave();
    chosen = id;
    draw();
    void look();
    read();
  }
  function leave() { looks++; safety = comparing = settings = null; }
  /** Asks where the person stands with the others in the open chat: by what the helper has, which is what it goes by when it
   * sends, or `fresh` from the homeserver, for codes that are compared. Those stay as they are while they are on screen. */
  async function look(fresh = false, problem = null) {
    if (comparing && !fresh) return;
    const mine = ++looks, room = rooms.get(chosen)?.room;
    if (!helper || !room) return;
    const now = await helper.call("safety_codes", { room_id: room, fresh }).catch(() => null);
    if (mine !== looks) return;
    if (comparing) comparing = { people: now?.people ?? null, problem: now ? problem : t("native.arbos.failure.relay") };
    if (now || !comparing) safety = now;
    draw();
  }
  /** The messages of a chat that the person was shown, drawn again each time they change. */
  function messages(id) {
    if (drawn.has(id)) return drawn.get(id);
    const room = chats.some((chat) => chat.id === id) && !silent(id) ? rooms.get(id)?.room : null;
    if (!helper || !room) throw new Error("not a chat");
    const made = roomOf(helper, room);
    drawn.set(id, made);
    made.listen((rows) => { if (drawn.get(id) === made) screen.rows(id, rows); });
    return made;
  }
  /** The chat as the list shows it. `who` is the others in it, a wallet by its whole address: its handle is eight letters
   * that anyone can make a wallet for. */
  const row = ({ id, direct, title, people }) => {
    const others = people.filter((one) => one.id !== account.userId());
    return { id, title: title || others.map((one) => one.name).join(", "), who: others.map((one) => one.address ?? one.handle).join(", "), unread: unread.has(id), ready: rooms.has(id), direct };
  };
  /** Someone in the open chat and their code. The name and the address are the relay's word, for this account's server alone. */
  function person({ user_id, code, state }) {
    const at = helper.userId.slice(helper.userId.indexOf(":"));
    const one = chats.find((chat) => chat.id === chosen)?.people.find(({ id }) => `@${id.toLowerCase()}${at}` === user_id);
    return { id: user_id, name: one?.name ?? user_id, who: one ? one.address ?? `@${one.handle}` : "", code, state };
  }
  function standing() {
    if (!safety || (safety.everyone && !safety.people.length)) return null;
    if (safety.people.some(({ state }) => state === "changed")) return "changed";
    return safety.everyone && safety.people.every(({ state }) => state === "checked") ? "checked" : "unchecked";
  }
  const view = () => ({ safety: standing(), comparing: comparing && { people: comparing.people?.map(person) ?? null, problem: comparing.problem }, settings: settings && { ...settings, blocked: blocked.map(({ id, name, handle, address }) => ({ id, name, who: address ?? `@${handle}` })) }, step, note: step === "failed" ? t(REASONS[why] ?? "native.arbos.failure.relay") : null, address, chosen,
    chats: chats.filter(({ id }) => !silent(id)).toSorted((a, b) => (rooms.get(b.id)?.at ?? 0) - (rooms.get(a.id)?.at ?? 0)).map(row) });
  function draw() { screen.view(view()); }

  /** What went wrong with a new chat. The relay names who cannot read one yet, and the person sees their names. */
  function refusal(error, people) {
    if (!(error instanceof RelayError)) return t("native.arbos.private.chats.notStarted");
    const behind = people.filter((one) => error.members.includes(one.id)).map((one) => one.name).join(", ");
    if (error.kind === "encryption_members_cannot_read") return behind ? t("native.arbos.private.chats.cannotRead", { people: behind }) : t("native.arbos.encrypt.cannotRead");
    if (error.kind === "encryption_unavailable") return t(REASONS[error.kind]);
    if (error.kind === "adds_first") return t("native.arbos.private.chats.addsFirst", { people: people.map((one) => one.name).join(", ") });
    if (error.kind === "encrypted_chat_full") return t("native.arbos.encrypt.full");
    if (error.status === 0 || error.status >= 500) return t("native.arbos.failure.relay");
    return t(error.status === 429 ? "native.arbos.private.chats.notStarted" : "native.arbos.private.chats.notAvailable");
  }

  /** Resolves with why `work` did not happen, or null. */
  async function change(work) {
    const from = helper;
    try { await work(); } catch (error) {
      if (!(error instanceof RelayError)) throw error;
      return t("native.arbos.private.chats.notChanged");
    }
    if (helper === from) draw();
    return null;
  }

  /** What the screen can ask. */
  const line = (value, max) => typeof value === "string" && value.trim() === value && value.length > 0 && value.length <= max && !/\p{Cc}/u.test(value);
  const asks = {
    begin() { if (step === "ask" || step === "failed") start(); },
    open(id) {
      if (id !== null && !chats.some((chat) => chat.id === id)) throw new Error("not a chat");
      choose(id);
    },
    async find(query) {
      if (!helper || !line(query, 100)) throw new Error("not a name");
      const people = (await account.ask((token) => relay.findPeople(token, query))).filter((one) => one.id !== account.userId());
      for (const one of people) found.set(one.id, one);
      return people;
    },
    /** Null when it was started, or why it was not. Security: only people the screen was given can be named. */
    async start(ids, title) {
      if (!helper || !Array.isArray(ids) || ids.length < 1 || ids.length > 199 || new Set(ids).size !== ids.length || !ids.every((id) => found.has(id))
        || !(ids.length === 1 ? title === null : line(title, 80))) throw new Error("not a chat");
      const people = ids.map((id) => found.get(id)), mine = ++choices, from = helper;
      let id;
      try { id = await account.ask((token) => relay.startChat(token, people, title)); } catch (error) { return refusal(error, people); }
      await refresh();
      if (mine === choices && helper === from) choose(id);
      return null;
    },
    /** Shows the codes in place of the open chat, or the chat again. */
    async compare(on) {
      if (typeof on !== "boolean" || !safety) throw new Error("no codes");
      comparing = on ? { people: null, problem: null } : null;
      draw();
      read();
      await look(on);
    },
    /** What the person says of the code of `id` on their screen: that it matches, or to go on without a check once it changed.
     * Security: only a code the screen was given, and the helper refuses it if it is not that person's any more. */
    async settle(id, code, matches) {
      const row = comparing?.people?.find((one) => one.user_id === id);
      if (!row?.code || row.code !== code || !(matches === true ? row.state !== "checked" : matches === false && row.state === "changed")) throw new Error("not a code");
      const mine = ++looks;
      try {
        const now = await helper.call(matches ? "safety_check" : "safety_withdraw", { room_id: rooms.get(chosen).room, user_id: id, code });
        if (mine !== looks) return;
        safety = { ...safety, people: comparing.people.map((one) => (one === row ? now : one)) };
        comparing = { people: safety.people, problem: null };
      } catch (error) {
        if (mine !== looks) return;
        if (error.refusal === "IdentityChanged") return look(true, t("native.arbos.private.chats.safetyMoved"));
        comparing = { ...comparing, problem: t("native.arbos.private.chats.safetyNotSaved") };
      }
      draw();
    },
    /** Shows the settings in place of the open chat, or the chat again. */
    async settings(on) {
      if (typeof on !== "boolean" || !helper) throw new Error("no settings");
      const mine = settings = on ? { from: null, problem: null } : null;
      if (on) comparing = null;
      draw();
      if (!on) return void look();
      const now = await Promise.all([account.ask(relay.messagesFrom), account.ask(relay.blocked)]).catch(() => null);
      if (settings !== mine) return;
      if (now) blocked = now[1];
      settings = { from: now?.[0] ?? null, problem: now ? null : t("native.arbos.failure.relay") };
      draw();
    },
    from: (from) => change(() => {
      if (!["anyone", "people_i_know"].includes(from) || !settings?.from) throw new Error("not a choice");
      return account.ask((token) => relay.setMessagesFrom(token, from)).then(() => { if (settings) settings = { ...settings, from }; });
    }),
    /** Blocks who the open chat is with. Security: the one on this screen, by its id, and nobody a page names. */
    block: (id) => change(async () => {
      const one = other(chats.find((chat) => chat.id === chosen));
      if (!one || chosen !== id) throw new Error("not a direct chat");
      await account.ask((token) => relay.block(token, one));
      blocked = [one, ...blocked];
      unread.delete(id);
      if (chosen === id) choose(null);
    }),
    unblock: (id) => change(async () => {
      if (!blocked.some((one) => one.id === id)) throw new Error("not blocked");
      await account.ask((token) => relay.unblock(token, id));
      blocked = blocked.filter((one) => one.id !== id);
    }),
    copy() { if (address) copy(address); },
    rows: async (id) => messages(id).rows(),
    older: async (id) => messages(id).older(),
    /** One that did not go may be a changed safety code's doing. */
    send: async (id, text, local) => messages(id).send(text, local).catch((error) => { void look(); throw error; }),
    /** Whether the person has the chats before them. */
    seen(on) { looking = on === true; read(); },
  };

  return {
    /** Security: on a Mac the jailed app asks, and it may be bad: one of these alone, with exactly its arguments. */
    async ask(name, ...given) {
      if (!Object.hasOwn(asks, name) || given.length !== asks[name].length) throw new Error("not something to ask");
      return asks[name](...given);
    },
    /** When the app starts: an account that has chats hears of new messages without its chats on screen. */
    resume() { if (begun()) start(); },
    /** The account leaves this computer: its chats go with it, here and at the relay. */
    async signOut() {
      era++;
      clearTimeout(again);
      const late = starting;
      starting = null;
      const stopped = drop();
      step = "ask"; why = null; address = null; chosen = null; since = 0; newest.clear(); unread.clear();
      draw();
      // Security: the store goes once no helper runs on it, one that was still starting included.
      await Promise.race([Promise.all([late, stopped]), new Promise((done) => setTimeout(done, 15_000).unref?.())]);
      await Promise.all([account.signOut(), keys.forget(null)]);
    },
    /** The app quits. */
    close() { era++; void drop(); },
  };
}
