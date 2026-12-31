// The relay as an account's encrypted chats ask it, and the signed-in account behind the asking. Only what both a browser and
// Node have: no Node module, no Electron.

export const CHAT_ID = /^[A-Za-z0-9_-]{1,64}$/;
export class RelayError extends Error {
  /** `status` 0: the relay was not reached or did not answer as a relay does. `members`: the ids of the people a refusal names. */
  constructor(status, kind, members = []) { super(`relay ${status} ${kind}`); this.status = status; this.kind = kind; this.members = members; }
}

export const text = (value, max) => typeof value === "string" && value.length > 0 && value.length <= max && !/\s/.test(value);
/** Security: what the relay answers is checked before it is kept or used; a field this app does not read is ignored,
 * since the relay may add one. */
function tokens(body, now) {
  const seconds = body?.expires_in;
  if (!text(body?.access_token, 4096) || !text(body?.refresh_token, 512) || !text(body?.device_id, 128) || !text(body?.user?.id, 128)
    || !Number.isInteger(seconds) || seconds < 1 || seconds > 366 * 86_400) throw new RelayError(0, "bad_answer");
  return { accessToken: body.access_token, refreshToken: body.refresh_token, expiresAt: now + seconds * 1000, deviceId: body.device_id, userId: body.user.id };
}

const RELAY_TIMEOUT_MS = 15_000;
const MAX_ANSWER = 64 * 1024;
export const MAX_CHAT = 4 * 1024 * 1024;

export const MATRIX_ID = /^[!@][\x21-\x7e]{1,254}$/;
/** A Bittensor address by its shape. Whether it is one, and whose, is the relay's to say. */
export const WALLET = /^[1-9A-HJ-NP-Za-km-z]{47,48}$/;
/** What a person or a chat is called, on one line, with nothing in it that turns the text around it. */
const named = (value, max) => typeof value === "string" ? value.replace(/[\p{Cc}\p{Bidi_Control}\p{Zl}\p{Zp}]/gu, " ").trim().slice(0, max) : "";
/** Someone the relay names: `{ id, name, handle, address }`, `address` only for one who signs in with a wallet alone. Null
 * for anyone without an id and a handle. */
function person(id, raw) {
  const handle = named(raw?.handle, 100);
  if (!text(id, 128) || !handle) return null;
  return { id, name: named(raw.name, 100) || handle, handle, address: WALLET.test(raw.address ?? "") ? raw.address : null };
}
/** `GET /me/matrix`, checked: what the helper is started with. */
function matrixSession(body, relay, proxied) {
  const { homeserver, user_id: userId, access_token: accessToken, device_id: deviceId, people_native: native, history_key: historyKey } = body ?? {};
  if ((!proxied && homeserver !== relay) || !MATRIX_ID.test(userId ?? "") || !userId.startsWith("@") || !text(accessToken, 4096) || !/^[A-Za-z0-9_-]{1,128}$/.test(deviceId ?? "")
    || typeof native !== "boolean" || (historyKey != null && !text(historyKey, 128))) throw new RelayError(0, "bad_answer");
  return { homeserver: relay, user_id: userId, access_token: accessToken, device_id: deviceId, people_native: native, history_key: historyKey ?? null };
}

/** The relay routes that encrypted chats need. The bearer goes in the header and nowhere else, and no redirect is followed.
 * `client` (`desktop/<version>`) goes on every call as `X-Arbos-Client`: what the relay counts a device as running.
 * `proxied`: `relay` is a page's own origin, which passes these routes on; the homeserver is then reached there too. */
export function createChatsRelay({ relay, client = null, proxied = false, fetchImpl = fetch, now = Date.now }) {
  async function call(method, route, { token, body, fetchWith = fetchImpl, max = MAX_ANSWER } = {}) {
    let response, answer;
    try {
      response = await fetchWith(`${relay}${route}`, {
        method, redirect: "error", signal: AbortSignal.timeout(RELAY_TIMEOUT_MS),
        headers: { accept: "application/json", ...(client ? { "x-arbos-client": client } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body ? { "content-type": "application/json" } : {}) },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
      const raw = await response.text();
      if (raw.length > max) throw new Error("too large");
      answer = raw ? JSON.parse(raw) : null;
    } catch {
      throw new RelayError(response?.status ?? 0, "unreachable");
    }
    if (!response.ok) throw new RelayError(response.status, typeof answer?.error?.type === "string" ? answer.error.type.slice(0, 64) : "error",
      Array.isArray(answer?.error?.members) ? answer.error.members.slice(0, 200).map((one) => one?.user_id).filter((id) => text(id, 128)) : []);
    return answer;
  }
  return {
    call,
    trade: async ({ code, verifier }) => tokens(await call("POST", "/auth/token", { body: { grant_code: code, code_verifier: verifier } }), now()),
    refresh: async (refreshToken) => tokens(await call("POST", "/auth/refresh", { body: { refresh_token: refreshToken } }), now()),
    signOut: (token) => call("POST", "/auth/logout", { token }),
    /** This device's Matrix session. Security: asked with the device's own token; the relay refuses a box. */
    matrix: async (token) => matrixSession(await call("GET", "/me/matrix", { token }), relay, proxied),
    /** A wallet's account moves its own people chats to the homeserver, where encrypted ones are. Resolves with whether it
     * can be in one now. */
    async useHomeserver(token) {
      const available = (await call("PUT", "/me/matrix/people", { token, body: { on: true } }))?.available;
      if (typeof available !== "boolean") throw new RelayError(0, "bad_answer");
      return available;
    },
    /** People on Arbos by name or handle, or the one whose wallet address `query` is. */
    async findPeople(token, query) {
      const people = (await call("GET", `/people/find?q=${encodeURIComponent(query)}`, { token }))?.people;
      if (!Array.isArray(people)) throw new RelayError(0, "bad_answer");
      const found = people.slice(0, 20).map((one) => person(one?.id, one)).filter(Boolean);
      // Security: an address names one person. Whatever else is answered to it is nobody the person asked for.
      return WALLET.test(query) ? found.filter((one) => one.address === query) : found;
    },
    /** Starts a chat with `people`, as `findPeople` named them: with one a DM, new or not, with more the group `title`. Always
     * end-to-end encrypted, or refused. Resolves with its id. */
    async startChat(token, people, title) {
      const names = people.map(({ address, handle }) => address ?? handle);
      const chat = await (names.length === 1 ? call("POST", "/chats/dm", { token, body: { handle: names[0], encrypted: true }, max: MAX_CHAT })
        : call("POST", "/chats", { token, body: { kind: "group", members: names, title, encrypted: true }, max: MAX_CHAT }));
      if (!CHAT_ID.test(chat?.id) || chat.encrypted !== true) throw new RelayError(0, "bad_answer");
      return chat.id;
    },
    /** Who may start a chat with the person, `anyone` or `people_i_know`, or null at a relay that cannot be told. */
    async messagesFrom(token) {
      const from = (await call("GET", "/me", { token }))?.privacy?.messages_from;
      return ["anyone", "people_i_know"].includes(from) ? from : null;
    },
    /** For groups too: being added to one is a chat that somebody else starts. */
    setMessagesFrom: (token, from) => call("PATCH", "/me", { token, body: { messages_from: from, group_add: from } }),
    /** The people the person blocked, newest first. */
    async blocked(token) {
      const people = await call("GET", "/blocks", { token });
      if (!Array.isArray(people)) throw new RelayError(0, "bad_answer");
      return people.map((one) => person(one?.id, one)).filter(Boolean);
    },
    block: (token, { address, handle }) => call("POST", "/blocks", { token, body: { handle: address ?? handle } }),
    unblock: (token, id) => call("DELETE", `/blocks/${encodeURIComponent(id)}`, { token }),
    /** The person's encrypted chats, newest first: `{ id, direct, title, people }`, the person among them. */
    async encryptedChats(token) {
      const chats = await call("GET", "/chats", { token, max: MAX_CHAT });
      if (!Array.isArray(chats)) throw new RelayError(0, "bad_answer");
      return chats.filter((chat) => chat?.encrypted === true && CHAT_ID.test(chat.id) && typeof chat.title === "string")
        .map((chat) => ({ id: chat.id, direct: chat.kind === "dm", title: named(chat.title, 200), people: Array.isArray(chat.members) ? chat.members.slice(0, 200).map((one) => person(one?.user_id, one)).filter(Boolean) : [] }));
    },
  };
}

/** The signed-in account: an access token good for the next call, kept fresh with the refresh token, which is rotated
 * by every use and written back before the new access token is handed out. */
export function createAccount({ store, relay, now = Date.now }) {
  let session = null, access = null, refreshing = null;
  const keep = async (fresh) => {
    session = { refreshToken: fresh.refreshToken, deviceId: fresh.deviceId, userId: fresh.userId };
    access = { token: fresh.accessToken, until: fresh.expiresAt };
    await store.write(session);
  };
  const forget = () => { session = null; access = null; store.clear(); };
  return {
    signedIn: () => session !== null,
    userId: () => session?.userId ?? null,
    /** "in" with a kept session, "out" with none, "unreadable" when the credential store has one it cannot give. */
    async restore() {
      const read = await store.read();
      if (read.status === "ok") session = read.session;
      return read.status === "ok" ? "in" : read.status === "empty" ? "out" : "unreadable";
    },
    adopt: keep,
    /** A token for the relay. Throws RelayError: 401 means the session is over (and is forgotten); anything else, try later. */
    async token() {
      if (!session) throw new RelayError(401, "signed_out");
      if (access && now() < access.until - 60_000) return access.token;
      refreshing ??= relay.refresh(session.refreshToken).then(keep).finally(() => { refreshing = null; });
      try { await refreshing; } catch (error) {
        // Security: a refresh the relay refuses ends the session here too; a relay that could not be asked does not.
        if (error instanceof RelayError && (error.status === 401 || error.status === 400)) forget();
        throw error;
      }
      return access.token;
    },
    /** Ask the relay as this device. A 401 may be about the token alone, which is then replaced once and the question asked
     * again; the session is over only when the relay refuses the refresh too (`token`). */
    async ask(request) {
      const token = await this.token();
      try { return await request(token); } catch (error) {
        if (!(error instanceof RelayError) || error.status !== 401) throw error;
        if (access?.token === token) access = null;
      }
      return request(await this.token());
    },
    /** Ends the session at the relay when it can be reached, and here either way. */
    async signOut() {
      const token = await this.token().catch(() => null);
      forget();
      if (token) await relay.signOut(token).catch(() => {});
    },
  };
}
