// The agent's one way out of the private box (docs/arbos/PRIVATE-AGENTS.md, "The door"). The agent's container has no
// network but the gate, so whatever leaves the box leaves here, by these rules.
//
//  - In the sealed space nothing leaves.
//  - In the open one, which the owner's wallet signs for, the agent uses the internet as any computer does. The door does not keep it
//    from sending what it knows. It writes down each address, and how much was sent, where the agent cannot change it.
//  - A site that the owner blocked is closed, with every name under it.
//  - Renting machines at Lium or Targon spends the owner's money, so it asks them, and signs in there with their wallet.
//  - Never Arbos, and never what stands next to this machine.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { lookup as systemLookup, type LookupAddress } from "node:dns";
import { Agent as HttpAgent, createServer, request as httpRequest, type ClientRequest, type IncomingHttpHeaders, type IncomingMessage, type OutgoingHttpHeaders, type Server, type ServerResponse } from "node:http";
import { Agent as HttpsAgent, createServer as createTlsServer, request as httpsRequest } from "node:https";
import { BlockList, connect, isIP, type LookupFunction } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Duplex } from "node:stream";

import { LIUM, OFFERS, TARGON } from "./rentals.ts";

const MAX_LOG = 1_000;
/** Searches a day: each costs the owner. */
const DAY_SEARCHES = 500, DAY_MS = 86_400_000;
/** What may wait at once for the owner. */
const MAX_WAITING = 200;
/** Requests in one connection, and sites the record counts apart. */
const MAX_IN_ONE = 100, MAX_COUNTED = 2_000;
/** Sign-ins a day. */
const DAY_SIGN_INS = 200;
const ASK_WAIT_MS = 100_000;
/** Headers about one connection, which are not for the next, or about a way around the door. */
const HOP = new Set(["alt-svc", "connection", "expect", "host", "keep-alive", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]);
const without = (headers: IncomingHttpHeaders): OutgoingHttpHeaders => Object.fromEntries(Object.entries(headers).filter(([name, value]) => value !== undefined && !HOP.has(name)));

const NAME = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

const inside = new BlockList();
for (const [net, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3]] as const) inside.addSubnet(net, bits);
const outside6 = new BlockList(), inside6 = new BlockList();
outside6.addSubnet("2000::", 3, "ipv6");
// Teredo and other special uses, documentation, and 6to4, which carries an IPv4 address of any kind.
for (const [net, bits] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]] as const) inside6.addSubnet(net, bits, "ipv6");
/** Security: the gate stands next to the machine's own services, which an address from outside must never name. */
export const isPublic = (address: string): boolean => isIP(address) === 4 ? !inside.check(address) : isIP(address) === 6 && outside6.check(address, "ipv6") && !inside6.check(address, "ipv6");

export type Resolve = (host: string, done: (error: Error | null, addresses: LookupAddress[]) => void) => void;
const resolveName: Resolve = (host, done) => systemLookup(host, { all: true }, done);

/** Certificates by which the agent's programs accept the door in a site's place, so that it can see what they send. The
 * key stays in this container and is made at each start. The door checks each site's own certificate itself. */
function certificates() {
  const folder = mkdtempSync(join(tmpdir(), "door-")), at = (name: string) => join(folder, name);
  const openssl = (args: string[]) => execFileSync("openssl", args, { windowsHide: true, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  for (const name of ["ca", "site"]) writeFileSync(at(`${name}.key`), openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout"]), { mode: 0o600 });
  const make = (name: string, extensions: string[], signedBy: string[]) => {
    writeFileSync(at("make.cnf"), `[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=${name === "ca" ? "The door of this box" : "door"}\n[ext]\n${extensions.join("\n")}\n`);
    return openssl(["req", "-x509", "-new", "-sha256", "-days", "390", "-config", at("make.cnf"), "-key", at(`${name}.key`), ...signedBy]);
  };
  const ca = make("ca", ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign", "subjectKeyIdentifier=hash"], []);
  writeFileSync(at("ca.crt"), ca);
  const key = readFileSync(at("site.key"), "utf8");
  return { ca, key, forHost: (host: string) => make("site", ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature", "extendedKeyUsage=serverAuth", "subjectKeyIdentifier=hash",
    "authorityKeyIdentifier=keyid", `subjectAltName=${isIP(host) ? "IP" : "DNS"}:${host}`], ["-CA", at("ca.crt"), "-CAkey", at("ca.key")]) };
}

/** How long the address and headers of a request are: they can carry words as well as its body can. */
const weight = (req: IncomingMessage) => [req.url ?? "", ...req.rawHeaders].reduce((sum, part) => sum + Buffer.byteLength(part), 0);
/** An address as it is written down: without a name or password in it. */
const plainUrl = (url: URL) => `${url.protocol}//${url.host}${url.pathname}${url.search}`;

/** A host as addresses spell it: IPv6 has many spellings, and the owner blocks one. */
const hostOf = (name: string) => { const bare = name.toLowerCase().replace(/^\[|\]$/g, ""); return isIP(bare) === 6 ? new URL(`http://[${bare}]`).hostname.slice(1, -1) : bare; };

export interface Found { title: string; url: string; text: string; published?: string }
/** Searches in the record. No site can have this name. */
export const SEARCH = "web search";

export interface DoorOptions {
  /** Names that stay closed: Arbos' own. */
  never: string[];
  /** Searches the web for these words. */
  find: (words: string) => Promise<Found[]>;
  /** What the gate serves the agent with. */
  gate?: () => Server;
  now?: () => number;
  resolve?: Resolve;
  /** For tests, whose sites are on this computer: which addresses count as outside, where a port is, and who signs. */
  reachable?: (address: string) => boolean;
  portOf?: (port: number) => number;
  upstreamCa?: string;
}
/** `opened` counts what asks for an address (GET), and `sent` what hands something over. An address can say something too. */
export interface Total { site: string; opened: number; sent: number; bytes: number }
export interface Left { at: number; how: "opened" | "sent" | "refused"; what: string; bytes: number }

/** Ends a connection after its share of requests: Node answers what comes after the last one too, and keeps each answer in line. */
export const bounded = (server: ReturnType<typeof createServer>) => { server.maxRequestsPerSocket = MAX_IN_ONE; server.on("dropRequest", (_req, socket) => socket.destroy()); };

/** The gate's own address (deploy/arbos-private/release.ts). An engine in the agent's sandbox has the door as its only way
 * out, so its model calls come through here, as a tunnel or as a request. Nothing leaves the box by it, and the gate asks
 * for the box's token. */
const GATE = "gate:7700";
/** What the agent reads in a sealed space, whatever it asks for. */
const SEALED = "The owner works offline here, and nothing leaves for the web. They can go back online in the settings, and give this task to an agent there.";
const BLOCKED = "The owner blocked this site. Only they can unblock it, under Verified private in the app.";
const NEVER = "A private box does not reach this address.";

export function createDoor(options: DoorOptions) {
  const now = options.now ?? Date.now, resolve = options.resolve ?? resolveName, reachable = options.reachable ?? isPublic, portOf = options.portOf ?? ((port: number) => port);
  const made = certificates();
  /** The sites the owner blocked, each with every name under it. */
  let blocked = new Set<string>();
  /** Where the owner lets their agent rent machines, and where they said no today. */
  const renting = new Set<string>(), denied = new Map<string, number>();
  /** What is under way to each host, to end when the owner blocks it. */
  const live = new Map<Duplex | ClientRequest, string>();
  const hold = (host: string, stream: Duplex | ClientRequest) => { live.set(stream, host); stream.once("close", () => live.delete(stream)); };
  /** Apart, so that no number of refusals pushes out what was read and sent. */
  const passed: Left[] = [], refused: Left[] = [];
  /** How much went to each site in all, which nothing pushes out. */
  const totals = new Map<string, Total>();
  const count = (site: string) => {
    const name = totals.has(site) || totals.size < MAX_COUNTED ? site : "other sites", total = totals.get(name) ?? { site: name, opened: 0, sent: 0, bytes: 0 };
    totals.set(name, total);
    return total;
  };
  let counted = new Map<string, number>(), countedSince = now();
  /** Where the owner is asked about renting now, and who waits for each. */
  const asked = new Map<string, { signAt: number; done: Promise<boolean | string>; answer: (yes: boolean | string) => void }>();
  let changed = Promise.withResolvers<void>();
  /** Until the owner's wallet says that this is their open space. */
  let sealed = true;

  const under = (host: string, site: string) => host === site || host.endsWith(`.${site}`);
  /** Why a host is closed, or null. */
  const shut = (host: string) => sealed ? SEALED : !(NAME.test(host) || isIP(host) && reachable(host)) || options.never.some((site) => under(host, site)) ? NEVER : [...blocked].some((site) => under(host, site)) ? BLOCKED : null;
  const note = (how: Left["how"], what: string, bytes = 0, site?: string) => {
    if (site && how !== "refused") { const total = count(site); total[how]++; total.bytes += bytes; }
    const line: Left = { at: now(), how, what: what.slice(0, 500), bytes }, list = how === "refused" ? refused : passed;
    if (list.push(line) > MAX_LOG) list.shift();
    return line;
  };
  /** Counts one more under a name, unless it had its share today. */
  const within = (name: string, most: number) => {
    if (now() - countedSince > DAY_MS) { counted = new Map(); countedSince = now(); }
    const had = counted.get(name) ?? 0;
    if (had >= most) return false;
    counted.set(name, had + 1);
    return true;
  };

  const lookup: LookupFunction = (host, wanted, done) => resolve(host, (error, addresses) => {
    const good = error ? [] : addresses.filter(({ address }) => reachable(address));
    if (!good.length) return done(Object.assign(error ?? new Error("This name is not on the public internet."), { code: "ENOTFOUND" }), "", 0);
    if (wanted.all) done(null, good); else done(null, good[0]!.address, good[0]!.family);
  });
  const agents = { http: new HttpAgent({ keepAlive: true, maxSockets: 32 }), https: new HttpsAgent({ keepAlive: true, maxSockets: 32 }) };
  const send = (url: URL, method: string, headers: OutgoingHttpHeaders) => {
    const tls = url.protocol === "https:", host = url.hostname.replace(/^\[|\]$/g, "");
    if (isIP(host) && !reachable(host)) throw new Error("not public");
    return (tls ? httpsRequest : httpRequest)({ host, port: portOf(Number(url.port) || (tls ? 443 : 80)), method, path: url.pathname + url.search, headers: { ...headers, host: url.host }, lookup, timeout: 120_000,
      agent: tls ? agents.https : agents.http, ...(tls ? { servername: isIP(host) ? "" : host, ...(options.upstreamCa ? { ca: options.upstreamCa } : {}) } : {}) });
  };

  const say = (res: ServerResponse, status: number, body: unknown) => {
    if (res.headersSent) return void res.destroy();
    res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "x-arbos-door": status === 403 ? "closed" : "ok" });
    res.end(`${JSON.stringify(body)}\n`);
  };
  /** Says why a host is closed: to a program in words, and as a page to a browser, where the owner may be the one who looks. */
  const closed = (res: ServerResponse, host: string, why: string) => {
    if (!res.req.headers.accept?.includes("text/html")) return say(res, 403, { error: "closed", site: host, message: why });
    const text = (words: string) => words.replace(/[&<>"]/g, (sign) => `&#${sign.charCodeAt(0)};`);
    res.writeHead(403, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-arbos-door": "closed" });
    res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${text(host)} is closed</title><style>body{font:16px/1.5 system-ui;max-width:32em;margin:15vh auto;padding:0 1.5em}</style><h1>${text(host)} is closed</h1><p>${text(why)}</p>\n`);
  };

  /** One request to one site, its address already known from the connection and not from anything the request says. */
  const pass = (origin: string) => async (req: IncomingMessage, res: ServerResponse) => {
    if (!(req.url ?? "").startsWith("/") || !URL.canParse(origin + req.url)) return say(res, 400, { error: "bad_request" });
    const url = new URL(origin + req.url), host = hostOf(url.hostname), method = req.method ?? "GET", what = `${method} ${plainUrl(url)}`, why = shut(host);
    if (why) { note("refused", what); req.resume(); return closed(res, host, why); }
    const line = note(method === "GET" || method === "HEAD" ? "opened" : "sent", what, weight(req), url.host), total = count(url.host);
    const upstream = send(url, method, { ...without(req.headers), ...(req.headers["transfer-encoding"] ? { "transfer-encoding": "chunked" } : {}) });
    hold(host, upstream);
    upstream.once("response", (from) => {
      from.once("error", () => res.destroy());
      // A site can send a status or header that Node reads and will not write.
      try { res.writeHead(from.statusCode ?? 502, without(from.headers)); } catch { from.resume(); return say(res, 502, { error: "unreadable" }); }
      from.pipe(res);
    });
    upstream.once("timeout", () => upstream.destroy(new Error("timeout")));
    upstream.on("error", (error: NodeJS.ErrnoException) => { if (res.headersSent) res.destroy(); else say(res, 502, { error: "unreachable", message: error.code ?? "The site did not answer." }); });
    upstream.once("close", () => { if (!res.headersSent) say(res, 502, { error: "unreachable", message: "The site did not answer." }); });
    res.once("close", () => { if (!res.writableFinished) upstream.destroy(); });
    req.on("data", (part: Buffer) => { line.bytes += part.length; total.bytes += part.length; }).pipe(upstream);
  };
  const upgrade = (origin: string) => (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    socket.on("error", () => socket.destroy());
    const refuse = (status: string) => { socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`, () => socket.destroy()); };
    if (!(req.url ?? "").startsWith("/") || !URL.canParse(origin + req.url)) return refuse("400 Bad Request");
    const url = new URL(origin + req.url), host = hostOf(url.hostname), open = !shut(host);
    const line = note(open ? "sent" : "refused", `socket ${plainUrl(url)}`, weight(req), url.host);
    if (!open) return refuse("403 Forbidden");
    let upstream: ReturnType<typeof send>;
    try { upstream = send(url, "GET", { ...without(req.headers), connection: "Upgrade", upgrade: req.headers.upgrade }); } catch { return refuse("502 Bad Gateway"); }
    hold(host, upstream);
    upstream.once("response", (from) => { from.resume(); refuse("502 Bad Gateway"); });
    const failed = () => refuse("502 Bad Gateway");
    upstream.on("error", failed);
    upstream.once("upgrade", (from, peer, peerHead) => {
      upstream.off("error", failed).on("error", () => {});
      socket.write(`HTTP/1.1 101 Switching Protocols\r\n${from.rawHeaders.flatMap((name, i) => i % 2 ? [] : [`${name}: ${from.rawHeaders[i + 1]}`]).join("\r\n")}\r\n\r\n`);
      if (peerHead.length) socket.write(peerHead);
      hold(host, peer);
      join2(socket, peer, head, line, url.host);
    });
    upstream.end();
  };
  /** Joins the agent's end to the site's, and writes down how much the agent sends. `head` is what it sent already. */
  const join2 = (agent: Duplex, peer: Duplex, head: Buffer, line: Left, site: string) => {
    const total = count(site);
    for (const [one, other] of [[agent, peer], [peer, agent]] as const) { one.on("error", () => other.destroy()); one.once("close", () => other.destroy()); }
    if (head.length) agent.unshift(head);
    agent.on("data", (part: Buffer) => { line.bytes += part.length; total.bytes += part.length; }).pipe(peer).pipe(agent);
  };

  const guarded = (handler: (req: IncomingMessage, res: ServerResponse) => Promise<unknown>) => (req: IncomingMessage, res: ServerResponse) => { handler(req, res).catch(() => say(res, 502, { error: "failed" })); };
  /** One server a site, so that a request in a connection to one can never name another. */
  const sites = new Map<string, ReturnType<typeof createServer>>();
  const siteServer = (host: string, port: 80 | 443) => {
    const origin = `${port === 443 ? "https" : "http"}://${isIP(host) === 6 ? `[${host}]` : host}`, kept = sites.get(origin);
    if (kept) return kept;
    const handler = guarded(pass(origin));
    const server = port === 443 ? createTlsServer({ key: made.key, cert: made.forHost(host) + made.ca, ALPNProtocols: ["http/1.1"] }, handler) : createServer(handler);
    bounded(server);
    server.on("upgrade", upgrade(origin));
    server.on("clientError", (_error, socket) => socket.destroy());
    if (sites.size >= 500) sites.delete(sites.keys().next().value!);
    sites.set(origin, server);
    return server;
  };

  let asking = 0;
  /** Asks the owner about renting machines at a site, which also signs in there as of `signAt`. Security: this is not for whatever
   * runs in the agent's container. With a signature it could rent without the owner's tap, so only the gate asks it, for a
   * caller with the token that the agent's shell never sees. */
  const ask = async (site: string, signAt: number): Promise<{ status: number; body: unknown }> => {
    if (sealed) return { status: 403, body: { allowed: false, message: SEALED } };
    if (!Number.isSafeInteger(signAt) || !Object.hasOwn(OFFERS, site)) return { status: 400, body: { error: "bad_site", message: `Machines are rented at ${LIUM} and ${TARGON}.` } };
    if (shut(site)) return { status: 403, body: { allowed: false, site, message: BLOCKED } };
    const saidNo = "The owner said no to this site today.";
    for (const [old, at] of denied) if (now() - at > DAY_MS) denied.delete(old);
    if (denied.has(site)) return { status: 403, body: { allowed: false, site, message: saidNo } };
    let one = asked.get(site);
    if (!one) {
      if (!within("sign-ins", DAY_SIGN_INS)) return { status: 429, body: { error: "busy", message: "This box signed in often enough today." } };
      const { promise, resolve: answer } = Promise.withResolvers<boolean | string>();
      asked.set(site, one = { signAt, done: promise, answer });
      changed.resolve(); changed = Promise.withResolvers();
    }
    if (asking >= MAX_WAITING) return { status: 429, body: { error: "busy", message: "Too many questions at once." } };
    asking++;
    const yes = await Promise.race([one.done, new Promise<null>((late) => setTimeout(() => late(null), ASK_WAIT_MS).unref())]).finally(() => { asking--; });
    return yes === null ? { status: 202, body: { asked: true, site, message: "The owner has not answered yet. Go on without it, and ask again later." } }
      : { status: yes ? 200 : 403, body: { allowed: Boolean(yes), site, ...(typeof yes === "string" ? { at: one.signAt, signature: yes } : {}), ...(yes ? {} : { message: saidNo }) } };
  };

  /** Arbos and the search company read the words. */
  const search = async (query: string): Promise<{ status: number; body: unknown }> => {
    if (sealed) return { status: 403, body: { message: SEALED } };
    const q = query.replace(/[\s\p{C}]+/gu, " ").trim().slice(0, 300);
    if (!q) return { status: 200, body: { results: [] } };
    if (!within("searches", DAY_SEARCHES)) return { status: 429, body: { error: "busy", message: "This box searched often enough today. Try again tomorrow." } };
    note("sent", `${SEARCH}: ${q}`, Buffer.byteLength(q), SEARCH);
    try { return { status: 200, body: { results: await options.find(q) } }; } catch (error) { return { status: 502, body: { error: "no_search", message: (error as Error).message } }; }
  };

  /** What the agent's container talks to: a proxy for the web, and `http://door` for a search and for whether a site is open. */
  const server = createServer(guarded(async (req, res) => {
    const url = URL.canParse(req.url ?? "") ? new URL(req.url!) : URL.canParse(req.url ?? "", "http://door") ? new URL(req.url!, "http://door") : null;
    if (!url || url.protocol !== "http:") return say(res, 400, { error: "bad_request" });
    if (url.hostname === "door") {
      req.resume();
      if (req.method === "GET" && url.pathname === "/search") {
        const { status, body } = await search(url.searchParams.get("q") ?? "");
        return say(res, status, body);
      }
      if (req.method === "GET" && url.pathname === "/open") {
        const why = shut(hostOf(url.searchParams.get("host") ?? ""));
        return say(res, why ? 403 : 200, { open: !why, ...(why ? { message: why } : {}) });
      }
      return say(res, 404, { error: "not_found" });
    }
    if (options.gate && url.host === GATE) { req.url = url.pathname + url.search; return void options.gate().emit("request", req, res); }
    req.url = url.pathname + url.search;
    return pass(url.origin)(req, res);
  }));
  server.maxConnections = 500;
  bounded(server);
  server.on("connect", (req, socket: Duplex, head: Buffer) => {
    socket.on("error", () => socket.destroy());
    const handTo = (site: Server) => {
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) socket.unshift(head);
      site.emit("connection", socket);
    };
    if (options.gate && req.url === GATE) return handTo(options.gate());
    const refuse = (status: string) => { socket.end(`HTTP/1.1 ${status}\r\nX-Arbos-Door: closed\r\nConnection: close\r\n\r\n`, () => socket.destroy()); };
    const [, name = "", digits = ""] = /^(\[[0-9a-fA-F:.]+\]|[^:]+):(\d{1,5})$/.exec(req.url ?? "") ?? [], host = hostOf(name.replace(/\.$/, "")), port = Number(digits);
    if (!(NAME.test(host) || isIP(host)) || port < 1 || port > 65_535) return refuse("400 Bad Request");
    // A closed site of the web is let in here, so that its page can say why.
    if (!sealed && (port === 443 || port === 80)) {
      let site: Server;
      try { site = siteServer(host, port); } catch { return refuse("502 Bad Gateway"); }
      return handTo(site);
    }
    if (shut(host)) { note("refused", `${host}:${port}`); return refuse("403 Forbidden"); }
    // Anything but the web, such as SSH, cannot be read here: the record has where it went.
    const line = note("sent", `${host}:${port}`, 0, `${host}:${port}`);
    const peer = connect({ host, port: portOf(port), lookup, timeout: 20_000 }), early = () => peer.destroy(new Error("not connected")), failed = () => refuse("502 Bad Gateway");
    hold(host, peer);
    socket.once("close", early);
    peer.once("timeout", early).once("error", failed).once("connect", () => {
      peer.setTimeout(0).off("timeout", early).off("error", failed);
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      join2(socket, peer, head, line, `${host}:${port}`);
    });
  });

  return {
    server, ca: made.ca, ask,
    /** For a box that its owner opened as their open space. Until the box restarts there is no way back. */
    open() { sealed = false; },
    /** The owner's side. Only the gate calls these, for a session the owner's wallet opened. */
    owner: {
      /** `signature` is the wallet's. Without one, a yes still stands, and the next question gets one. */
      answer(site: string, yes: boolean, signature?: string) {
        const one = asked.get(site);
        if (!one) return false;
        if (yes) renting.add(site); else denied.set(site, now());
        asked.delete(site);
        one.answer(yes && signature ? signature : yes);
        return true;
      },
      /** `agreed` when the owner already said yes, so that the wallet signs without another question. */
      state: () => ({ blocked: [...blocked], renting: [...renting], rents: [...asked].map(([site, { signAt }]) => ({ site, at: signAt, agreed: renting.has(site) })) }),
      /** Closes these sites and no others, and ends what is under way to them. */
      block(sites: string[]) {
        blocked = new Set(sites.map(hostOf).filter((site) => NAME.test(site) || isIP(site)));
        for (const [stream, host] of live) if (shut(host)) stream.destroy(new Error("blocked"));
      },
      /** Resolves when there is a new question. */
      changed: () => changed.promise,
      totals: () => [...totals.values()],
      left: () => [...passed, ...refused].sort((a, b) => a.at - b.at),
    },
  };
}
export type Door = ReturnType<typeof createDoor>;
