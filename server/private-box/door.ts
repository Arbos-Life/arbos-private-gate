// The agent's one way out of the private box (docs/arbos/PRIVATE-AGENTS.md, "The door"). The agent's container has no
// network but the gate, so its program, which is not public, needs no trust to keep a secret: whatever it does, what
// leaves the box leaves here, by these rules.
//
//  - Reading is free where the request can say nothing. The door opens a link only if it came from outside: a search
//    result, or a link on a page that was itself opened that way. The agent did not write such a link, so it can hide
//    nothing in it. The door sends the same few headers each time, and no cookie, body or key.
//  - A few large public sites can be read at the addresses READABLE lists. They learn what they are asked, Arbos does not. What
//    they answer opens no link, because an answer can repeat the question.
//  - A search asks the owner once, because Arbos and the search company read its words.
//  - Everything else, which is anything that sends, asks the owner once a site. A yes lasts while the box is on, a no for a day.
//  - A yes to renting machines at Lium or Targon also signs in there with the owner's wallet, and covers the machines rented there.
//  - Never Arbos.
//
// What is left is which addresses are opened, and when. That is slow, it is capped, and the owner can read all of it.
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createReadStream, createWriteStream, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { lookup as systemLookup, type LookupAddress } from "node:dns";
import { Agent as HttpAgent, createServer, request as httpRequest, type IncomingHttpHeaders, type IncomingMessage, type OutgoingHttpHeaders, type Server, type ServerResponse } from "node:http";
import { Agent as HttpsAgent, createServer as createTlsServer, request as httpsRequest } from "node:https";
import { BlockList, connect, isIP, type LookupFunction } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Duplex } from "node:stream";
import { pipeline } from "node:stream/promises";

import { LIUM, machineOf, OFFERS, TARGON, tellsOfMachine } from "./rentals.ts";

/** Sites that may be read without a link, and at which addresses. Each is run by someone other than Arbos and changes nothing
 * on a GET. Security: none of these addresses makes the site fetch another one, which is why each is spelled out: Wikipedia cites any link it is given, for one, and its special pages all have a colon. Go's proxy asks
 * the server a module names. Some of them publish how often a page was read or a file downloaded, and anyone can read that. */
const PLAIN = /^\/[^?]*$/;
const READABLE = new Map<string, RegExp>([
  ["en.wikipedia.org", /^\/wiki\/(?!.*%3a)[^?:]+$/i], ["arxiv.org", /^\/(?:abs|pdf|html|list)\/[\w./-]+$/],
  ["developer.mozilla.org", PLAIN], ["docs.python.org", PLAIN], ["nodejs.org", PLAIN],
  ["pypi.org", /^\/(?:simple\/[\w.-]+\/|pypi\/[\w.-]+\/(?:[\w.+!-]+\/)?json)$/], ["files.pythonhosted.org", /^\/packages\/[^?]+$/],
  ["registry.npmjs.org", /^\/(?!-\/)(?:@[\w.-]+(?:\/|%2f))?[\w.-]+(?:\/-)?(?:\/[\w.+-]+)?$/i], ["index.crates.io", PLAIN], ["static.crates.io", PLAIN],
  ["github.com", /^\/[\w.-]+\/[\w.-]+(?:\/info\/refs\?service=git-upload-pack|\/(?:blob|tree|raw|releases|archive|commit|issues|pull|wiki)(?:\/[^?]*)?)?$/],
  ["api.github.com", /^\/repos\/[\w.-]+\/[\w.-]+(?:\/[^?]*)?$/], ["raw.githubusercontent.com", PLAIN], ["codeload.github.com", PLAIN],
  // Where a release's download leads. Its query is GitHub's own signature.
  ["release-assets.githubusercontent.com", /^\/github-production-release-asset\/[^?]+\?/],
  // The machines for rent, whole lists that are asked for in one way.
  ...Object.entries(OFFERS).map(([site, path]): [string, RegExp] => [site, new RegExp(`^${path.replace("?", "\\?")}$`)]),
]);
/** `git clone` asks with a POST, which names commits and changes nothing. */
const GIT_READ = /^\/[\w.-]+\/[\w.-]+\/git-upload-pack$/;
const ACCEPTS = /^(?:\*\/\*|text\/html|application\/(?:json|vnd\.pypi\.simple\.v1\+json|vnd\.npm\.install-v1\+json|x-git-upload-pack-result))$/;
/** Says what it is: a site that wants no programs can turn it away. */
const USER_AGENT = "Mozilla/5.0 (compatible; ArbosPrivateBox/1.0)";
const MAX_URL = 2_048, MAX_LINKS = 50_000, MAX_PAGE_LINKS = 20_000, MAX_SCANNED = 4 * 1024 * 1024, MAX_GIT_BODY = 256 * 1024, MAX_READ = 1024 ** 3, MAX_LOG = 1_000;
/** What is opened a day: links at one site and in all, addresses at one READABLE site, and searches. A program could spell a
 * secret by which links it opens, or by which packages it counts up, and gets this many letters for it. */
const DAY_SITE = 300, DAY_ALL = 3_000, DAY_READABLE = 5_000, DAY_SEARCHES = 500, DAY_MS = 86_400_000;
/** Names under which a country sells names, so that the site is one part longer. */
const COUNTRY = /\.(?:ac|co|com|edu|gov|ne|net|or|org)\.[a-z]{2}$/;
/** Reads under way at once: each may hold a page to scan, and this machine is small. */
const READS = 16;
/** What may wait at once for a turn or for the owner. */
const MAX_WAITING = 200;
/** Requests in one connection, and sites the record counts apart. */
const MAX_IN_ONE = 100, MAX_COUNTED = 2_000;
/** Rented machines the door learns of while the box is on, sign-ins a day, and the answer that names a machine. */
const DAY_SIGN_INS = 200, MAX_MACHINE_ANSWER = 1024 * 1024;
/** Noes a day after which the owner is asked nothing more: an agent must not wear them down. */
const DAY_NOES = 10;
const ASK_WAIT_MS = 100_000, READ_MS = 600_000, BODY_MS = 30_000;
/** Headers about one connection, which are not for the next. */
const HOP = new Set(["connection", "expect", "host", "keep-alive", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]);
const without = (headers: IncomingHttpHeaders, more: string[] = []): OutgoingHttpHeaders => Object.fromEntries(Object.entries(headers).filter(([name, value]) => value !== undefined && !HOP.has(name) && !more.includes(name)));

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

/** The links in what a site answered, as addresses a program would ask for. Security: a site chooses this text, so no
 * pattern here may take longer than its length. */
export function linksIn(text: string, base: string): string[] {
  const plain = text.replaceAll("\\/", "/").replace(/\\u0026/gi, "&").replace(/&(?:amp|#38|#x26);/gi, "&"), found = new Set<string>();
  let tries = MAX_PAGE_LINKS;
  const add = (link: string) => { if (link && link.length <= MAX_URL && tries-- > 0 && URL.canParse(link, base)) { const url = new URL(link, base); if (/^https?:$/.test(url.protocol)) found.add(plainUrl(url)); } };
  for (const [link] of plain.matchAll(/https?:\/\/[^\s"'<>`\\{}|^]+/g)) {
    if (link.length > MAX_URL) continue;
    let end = link.length;
    while (").,;:!?]".includes(link[end - 1]!)) end--;
    add(link);
    if (end < link.length) add(link.slice(0, end));
  }
  for (const [, , link] of plain.matchAll(/\b(?:href|src|data-src|poster)\s*=\s*(["'])(.*?)\1/gi)) add(link!.trim());
  for (const [, , list] of plain.matchAll(/\bsrcset\s*=\s*(["'])(.*?)\1/gi)) for (const part of list!.split(",")) add(part.trim().split(/\s/, 1)[0]!);
  for (const [, link] of plain.matchAll(/\burl\(([^()]{1,2100})\)/gi)) add(link!.trim().replace(/^["']|["']$/g, ""));
  return [...found];
}
/** One spelling for each address. Security: with a name or password in it, it would not be the link that was found. */
const plainUrl = (url: URL) => `${url.protocol}//${url.host}${url.pathname}${url.search}`;

/** A host as addresses spell it: IPv6 has many spellings, and a yes is to one. */
const hostOf = (name: string) => { const bare = name.toLowerCase().replace(/^\[|\]$/g, ""); return isIP(bare) === 6 ? new URL(`http://[${bare}]`).hostname.slice(1, -1) : bare; };

/** A search as the door sends it. Security: an address in it could come back as a "result", so what makes one is left out. */
export const searchWords = (query: string) => query.normalize("NFKC").replace(/[^\p{L}\p{N}\s.,'"+$€£-]/gu, " ").split(/\s+/).filter((word) => word.split(".").length <= 2).join(" ").trim().slice(0, 300);

export interface Found { title: string; url: string; text: string; published?: string }
/** What the owner is asked about before the first search. No site can have this name. */
export const SEARCH = "web search";

export interface DoorOptions {
  /** Names no yes opens: Arbos' own. */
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
export interface Total { site: string; read: number; sent: number; bytes: number }
export interface Left { at: number; how: "read" | "sent" | "refused"; what: string; bytes: number }

/** Ends a connection after its share of requests: Node answers what comes after the last one too, and keeps each answer in line. */
export const bounded = (server: ReturnType<typeof createServer>) => { server.maxRequestsPerSocket = MAX_IN_ONE; server.on("dropRequest", (_req, socket) => socket.destroy()); };

/** The gate's own address (deploy/arbos-private/release.ts). An engine in the agent's sandbox has the door as its only way
 * out, so its model calls come through here, as a tunnel or as a request. Nothing leaves the box by it, and the gate asks
 * for the box's token. */
const GATE = "gate:7700";
/** What the agent reads in a sealed space, whatever it asks for. */
const SEALED = "This is the owner's sealed space, and nothing leaves it for the web. They can turn on their open space in the settings, and give this task to an agent there.";

export function createDoor(options: DoorOptions) {
  const now = options.now ?? Date.now, resolve = options.resolve ?? resolveName, reachable = options.reachable ?? isPublic, portOf = options.portOf ?? ((port: number) => port);
  const made = certificates();
  const folder = mkdtempSync(join(tmpdir(), "omb-door-reads-"));
  /** The sites the owner said yes to, and those they said no to today. Each is one host at one port: a yes to a whole
   * domain would let the agent write a name under it, which every name server on the way then reads. */
  const allowed = new Set<string>(), denied = new Map<string, number>(), links = new Set<string>();
  /** Where the owner lets their agent rent machines, and the machines the door learned of there. */
  const renting = new Set<string>();
  /** Apart, so that no number of refusals pushes out what was read and sent. */
  const passed: Left[] = [], refused: Left[] = [];
  /** How much went to each site in all, which nothing pushes out. */
  const totals = new Map<string, Total>();
  const count = (site: string) => {
    const name = totals.has(site) || totals.size < MAX_COUNTED ? site : "other sites", total = totals.get(name) ?? { site: name, read: 0, sent: 0, bytes: 0 };
    totals.set(name, total);
    return total;
  };
  let opened = new Map<string, number>(), openedSince = now();
  /** The sites the owner is asked about now, and who waits for each. */
  const asked = new Map<string, { site: string; signAt?: number; done: Promise<boolean | string>; answer: (yes: boolean | string) => void }>();
  let changed = Promise.withResolvers<void>();
  /** Until the owner's wallet says that this is their open space. */
  let sealed = true;

  const under = (host: string, site: string) => host === site || host.endsWith(`.${site}`);
  const forbidden = (host: string) => options.never.some((site) => under(host, site));
  const siteName = (host: string, port: number) => port === 443 ? host : `${isIP(host) === 6 ? `[${host}]` : host}:${port}`;
  const mayUse = (host: string, port: number) => allowed.has(siteName(host, port));
  const note = (how: Left["how"], what: string, bytes = 0, site?: string) => {
    if (site && how !== "refused") { const total = count(site); total[how]++; total.bytes += bytes; }
    const line = { at: now(), how, what: what.slice(0, 500), bytes }, list = how === "refused" ? refused : passed;
    if (list.push(line) > MAX_LOG) list.shift();
    return line;
  };
  const know = (found: Iterable<string>) => { for (const link of found) { links.delete(link); links.add(link); } for (const link of links) { if (links.size <= MAX_LINKS) break; links.delete(link); } };
  /** Counts one more under each name, unless one of them had its share today. */
  const within = (...shares: [name: string, most: number][]) => {
    if (now() - openedSince > DAY_MS) { opened = new Map(); openedSince = now(); }
    if (shares.some(([name, most]) => (opened.get(name) ?? 0) >= most)) return false;
    for (const [name] of shares) opened.set(name, (opened.get(name) ?? 0) + 1);
    return true;
  };
  const counted = (host: string) => READABLE.has(host) ? within([host, DAY_READABLE])
    : within([isIP(host) ? host : host.split(".").slice(COUNTRY.test(host) ? -3 : -2).join("."), DAY_SITE], ["links", DAY_ALL]);

  let turns = READS;
  const waiting: (() => void)[] = [];
  const inTurn = async <T>(work: () => Promise<T>): Promise<T> => {
    if (waiting.length >= MAX_WAITING) throw new Error("too many");
    if (turns) turns--; else await new Promise<void>((go) => { waiting.push(go); });
    try { return await work(); } finally { const next = waiting.shift(); if (next) next(); else turns++; }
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

  /** What a site answers, whole and in a file. Security: it is read at the door's own pace, whether or not the agent is still
   * there. One that passed straight through would show the site how fast the agent reads, and so anything it wants to say. */
  const take = (url: URL, method: string, headers: OutgoingHttpHeaders, file: string, body?: Buffer) => new Promise<{ from: IncomingMessage; size: number; start: Buffer }>((done, fail) => {
    const upstream = send(url, method, headers), late = setTimeout(() => upstream.destroy(new Error("late")), READ_MS), start: Buffer[] = [];
    let size = 0, answered = false;
    // One that answers a plain question with a change of protocol is closed without a word.
    upstream.on("error", fail).once("timeout", () => upstream.destroy(new Error("timeout"))).once("close", () => { clearTimeout(late); if (!answered) fail(new Error("no answer")); }).once("response", (from) => {
      answered = true;
      let fd: number;
      // Thrown from here, a full disk would stop the gate.
      try { fd = openSync(file, "w"); } catch (error) { upstream.destroy(); return fail(error); }
      pipeline(from.on("error", fail), async function* (parts: AsyncIterable<Buffer>) {
        for await (const part of parts) {
          if (size < MAX_SCANNED) start.push(part);
          if ((size += part.length) > MAX_READ) throw new Error("too large");
          yield part;
        }
      }, createWriteStream(file, { fd }).on("error", fail)).then(() => done({ from, size, start: Buffer.concat(start).subarray(0, MAX_SCANNED) }), fail);
    });
    upstream.end(body);
  });

  const say = (res: ServerResponse, status: number, body: unknown) => {
    if (res.headersSent) return void res.destroy();
    res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "x-arbos-door": status < 400 ? "ok" : "closed" });
    res.end(`${JSON.stringify(body)}\n`);
  };
  /** In words for the agent, which can then do something about it. In a browser the owner may be the one who looks, so its page tells them first,
   * with a button that asks them in the app (`question`). Whatever presses it, only their answer there opens the site. */
  const closed = (res: ServerResponse, host: string, why: string, question?: URLSearchParams) => {
    if (!res.req.headers.accept?.includes("text/html")) return say(res, 403, { error: "closed", site: host, message: why });
    const text = (words: string) => words.replace(/[&<>"]/g, (sign) => `&#${sign.charCodeAt(0)};`);
    const owner = sealed ? text(why) : `Your private computer asks you before it opens a new address.</p>${question ? `<p><a href="http://door/ask?${text(question.toString())}">Ask me now</a></p>` : ""}<p><small>For the agent: ${text(why)}</small>`;
    res.writeHead(403, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-arbos-door": "closed" });
    res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${text(host)} is not open</title><style>body{font:16px/1.5 system-ui;max-width:32em;margin:15vh auto;padding:0 1.5em}small{color:#767676}a{display:inline-block;padding:.5em 1.2em;border-radius:2em;background:#111;color:#fff;font-weight:600;text-decoration:none}</style><h1>${text(host)} is not open</h1><p>${owner}</p>\n`);
  };
  const askWords = (site: string) => `This box opens only links that it found by a search or on a page. To open this address, search for it: curl -G http://door/search --data-urlencode q="…". To send anything to ${site}, to sign in there or to use its API, ask the owner once: curl 'http://door/ask?site=${site}'.`;

  /** One request to one site, its address already known from the connection and not from anything the request says. */
  const pass = (origin: string) => async (req: IncomingMessage, res: ServerResponse) => {
    if (!(req.url ?? "").startsWith("/") || !URL.canParse(origin + req.url)) return say(res, 400, { error: "bad_request" });
    const url = new URL(origin + req.url), host = url.hostname.replace(/^\[|\]$/g, ""), port = Number(url.port) || (url.protocol === "https:" ? 443 : 80), link = plainUrl(url), method = req.method ?? "GET";
    // Without encryption on the port of encryption, it would pass for the site the owner said yes to.
    if (url.protocol === "http:" && port === 443) { req.resume(); return closed(res, host, "Use https for this address."); }
    if (mayUse(host, port)) return passOn(url, link, method, req, res);
    const git = host === "github.com" && port === 443 && method === "POST" && !url.search && GIT_READ.test(url.pathname), known = port === 443 && READABLE.get(host)?.test(url.pathname + url.search) === true;
    const free = !known && links.has(link), reads = git || (method === "GET" || method === "HEAD") && (known || free), mayRead = reads && link.length <= MAX_URL;
    if (!mayRead || !counted(host)) {
      note("refused", `${method} ${link}`);
      req.resume();
      return closed(res, host, `${mayRead ? "This box opened its share of addresses there today. " : ""}${askWords(siteName(host, port))}`, new URLSearchParams({ site: siteName(host, port), back: link }));
    }
    // Security: nothing of the agent's request goes on but its address, and git's own question.
    const accept = typeof req.headers.accept === "string" && ACCEPTS.test(req.headers.accept) ? req.headers.accept : "*/*";
    const headers: OutgoingHttpHeaders = { "user-agent": USER_AGENT, accept, "accept-language": "en-US,en;q=0.9", "accept-encoding": "identity" };
    if (host === "github.com" && (git || url.pathname.endsWith("/info/refs"))) Object.assign(headers, { "user-agent": "git/2.47.0" }, req.headers["git-protocol"] === "version=2" && { "git-protocol": "version=2" });
    return inTurn(async () => {
      let body: Buffer | undefined;
      if (git) {
        const chunks: Buffer[] = [], late = setTimeout(() => req.destroy(), BODY_MS);
        let size = 0;
        try { for await (const chunk of req as AsyncIterable<Buffer>) { if ((size += chunk.length) > MAX_GIT_BODY) return closed(res, host, "The question to git is too long."); chunks.push(chunk); } } finally { clearTimeout(late); }
        body = Buffer.concat(chunks);
        Object.assign(headers, { "content-type": "application/x-git-upload-pack-request", "content-length": size }, req.headers["content-encoding"] === "gzip" && { "content-encoding": "gzip" });
      } else req.resume();
      const file = join(folder, randomUUID());
      note("read", `${method} ${link}`, body?.length, url.host);
      try {
        const { from, size, start } = await take(url, method, headers, file, body);
        // Security: only a page that was opened by a found link may add links. The address of any other was the agent's to
        // write, and its answer may repeat that.
        if (free) {
          if (from.headers.location && URL.canParse(from.headers.location, link)) know([plainUrl(new URL(from.headers.location, link))]);
          if (/^(?:text\/|application\/(?:json|javascript|xml|[\w.]+\+(?:json|xml)))/i.test(from.headers["content-type"] ?? "text/") && !from.headers["content-encoding"]) know(linksIn(start.toString("utf8"), link));
        }
        res.writeHead(from.statusCode ?? 502, { ...without(from.headers, ["alt-svc", "set-cookie"]), ...(method === "HEAD" ? {} : { "content-length": size }) });
        // Opened here and now: the agent may be gone already, and the file with it before a stream gets to open it.
        await pipeline(createReadStream(file, { fd: openSync(file, "r") }).on("error", () => {}), res, { signal: AbortSignal.timeout(READ_MS) }).catch(() => res.destroy());
      } finally { rmSync(file, { force: true }); }
    });
  };
  /** A request to a site the owner said yes to, as the agent made it. */
  const passOn = (url: URL, link: string, method: string, req: IncomingMessage, res: ServerResponse) => {
    const line = note("sent", `${method} ${link}`, 0, url.host), total = count(url.host), machine = method === "GET" && renting.has(url.host) && tellsOfMachine(url.host, url.pathname);
    const upstream = send(url, method, { ...without(req.headers), ...(machine ? { "accept-encoding": "identity" } : {}), ...(req.headers["transfer-encoding"] ? { "transfer-encoding": "chunked" } : {}) });
    let learning = false;
    upstream.once("response", (from) => {
      learning = machine && from.statusCode === 200;
      if (!learning) from.once("error", () => res.destroy());
      if (learning) return void learn(url.host, from, res).catch(() => { upstream.destroy(); say(res, 502, { error: "unreadable" }); });
      // A site can send a status or header that Node reads and will not write.
      try { res.writeHead(from.statusCode ?? 502, without(from.headers, ["alt-svc"])); } catch { from.resume(); return say(res, 502, { error: "unreadable" }); }
      from.pipe(res);
    });
    upstream.once("timeout", () => upstream.destroy(new Error("timeout")));
    upstream.on("error", (error: NodeJS.ErrnoException) => { if (res.headersSent) res.destroy(); else say(res, 502, { error: "unreachable", message: error.code ?? "The site did not answer." }); });
    upstream.once("close", () => { if (!res.headersSent && !learning) say(res, 502, { error: "unreachable", message: "The site did not answer." }); });
    res.once("close", () => { if (!res.writableFinished) upstream.destroy(); });
    req.on("data", (part: Buffer) => { line.bytes += part.length; total.bytes += part.length; }).pipe(upstream);
  };
  /** Hands over an answer about a rented machine once the door knows the machine's address, which the owner's yes covers.
   * Security: it is the site's word and not the agent's. An agent that may rent there could already put anything on a
   * machine of its choice, by that site's own API, so this opens nothing new. */
  const learn = async (site: string, from: IncomingMessage, res: ServerResponse) => {
    const parts: Buffer[] = [];
    let size = 0;
    for await (const part of from as AsyncIterable<Buffer>) { if ((size += part.length) > MAX_MACHINE_ANSWER) throw new Error("too large"); parts.push(part); }
    const body = Buffer.concat(parts);
    let answer: unknown;
    try { answer = JSON.parse(body.toString("utf8")); } catch { answer = null; }
    const at = machineOf(site, answer), name = at && siteOf(`${at.host}:${at.port}`);
    if (name) allowed.add(name);
    res.writeHead(200, { "content-type": "application/json", "content-length": size });
    res.end(body);
  };
  const upgrade = (origin: string) => (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    socket.on("error", () => socket.destroy());
    const refuse = (status: string) => { socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`); };
    if (!(req.url ?? "").startsWith("/") || !URL.canParse(origin + req.url)) return refuse("400 Bad Request");
    const url = new URL(origin + req.url), link = plainUrl(url), use = mayUse(url.hostname.replace(/^\[|\]$/g, ""), Number(url.port) || (url.protocol === "https:" ? 443 : 80));
    note(use ? "sent" : "refused", `socket ${link}`, 0, url.host);
    if (!use) return refuse("403 Forbidden");
    let upstream: ReturnType<typeof send>;
    try { upstream = send(url, "GET", { ...without(req.headers), connection: "Upgrade", upgrade: req.headers.upgrade }); } catch { return refuse("502 Bad Gateway"); }
    upstream.once("response", (from) => { from.resume(); refuse("502 Bad Gateway"); });
    upstream.on("error", () => refuse("502 Bad Gateway"));
    upstream.once("upgrade", (from, peer, peerHead) => {
      socket.write(`HTTP/1.1 101 Switching Protocols\r\n${from.rawHeaders.flatMap((name, i) => i % 2 ? [] : [`${name}: ${from.rawHeaders[i + 1]}`]).join("\r\n")}\r\n\r\n`);
      if (peerHead.length) socket.write(peerHead);
      if (head.length) peer.write(head);
      join2(socket, peer);
    });
    upstream.end();
  };
  const join2 = (a: Duplex, b: Duplex) => { for (const [one, other] of [[a, b], [b, a]] as const) { one.on("error", () => other.destroy()); one.once("close", () => other.destroy()); } a.pipe(b).pipe(a); };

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

  /** A site as the owner is asked about it, or null for one no yes should cover. */
  const siteOf = (text: string): string | null => {
    const [, name = "", digits = "443"] = /^(\[[0-9a-f:.]+\]|[^:/]+)(?::(\d{1,5}))?$/.exec(text.trim().toLowerCase()) ?? [], host = hostOf(name), port = Number(digits);
    return !(isIP(host) ? reachable(host) : NAME.test(host)) || forbidden(host) || port < 1 || port > 65_535 ? null : siteName(host, port);
  };
  let asking = 0;
  /** Asks about a site or, with `signAt`, about renting machines there, which also signs in there as of that time. Security:
   * the second is not for whatever runs in the agent's container. With a signature it could rent without the owner's tap,
   * so only the gate asks it, for a caller with the token that the agent's shell never sees. */
  const ask = async (text: string, signAt?: number): Promise<{ status: number; body: unknown }> => {
    if (sealed) return { status: 403, body: { allowed: false, message: SEALED } };
    const site = text === SEARCH ? SEARCH : siteOf(text), rents = signAt !== undefined;
    if (!site) return { status: 400, body: { error: "bad_site", message: "Name one site, such as example.com, or an address and port, such as 192.0.2.7:22. Arbos itself cannot be allowed." } };
    if (rents && (!Number.isSafeInteger(signAt) || !Object.hasOwn(OFFERS, site))) return { status: 400, body: { error: "bad_site", message: `Machines are rented at ${LIUM} and ${TARGON}.` } };
    if (!rents && allowed.has(site)) return { status: 200, body: { allowed: true, site } };
    const question = rents ? `rent ${site}` : site, saidNo = `The owner said no to ${site === SEARCH ? "searching" : "this site"} today.`;
    for (const [old, at] of denied) if (now() - at > DAY_MS) denied.delete(old);
    if (denied.has(question)) return { status: 403, body: { allowed: false, site, message: saidNo } };
    if (denied.size >= DAY_NOES) return { status: 429, body: { error: "busy", message: "The owner said no often enough today, and is asked nothing more until tomorrow." } };
    let one = asked.get(question);
    if (!one) {
      if (asked.size >= 3) return { status: 429, body: { error: "busy", message: "The owner has other questions to answer first." } };
      if (rents && !within(["sign-ins", DAY_SIGN_INS])) return { status: 429, body: { error: "busy", message: "This box signed in often enough today." } };
      const { promise, resolve: answer } = Promise.withResolvers<boolean | string>();
      asked.set(question, one = { site, ...(rents ? { signAt } : {}), done: promise, answer });
      changed.resolve(); changed = Promise.withResolvers();
    }
    if (asking >= MAX_WAITING) return { status: 429, body: { error: "busy", message: "Too many questions at once." } };
    asking++;
    const yes = await Promise.race([one.done, new Promise<null>((late) => setTimeout(() => late(null), ASK_WAIT_MS).unref())]).finally(() => { asking--; });
    return yes === null ? { status: 202, body: { asked: true, site, message: "The owner has not answered yet. Go on without it, and ask again later." } }
      : { status: yes ? 200 : 403, body: { allowed: Boolean(yes), site, ...(typeof yes === "string" ? { at: one.signAt, signature: yes } : {}), ...(yes ? {} : { message: saidNo }) } };
  };

  /** Security: the words of a search are the agent's, and Arbos and the search company read them. So the owner is asked first. */
  const search = async (query: string): Promise<{ status: number; body: unknown }> => {
    const may = await ask(SEARCH);
    if (may.status !== 200) return may;
    const q = searchWords(query);
    if (!q) return { status: 200, body: { results: [] } };
    if (!within(["searches", DAY_SEARCHES])) return { status: 429, body: { error: "busy", message: "This box searched often enough today. Try again tomorrow." } };
    note("sent", `${SEARCH}: ${q}`, Buffer.byteLength(q), SEARCH);
    try {
      const results = await inTurn(() => options.find(q));
      know(results.map(({ url }) => plainUrl(new URL(url))));
      return { status: 200, body: { results } };
    } catch (error) { return { status: 502, body: { error: "no_search", message: (error as Error).message } }; }
  };

  /** What the agent's container talks to: a proxy for the web, and `http://door` for the two questions it has. */
  const server = createServer(guarded(async (req, res) => {
    const url = URL.canParse(req.url ?? "") ? new URL(req.url!) : URL.canParse(req.url ?? "", "http://door") ? new URL(req.url!, "http://door") : null;
    if (!url || url.protocol !== "http:") return say(res, 400, { error: "bad_request" });
    if (url.hostname === "door") {
      req.resume();
      if (req.method === "GET" && url.pathname === "/search") {
        const { status, body } = await search(url.searchParams.get("q") ?? "");
        return say(res, status, body);
      }
      if (req.method === "GET" && url.pathname === "/ask") {
        const { status, body } = await ask(url.searchParams.get("site") ?? ""), back = url.searchParams.get("back") ?? "";
        // From the button of a page that was closed: back to it, which opens after a yes.
        if (/^https?:/.test(back) && URL.canParse(back)) { res.writeHead(303, { location: new URL(back).href, "cache-control": "no-store" }); return void res.end(); }
        return say(res, status, body);
      }
      return say(res, 404, { error: "not_found" });
    }
    if (options.gate && url.host === GATE) { req.url = url.pathname + url.search; return void options.gate().emit("request", req, res); }
    const host = hostOf(url.hostname);
    if (sealed) { note("refused", `${req.method} ${plainUrl(url)}`); req.resume(); return closed(res, host, SEALED); }
    if (!(NAME.test(host) || isIP(host)) || forbidden(host)) { req.resume(); return closed(res, host, askWords(host)); }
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
    const refuse = (status: string) => { socket.end(`HTTP/1.1 ${status}\r\nX-Arbos-Door: closed\r\nConnection: close\r\n\r\n`); };
    const [, name = "", digits = ""] = /^(\[[0-9a-fA-F:.]+\]|[^:]+):(\d{1,5})$/.exec(req.url ?? "") ?? [], host = hostOf(name.replace(/\.$/, "")), port = Number(digits);
    if (!(NAME.test(host) || isIP(host)) || port < 1 || port > 65_535) return refuse("400 Bad Request");
    if (sealed || forbidden(host)) { note("refused", `${host}:${port}`); return refuse("403 Forbidden"); }
    if (port === 443 || port === 80) {
      let site: Server;
      try { site = siteServer(host, port); } catch { return refuse("502 Bad Gateway"); }
      return handTo(site);
    }
    // Anything but the web, such as SSH, cannot be read here. It goes to the one address and port the owner said yes to.
    if (!mayUse(host, port)) { note("refused", `${host}:${port}`); return refuse("403 Forbidden"); }
    if (isIP(host) && !reachable(host)) return refuse("403 Forbidden");
    note("sent", `${host}:${port}`, 0, `${host}:${port}`);
    const peer = connect({ host, port: portOf(port), lookup, timeout: 20_000 }), early = () => peer.destroy();
    socket.once("close", early);
    peer.once("timeout", early).once("error", () => refuse("502 Bad Gateway")).once("connect", () => {
      peer.setTimeout(0);
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) peer.write(head);
      join2(socket, peer);
    });
  });

  return {
    server, ca: made.ca, ask,
    /** For a box that its owner opened as their open space. Until the box restarts there is no way back. */
    open() { sealed = false; },
    /** The owner's side. Only the gate calls these, for a session the owner's wallet opened. */
    owner: {
      /** `signature` is the wallet's, for a question that `rents` machines. Without one, a yes still stands, and the next question gets one. */
      answer(site: string, yes: boolean, rents = false, signature?: string) {
        const question = rents ? `rent ${site}` : site, one = asked.get(question);
        if (!one) return false;
        if (yes) { allowed.add(site); if (rents) renting.add(site); } else denied.set(question, now());
        asked.delete(question);
        one.answer(yes && signature ? signature : yes);
        return true;
      },
      state: () => ({ sites: [...allowed], asked: [...asked.values()].filter(({ signAt }) => signAt === undefined).map(({ site }) => site),
        /** `agreed` when the owner already said yes, so that the wallet signs without another question. */
        rents: [...asked.values()].flatMap(({ site, signAt }) => signAt === undefined ? [] : [{ site, at: signAt, agreed: renting.has(site) }]) }),
      /** Resolves when there is a new question. */
      changed: () => changed.promise,
      totals: () => [...totals.values()],
      left: () => [...passed, ...refused].sort((a, b) => a.at - b.at),
    },
  };
}
export type Door = ReturnType<typeof createDoor>;
