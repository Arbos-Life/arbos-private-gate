// What the owner's connector and the box's gate share: which headers cross, and how a WebSocket is joined.
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage, OutgoingHttpHeaders, ServerResponse } from "node:http";
import { pipeline, type Duplex } from "node:stream";

/** The owner's session at the gate, set by the connector and seen by nobody after the gate. */
export const SESSION_HEADER = "x-arbos-private-session";
// Credentials never cross: each side sets its own for the next.
const HELD = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", SESSION_HEADER, "authorization", "cookie", "set-cookie"]);
export const passedHeaders = (headers: IncomingHttpHeaders): OutgoingHttpHeaders =>
  Object.fromEntries(Object.entries(headers).filter(([name, value]) => value !== undefined && !HELD.has(name) && !name.startsWith("x-forwarded-")));

/** The headers for the next hop. A body of unknown length must say so there too, or it is read as a second request. */
export const askedHeaders = (req: IncomingMessage): OutgoingHttpHeaders =>
  ({ ...passedHeaders(req.headers), ...(req.headers["transfer-encoding"] ? { "transfer-encoding": "chunked" } : {}) });

/** Hands on an answer, and ends the reader's when this one breaks off. */
export function passAnswer(from: IncomingMessage, res: ServerResponse, rules: OutgoingHttpHeaders = {}): void {
  try { res.writeHead(from.statusCode ?? 502, { ...passedHeaders(from.headers), ...rules }); } catch { from.destroy(); return void res.writeHead(502).end(); }
  pipeline(from, res, () => {});
}

/** Node puts no time limit on a socket that asked to upgrade, so one whose caller stays would be held for good. */
export const refuseUpgrade = (socket: Duplex, status: string) => { socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`, () => socket.destroy()); };

/** Sends `upstream`, a request to upgrade, and joins the two sockets once it is taken. `failed` is called when the next hop
 * is gone, or no longer knows the session. */
export function joinUpgrade(upstream: ClientRequest, socket: Duplex, head: Buffer, failed: () => void = () => {}): void {
  upstream.once("response", (from) => { from.resume(); refuseUpgrade(socket, "502 Bad Gateway"); if (from.statusCode === 401) failed(); });
  upstream.once("error", () => { refuseUpgrade(socket, "502 Bad Gateway"); failed(); });
  upstream.once("upgrade", (from, peer, peerHead) => {
    const lines = from.rawHeaders.flatMap((name, i) => i % 2 || name.toLowerCase() === "set-cookie" ? [] : [`${name}: ${from.rawHeaders[i + 1]}`]);
    socket.write(`HTTP/1.1 101 Switching Protocols\r\n${lines.join("\r\n")}\r\n\r\n`);
    if (peerHead.length) socket.write(peerHead);
    if (head.length) peer.write(head);
    peer.on("error", () => socket.destroy());
    peer.once("close", () => socket.destroy());
    socket.once("close", () => peer.destroy());
    socket.pipe(peer).pipe(socket);
  });
  upstream.end();
}
