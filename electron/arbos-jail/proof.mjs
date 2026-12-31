// "Verified private": what the check of the box and its models found, on a page that the app shows in its window.
// Security: the app draws it in a view of its own, with no script and no network, because the box's page is the agent's to write.
import { APP_ACTION, COPY, DONE, TWIN_MARK, escapeText } from "./page.mjs";

/** Chromium opens such an address up to 2 MB, which is 1.5 MB before base64. Security: the agent chooses the names in the record, so
 * its rows are held to a share each. The sites that were sent most come first. The saved file is always whole. */
const MAX_PAGE = 1_400_000, MAX_ROWS = 400_000;
const fit = (rows) => { let room = MAX_ROWS; return rows.filter((row) => (room -= Buffer.byteLength(row)) >= 0).join(""); };

/** The gate's account in the connector's text (`leftText` in server/private-box/connector.ts), or null where it reads otherwise. */
export function gateSays(text) {
  const [, totals, latest] = /^What left [^]*?turned on:\n\n([^]*?)\n\nThe latest, newest first:\n\n([^]*?)\n\nTo check it yourself/m.exec(text) ?? [];
  if (!latest) return null;
  const rows = (part, shape) => part.split("\n").map((line) => shape.exec(line)?.slice(1)).filter(Boolean);
  return { totals: rows(totals, /^(.+?) {2}(opened .+)$/),
    latest: rows(latest, /^(\d{4}-\S+Z) +(opened|sent|refused) +(.+)$/) };
}
/** The fingerprints by name, without the ones that are not there. */
const printsOf = ({ file, text }) => Object.entries({ compose_hash: /^Program: [^\n]*?([0-9a-f]{64})$/m.exec(text)?.[1], tls_key_sha256: file.tls_key_sha256, nonce: file.nonce }).filter(([, value]) => value);
/** What each Copy on the page puts on the clipboard, whole. */
const COPIES = {
  latest: ({ text }) => (gateSays(text)?.latest ?? []).map((line) => line.join("  ")).join("\n"),
  prints: (proof) => printsOf(proof).map((line) => line.join("  ")).join("\n"),
  raw: ({ file }) => JSON.stringify(file, null, 2),
};
/** "Machine: genuine. …" as its name and what is said of it. Every language writes these with a colon. */
function named(sentence, model = "") {
  const [, name, says] = /^([^:：]{1,40}?)\s*[:：]\s*([^]+)$/.exec(sentence) ?? [null, "", sentence];
  return { name, says: model && says.startsWith(model) ? says : says[0].toUpperCase() + says.slice(1) };
}

const CSS = `
:root{color-scheme:light dark;--app:#fff;--ink:#111;--soft:#11111199;--line:#1111111f;--raised:#f6f6f6;--good:#1a7f37}
@media(prefers-color-scheme:dark){:root{--app:#121212;--ink:#fcfcfc;--soft:#fcfcfc99;--line:#fcfcfc26;--raised:#1f1f1f;--good:#4ac26b}}
*{box-sizing:border-box}
body{margin:0;background:var(--app);color:var(--ink);font:15px/22px -apple-system,BlinkMacSystemFont,Segoe UI,sans-serif}
a{color:inherit;text-decoration:none;font-weight:600}
a:hover,summary:hover{opacity:.8}
:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
p{margin:0;color:var(--soft)}
svg{fill:none;stroke:currentColor;stroke-width:2.5;stroke-linecap:round;stroke-linejoin:round}
.back{position:fixed;z-index:1;top:12px;inset-inline-start:12px;display:grid;place-items:center;width:32px;height:32px;border-radius:50%;background:var(--app)}
.back svg{width:18px;height:18px;stroke-width:2}
.back:dir(rtl) svg{transform:scaleX(-1)}
.wait{display:grid;align-content:center;justify-items:center;gap:8px;min-height:100vh;padding:32px;text-align:center}
.wait svg{stroke:none;--repeat:infinite}
main{max-width:680px;margin:0 auto;padding:48px 24px 40px}
header{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
header div{flex:1;min-width:200px}
h1{margin:0;font-size:20px;line-height:26px;font-weight:600;letter-spacing:-.01em}
header p{font-size:13px;line-height:18px}
nav{display:flex;gap:8px}
nav a{padding:6px 14px;border:1px solid var(--line);background:var(--raised);border-radius:999px;font-size:13px;line-height:20px}
nav a:first-child{border-color:var(--ink);background:var(--ink);color:var(--app)}
.mark{display:grid;place-items:center;flex:none;width:22px;height:22px;border-radius:50%;background:var(--raised);color:var(--soft)}
.mark svg{width:12px;height:12px}
.good{background:color-mix(in srgb,var(--good) 15%,transparent);color:var(--good)}
header .mark{width:40px;height:40px}
header .mark svg{width:20px;height:20px}
h2,summary{margin:28px 0 8px;font-size:13px;line-height:20px;font-weight:600}
.card{border:1px solid var(--line);border-radius:14px;overflow:hidden}
.card>div{display:flex;gap:12px;padding:12px 16px}
.card>div+div{border-top:1px solid var(--line)}
.card b{display:block;font-weight:600;overflow-wrap:anywhere}
.card p{font-size:13px;line-height:19px;overflow-wrap:anywhere}
.mono,pre,dl{font:12px/19px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
dl{display:grid;grid-template-columns:auto 1fr;gap:6px 20px;margin:0;padding:14px 16px;background:var(--raised)}
dt{color:var(--soft)}
dd{margin:0;overflow-wrap:anywhere;user-select:all}
p.mono{display:flex;gap:12px}
p.mono span{flex:1;min-width:0;white-space:pre-wrap}
.site{color:var(--ink);font:600 12px/19px -apple-system,BlinkMacSystemFont,Segoe UI,sans-serif}
.card .row b{flex:1}
form{display:flex;gap:8px;padding:10px 10px 10px 16px}
form~div{border-top:1px solid var(--line)}
input{flex:1;min-width:0;padding:0;border:0;outline:0;background:none;color:inherit;font:inherit}
button{padding:5px 14px;border:1px solid var(--line);border-radius:999px;background:var(--raised);color:inherit;font:inherit;font-size:13px;line-height:20px;font-weight:600}
.log{max-height:264px;overflow:auto;padding:8px 0;background:var(--raised)}
.log>div{width:max-content;min-width:100%}
.log>div+div{border:0}
.log div{display:grid;grid-template-columns:auto 84px auto;justify-content:start;gap:12px;padding:1px 16px;white-space:pre}
.log span:first-child,.log p{color:var(--soft)}
.log p{padding:0 16px;font:inherit}
.log .refused{color:var(--soft)}
summary{list-style:none;cursor:default}
summary::-webkit-details-marker{display:none}
summary::before{content:"";display:inline-block;width:5px;height:5px;margin-inline-end:9px;border:solid currentColor;border-width:0 1.5px 1.5px 0;transform:translateY(-2px) rotate(-45deg)}
details[open] summary::before{transform:translateY(-3px) rotate(45deg)}
pre.card{max-height:440px;margin:0;padding:14px 16px;overflow:auto;background:var(--raised);white-space:pre-wrap;overflow-wrap:anywhere}
i{font-style:normal;color:var(--soft)}
.head,details{position:relative}
.copy{position:absolute;bottom:0;inset-inline-end:0;display:grid;font-size:13px;line-height:20px}
details .copy{top:0;bottom:auto}
.copy span{display:flex;grid-area:1/1;align-items:center;justify-content:end;gap:6px}
.copy svg{width:14px;height:14px;stroke-width:2}
/* There is no script to say that it is copied: the press shows it, and it fades after. */
.copy span{transition:opacity .15s 1.5s}
.copy span+span,.copy:active span{opacity:0}
.copy:active span+span{opacity:1}
.copy:active span{transition:none}
.fine{margin-top:28px;font-size:12px;line-height:17px;text-wrap:balance}
@media(prefers-reduced-motion:reduce){svg *{animation:none!important}}`;

const MARKS = { good: '<path d="M5 13l5 5L20 7"/>', bad: '<path d="M12 6v7M12 18v.01"/>', none: '<path d="M6 12h12"/>' };
const mark = (kind) => `<span class="mark ${kind}"><svg viewBox="0 0 24 24" aria-hidden="true">${MARKS[kind]}</svg></span>`;
const link = (action, label) => `<a href="${APP_ACTION}${action}">${escapeText(label)}</a>`;
const siteLink = (action, site, label) => `<a class="site" href="${APP_ACTION}${action}?site=${encodeURIComponent(site)}">${escapeText(label)}</a>`;
/** `what` is one of COPIES. */
const copyLink = (what, of, t) => `<a class="copy" role="button" href="${APP_ACTION}copy?what=${what}" aria-label="${escapeText(`${t("native.role.copy")}: ${of}`)}"><span>${COPY}${escapeText(t("native.role.copy"))}</span><span>${DONE}${escapeText(t("native.arbos.private.fund.copied"))}</span></a>`;
/** The host in a line of the record, or null where there is none to block. */
const hostIn = (site) => /^(?:[\w-]+(?:\.[\w-]+)+|\[[0-9a-f:]+\])(?=(?::\d+)?$)/.exec(site)?.[0] ?? null;
/** The names in it lighter than what they hold. */
const json = (value) => escapeText(JSON.stringify(value, null, 2)).replace(/^( *&quot;\w+&quot;:)/gm, "<i>$1</i>");

/** `proof` is the connector's, or null while the box is being checked. `space` is the one that is on, and `blocked` the sites that are closed to it. */
export function proofPage({ proof, space, blocked = [], t, lang }) {
  const page = (body) => `data:text/html;charset=utf-8;base64,${Buffer.from(`<!doctype html><html lang="${escapeText(lang)}"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>${escapeText(t("native.arbos.private.verified.title"))}</title><style>${CSS}</style>
<body><a class="back" href="${APP_ACTION}back" aria-label="${escapeText(t("native.arbos.private.back"))}"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 5l-7 7 7 7"/></svg></a>${body}</body></html>`).toString("base64")}`;
  if (!proof) return page(`<div class="wait" role="status">${TWIN_MARK}<h1>${escapeText(t("native.arbos.private.proof.checking"))}</h1><p>${escapeText(t("native.arbos.private.proof.checkingNote"))}</p></div>`);

  const { file, models, text } = proof, holds = models.every(({ problem }) => !problem), gate = gateSays(text);
  const row = (kind, sentence, model) => { const { name, says } = named(sentence, model); return `<div>${mark(kind)}<div><b>${escapeText(name)}</b><p>${escapeText(says)}</p></div></div>`; };
  const headed = (what, title) => `<div class="head"><h2>${escapeText(title)}</h2>${copyLink(what, title, t)}</div>`;
  const time = (at) => new Date(at).toLocaleString(lang, { dateStyle: "medium", timeStyle: "medium" });
  // One line for the same thing many times in a row.
  const latest = [];
  for (const [at, how, what] of gate?.latest ?? []) {
    if (latest.at(-1)?.what === what && latest.at(-1).how === how) latest.at(-1).times++;
    else latest.push({ at, how, what, times: 1 });
  }
  const shown = `<main><header>${mark(holds ? "good" : "bad")}<div><h1 tabindex="0">${escapeText(t(holds ? "native.arbos.private.verified.title" : "native.arbos.private.verified.some"))}</h1><p>${escapeText(t(`native.arbos.private.space.${space}`))} · ${escapeText(t("native.arbos.private.proof.at", { time: time(file.checked) }))}</p></div>
<nav>${link("save", t("native.arbos.private.verified.save"))}${link("again", t("native.arbos.private.proof.again"))}</nav></header>
<h2>${escapeText(t("native.arbos.private.proof.checks"))}</h2><section class="card">${row("good", t("native.arbos.private.verified.machine"))}${row("good", t("native.arbos.private.verified.program"))}${row("good", t("native.arbos.private.verified.gate"))}${
    models.map(({ model, problem }) => row(problem ? "bad" : "good", t(problem ? "native.arbos.private.verified.modelNot" : "native.arbos.private.verified.model", { model }), model)).join("") || row("none", t("native.arbos.private.verified.noModel"))}</section>
${gate ? `<h2>${escapeText(t("native.arbos.private.proof.left"))}</h2><section class="card">
<div><div><b>${escapeText(t("native.arbos.private.proof.total"))}</b>${fit(gate.totals.map(([site, count]) => `<p class="mono"><span>${escapeText(site)}  ${escapeText(count)}</span>${space === "open" && hostIn(site) && !blocked.includes(hostIn(site).replace(/^www\.|^\[|\]$/g, "")) ? siteLink("block", hostIn(site), t("native.arbos.private.chats.block")) : ""}</p>`)) || `<p>${escapeText(t("native.arbos.private.proof.nothing"))}</p>`}</div></div>${
  space === "open" ? (({ name, says }) => `<div><div><b>${escapeText(name)}</b><p>${escapeText(says)}</p></div></div>`)(named(t("native.arbos.private.proof.search"))) : ""}</section>${space === "open" ? `
<h2>${escapeText(t("native.arbos.private.block.title"))}</h2><section class="card">
<form action="${APP_ACTION}block"><input name="site" maxlength="300" required autocomplete="off" spellcheck="false" aria-label="${escapeText(t("native.arbos.private.block.title"))}" placeholder="example.com"><button>${escapeText(t("native.arbos.private.chats.block"))}</button></form>${blocked.map((site) => `<div class="row"><b>${escapeText(site)}</b>${siteLink("unblock", site, t("native.arbos.private.chats.unblock"))}</div>`).join("")}</section>` : ""}
${headed("latest", t("native.arbos.private.proof.latest"))}<section class="card log mono" dir="ltr" tabindex="0">${fit(latest.map(({ at, how, what, times }) =>
    `<div><span>${escapeText(new Date(at).toLocaleTimeString(lang))}</span><span class="${how}">${how}${times > 1 ? ` ×${times}` : ""}</span><span>${escapeText(what)}</span></div>`)) || `<p>${escapeText(t("native.arbos.private.proof.nothing"))}</p>`}</section>` : ""}
${headed("prints", t("native.arbos.private.proof.prints"))}<dl class="card" dir="ltr">${printsOf(proof).map(([name, value]) => `<dt>${name}</dt><dd>${escapeText(value)}</dd>`).join("")}</dl>`;
  return page(`${shown}
<details><summary>${escapeText(t("native.arbos.private.proof.raw"))}</summary>${copyLink("raw", t("native.arbos.private.proof.raw"), t)}<pre class="card" dir="ltr" tabindex="0">${`${gate ? "" : `${escapeText(text.split("\n{")[0])}\n\n`}${json(file)}`.slice(0, MAX_PAGE - Buffer.byteLength(shown))}</pre></details>
<p class="fine">${escapeText(t("native.arbos.private.verified.note"))}</p></main>`);
}

/** `draw` puts such a page before the person, or takes it away with null. `copy` puts a text on the clipboard. */
export function createProofs({ t, lang, draw, copy }) {
  let now = null;
  return {
    /** `{ proof, space, blocked, save }`, with no `proof` while it is made. `save` asks where to keep the file. */
    show(next) { now = next; draw(proofPage({ proof: next.proof, space: next.space, blocked: next.blocked, t, lang: lang() })); },
    close() { now = null; draw(null); },
    save: () => now?.proof && now.save(),
    copy: (what) => now?.proof && Object.hasOwn(COPIES, what) && copy(COPIES[what](now.proof)),
  };
}
