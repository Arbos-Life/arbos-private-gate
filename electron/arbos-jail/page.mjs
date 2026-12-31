// The app's own screens, as addresses that need no file and no network. They have no script.
import fs from "node:fs";

/** The app's own pages, and the box's page in the app, ask the app for something by going to an address under this.
 * The name can never resolve, and the request is stopped before it leaves. */
export const APP_ACTION = "https://app.arbos.invalid/";

export const escapeText = (value) => String(value).replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

export const TWIN_MARK = fs.readFileSync(new URL("../arbos-twin.svg", import.meta.url), "utf8");

const PAGE_CSS = `
main>svg{display:block;margin:0 auto 12px}
body{margin:0;display:grid;place-items:center;min-height:100vh;background:var(--app);color:var(--ink);font:15px/22px -apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;user-select:none}
main{transition:opacity .18s ease;max-width:380px;padding:32px;text-align:center;overflow-wrap:anywhere}
h1{margin:0;font-size:20px;font-weight:600;line-height:1.3;letter-spacing:-.01em}
p{margin:8px 0 0;color:var(--secondary);text-wrap:balance}
@keyframes ab-wait{from{visibility:hidden}to{visibility:visible}}
.waiting{animation:ab-wait 5s step-end backwards}
nav{display:flex;justify-content:center;flex-wrap:wrap;gap:8px;margin-top:20px}
a,summary{border-radius:999px;color:var(--ink);text-decoration:none;font-weight:600;line-height:20px;transition:opacity .12s ease,transform .05s ease}
nav a,.copy a{padding:7px 16px;border:1px solid var(--line);background:var(--raised)}
nav a:first-child{border-color:var(--ink);background:var(--ink);color:var(--app)}
.below{gap:4px 16px;margin-top:12px}
.below a,.below a:first-child,summary{padding:4px 8px;border:0;background:none;color:var(--secondary);font-size:13px;font-weight:500}
.below a:hover,summary:hover{color:var(--ink);opacity:1}
.back{position:fixed;top:12px;inset-inline-start:12px;display:grid;place-items:center;width:32px;height:32px}
.back:hover{background:var(--line);opacity:1}
.back svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.back:dir(rtl) svg{transform:scaleX(-1)}
.copy{display:grid;gap:12px;justify-items:center;margin-top:20px;padding:16px;border:1px solid var(--line);border-radius:16px}
.copy code{font:11.5px/20px ui-monospace,Menlo,Consolas,monospace;user-select:all;cursor:text}
.copy a{display:inline-flex;align-items:center;gap:6px}
.copy a svg{width:14px;height:14px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.status{margin-top:16px;color:var(--ink);font-weight:600}
.steps{position:relative;display:grid;gap:14px;width:316px;margin:22px auto 0;padding:0;list-style:none;text-align:start}
.steps li{position:relative;display:grid;grid-template-columns:20px 1fr;column-gap:12px;min-height:40px;color:var(--secondary);opacity:.55;transition:opacity .3s ease,color .3s ease}
.steps li.now,.steps li.done{color:var(--ink);opacity:1}
.steps i{position:relative;box-sizing:border-box;width:20px;height:20px;margin-top:1px;border:1.5px solid var(--line);border-radius:50%}
.steps .now i{border-top-color:var(--ink);animation:ab-turn .9s linear infinite}
.steps .done i{border-color:transparent;background:color-mix(in srgb,var(--good) 16%,transparent);animation:ab-land .35s cubic-bezier(.2,.9,.3,1.2) backwards}
.steps i svg{position:absolute;inset:3px -1.5px -1.5px 3px;width:11px;height:11px;fill:none;stroke:var(--good);stroke-width:3;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:24;animation:ab-tick .35s .12s ease-out backwards}
.steps li:not(:last-child)::after{content:"";position:absolute;inset-inline-start:9.25px;top:25px;bottom:-11px;width:1.5px;border-radius:1px;background:linear-gradient(var(--good),var(--good)) top/100% 0 no-repeat var(--line);transition:background-size .45s ease}
.steps li.done::after{background-size:100% 100%}
.steps small{display:block;color:var(--secondary);font-size:12px;line-height:18px;animation:ab-show .4s .15s ease-out backwards}
.steps dl{display:grid;grid-template-rows:1fr;margin:0;animation:ab-grow .5s cubic-bezier(.2,.8,.2,1) backwards}
.steps dl>div{min-height:0;overflow:hidden}
.steps dl>div>div{display:grid;grid-template-columns:88px 1fr;margin:0;color:var(--secondary);font-size:12px;line-height:19px;animation:ab-lock .5s calc(var(--d) + .55s) ease-out backwards}
.steps dt,.steps code span{animation:ab-rise .4s var(--d) ease-out backwards}
.steps dd{margin:0}
.steps code{display:flex;gap:7px;height:19px;overflow:hidden;font:11px/19px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.steps code b{font-weight:400;white-space:pre;animation:ab-roll calc(.5s + var(--i)*.12s) var(--d) cubic-bezier(.16,.9,.3,1) backwards}
@keyframes ab-turn{to{transform:rotate(1turn)}}
@keyframes ab-land{from{transform:scale(.6);opacity:0}}
@keyframes ab-tick{from{stroke-dashoffset:24}}
@keyframes ab-grow{from{grid-template-rows:0fr}}
@keyframes ab-rise{from{opacity:0;transform:translateY(6px)}}
@keyframes ab-roll{from{transform:translateY(-114px)}}
@keyframes ab-lock{from{color:var(--good)}}
@keyframes ab-show{from{opacity:0;clip-path:inset(0 100% 0 0)}to{clip-path:inset(0)}}
.fine{margin-top:20px;font-size:12px;line-height:17px;white-space:pre-line}
.twin-float,.twin-eyes{transition:translate .2s ease-out}
.twin-float{translate:calc(var(--x,0)*1px) calc(var(--y,0)*.6px)}
.twin-eyes{translate:calc(var(--x,0)*3.6px) calc(var(--y,0)*2.6px)}
details{margin-top:12px}
summary{display:inline-block;list-style:none;cursor:default}
summary::-webkit-details-marker{display:none}
summary::after{content:"";display:inline-block;width:5px;height:5px;margin-inline-start:7px;border:solid currentColor;border-width:0 1.5px 1.5px 0;transform:translateY(-3px) rotate(45deg)}
details[open] summary::after{transform:translateY(0) rotate(225deg)}
.more{display:grid;margin-top:8px;border:1px solid var(--line);border-radius:14px;overflow:hidden;text-align:start}
.more a{padding:10px 16px;border-radius:0;font-weight:500}
.more a+a{border-top:1px solid var(--line)}
.more a:hover{background:var(--line);opacity:1}
.more a:active{transform:none}
.more small{display:block;color:var(--secondary);font-size:12px;font-weight:400;line-height:17px}
a:hover{opacity:.88}
a:active{transform:scale(.98)}
:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
@media(prefers-reduced-motion:reduce){svg *,.steps *{animation:none!important;transition:none!important;translate:none!important}a,summary{transition:none}a:active{transform:none}}`;

export const COPY = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="3"/><path d="M5 15a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2"/></svg>';
export const DONE = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 13l5 5L20 7"/></svg>';

/** A long hex value as its first 16 digits and its last 8, in three reels of eight that roll in over other digits of the same value:
 * nothing that goes past is made up. One reel for each digit would be 24 moving layers a value, too many for a busy Mac. */
const rolling = (value) => {
  const [first, second, last] = [0, 8, value.length - 8].map((from, i) => `<b style="--i:${i}">${Array.from({ length: 7 }, (_, line) => (value + value).slice((from + line * 11) % value.length).slice(0, 8)).join("\n")}</b>`);
  return `<code dir="ltr" role="img" aria-label="${value}">${first}${second}<span>…</span>${last}</code>`;
};

/** The steps of a wait as `[class, HTML]`: those before `at` are done, that one is under way. A step's `note` is there
 * once it is done, and so are its `proofs`, each a label and the hex value that was checked. */
const rows = ({ at, list }) => list.map(({ now, done, note, proofs }, i) => i < at
  ? ["done", `<i>${DONE}</i><span>${escapeText(done)}${note ? `<small>${escapeText(note)}</small>` : ""}${proofs?.length ? `<dl><div>${proofs.map(([label, value], line) => `<div style="--d:${(.1 + line * .12).toFixed(2)}s"><dt>${escapeText(label)}</dt><dd>${rolling(value)}</dd></div>`).join("")}</div></dl>` : ""}</span>`]
  : [i === at ? "now" : "", `<i></i><span>${escapeText(now)}</span>`]);
/** What brings a page that shows such steps up to date in place: drawn again, everything on it would start its movement over. */
export const stepScript = (steps) => `document.querySelectorAll(".steps li").forEach((row, i) => { const [name, html] = ${JSON.stringify(rows(steps))}[i]; if (row.className !== name) { row.className = name; row.innerHTML = html; } })`;

/** The twin looks toward the pointer, as the agents in the app do. */
export const LOOK_SCRIPT = `{ const twin = document.querySelector(".twin-eyes")?.ownerSVGElement, look = (x, y) => { twin.style.setProperty("--x", x); twin.style.setProperty("--y", y); };
if (twin) { addEventListener("mousemove", ({ clientX, clientY }) => { const at = twin.getBoundingClientRect(), x = clientX - at.x - at.width / 2, y = clientY - at.y - at.height * .6, far = Math.hypot(x, y) + 40; look(x / far, y / far); });
document.documentElement.addEventListener("mouseleave", () => look(0, 0)); } }`;

/** Takes the page off softly, before the agent's own takes its place. */
export const FADE_SCRIPT = 'document.querySelector("main").style.opacity = 0';

/** `actions` are the buttons, the first one filled. Quieter are `below`, small links under them, and `more`, a list that opens
 * under its `label`, each with a `note` where its name is not enough. `back` is an arrow in the corner. `copy` is a text to
 * select, with its button, `status` a line on how things stand, `steps` what a wait has done and does, and `fine` the small print under the buttons. `still` keeps the twin at rest,
 * for a page that is drawn again while the person reads it. */
export function ownPage({ kind, title, note = "", status = "", copy = null, steps = null, actions = [], below = [], more = null, fine = "", back = null, still = false, image = null, dark, lang, appName }) {
  const [app, front, soft, line, raised, good] = dark ? ["#121212", "#fcfcfc", "#fcfcfc99", "#fcfcfc33", "#2a2a2a", "#4ac26b"] : ["#ffffff", "#111111", "#11111199", "#1111111f", "#f6f6f6", "#1a7f37"];
  const link = ({ action, label, note }) => `<a href="${APP_ACTION}${action}">${escapeText(label)}${note ? `<small>${escapeText(note)}</small>` : ""}</a>`;
  return `data:text/html;charset=utf-8,${encodeURIComponent(`<!doctype html><html lang="${escapeText(lang)}"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:"><title>${escapeText(appName)}</title>
<style>:root{color-scheme:${dark ? "dark" : "light"};--app:${app};--ink:${front};--secondary:${soft};--line:${line};--raised:${raised};--good:${good};--repeat:${still ? "0" : "infinite"}}${PAGE_CSS}</style>
<body>${back ? `<a class="back" href="${APP_ACTION}${back.action}" aria-label="${escapeText(back.label)}"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 5l-7 7 7 7"/></svg></a>` : ""}<main dir="auto">${image
    ? `<img alt="" width="232" height="232" style="display:block;margin:0 auto 16px;border-radius:12px;background:#fff" src="data:image/svg+xml;base64,${Buffer.from(image).toString("base64")}">`
    : TWIN_MARK}
<h1 tabindex="0">${escapeText(title)}</h1>
${note ? `<p${kind === "opening" ? ' class="waiting"' : ""}>${escapeText(note)}</p>` : ""}${copy ? `<div class="copy"><code dir="ltr">${escapeText(copy.text)}</code><a role="button" href="${APP_ACTION}${copy.action}">${copy.done ? DONE : COPY}${escapeText(copy.label)}</a></div>` : ""}
${steps ? `<ol class="steps" aria-live="polite">${rows(steps).map(([name, html]) => `<li class="${name}">${html}</li>`).join("")}</ol>` : ""}${status ? `<p class="status" role="status">${escapeText(status)}</p>` : ""}${actions.length ? `<nav>${actions.map(link).join("")}</nav>` : ""}${fine ? `<p class="fine">${escapeText(fine)}</p>` : ""}${below.length ? `<nav class="below">${below.map(link).join("")}</nav>` : ""}
${more ? `<details><summary>${escapeText(more.label)}</summary><div class="more">${more.actions.map(link).join("")}</div></details>` : ""}</main></body></html>`)}`;
}
