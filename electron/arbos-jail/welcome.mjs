// The first screen on a Mac with no account yet. Security: the person chooses here, before anything of Arbos runs that is not
// public, so a private account starts in the jail and nothing of it was ever outside.
import { app, BrowserWindow, nativeTheme } from "electron";

import { APP_ACTION, LOOK_SCRIPT, ownPage } from "./page.mjs";
import { intlTag, t } from "./words.mjs";

/** `normal` goes on with an ordinary account, told whether the person asked to sign in. `secret` starts a private one. */
export async function welcome({ normal, secret }) {
  let win = null, done = false;
  const go = (work) => { if (done) return; done = true; app.off("activate", show); app.off("open-url", linked); work(); };
  /** A link that Arbos was opened with is for an ordinary account. */
  const linked = (event, url) => { event.preventDefault(); go(() => close(normal({ url }))); };
  // The app's window is there before this one goes, or the app would end with it.
  const close = (ready) => Promise.resolve(ready).finally(() => win?.destroy());
  app.on("open-url", linked);
  // On a Mac an app stays when its window is closed.
  app.on("window-all-closed", () => {});
  await app.whenReady();
  if (done) return;
  function show() {
    if (win) return void win.focus();
    win = new BrowserWindow({ width: 1040, height: 760, show: false, title: "Arbos", backgroundColor: nativeTheme.shouldUseDarkColors ? "#121212" : "#ffffff",
      webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true, webviewTag: false } });
    win.once("ready-to-show", () => win?.show());
    win.once("closed", () => { win = null; });
    win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
    win.webContents.on("will-navigate", (event, target) => {
      event.preventDefault();
      if (target === `${APP_ACTION}sign-in`) go(() => close(normal({ signIn: true })));
      if (target === `${APP_ACTION}private`) go(secret);
    });
    const { webContents } = win;
    void webContents.loadURL(ownPage({ kind: "sign-in", title: t("native.arbos.signIn.title"), note: t("native.arbos.signIn.note"), appName: "Arbos", dark: nativeTheme.shouldUseDarkColors, lang: intlTag(),
      actions: [{ action: "sign-in", label: t("native.arbos.signIn.button") }], below: [{ action: "private", label: t("native.arbos.signIn.private") }] })).then(() => webContents.executeJavaScript(LOOK_SCRIPT)).catch(() => {});
  }
  app.on("activate", show);
  show();
}
