// The desktop app's entry (package.json "main"). The first to say what runs is arbos-jail/start.mjs, which shuts the rest in for a
// private account. Security: nothing but it, and what is public, is loaded before that.
// Then Node's compile cache for this process (main-compile-cache.mjs), then the app itself. main.mjs is one static module
// graph, compiled as it loads, so the cache must be on before it.
import module from "node:module";
import path from "node:path";
import { app } from "electron";

import { start } from "./arbos-jail/start.mjs";

// package.json names the package, not the product; the menu and the credential store's entry take this name. The entry's is
// taken once, when Electron is ready, which the first screen waits for: what is kept under another name does not open again.
app.setName("Arbos");
// The earlier Arbos Mac app keeps its updates in `Application Support/arbos`, and macOS folds case: this app keeps its
// own settings beside it, not in it. A run given its own --user-data-dir (the benchmarks) keeps that.
if (!app.commandLine.hasSwitch("user-data-dir")) app.setPath("userData", path.join(app.getPath("appData"), "Arbos App"));

/** The rest of the app. `asked` is what the person did on the first screen. */
async function rest(asked) {
  const { mainCompileCacheDir, settleCompileCache } = await import("./main-compile-cache.mjs");
  const root = mainCompileCacheDir({ packaged: app.isPackaged, userData: app.getPath("userData"), resourcesPath: process.resourcesPath });
  let enabled = false;
  if (root) {
    try {
      enabled = module.enableCompileCache(root).status === module.constants.compileCacheStatus.ENABLED;
    } catch {
    }
  }

  // The Arbos app or upstream's local-first one: decided here, once, so neither loads a line of the other.
  const { arbosDesktopMode } = await import("./arbos-desktop.mjs");
  // Electron (43) holds the ready event until this module has finished, so the shell, which waits for ready, is not awaited.
  if (arbosDesktopMode({ packaged: app.isPackaged, env: process.env })) (await import("./arbos-shell.mjs")).startArbosShell(asked).catch((error) => { console.error(error); app.exit(1); });
  else await import("./main.mjs");

  if (enabled) setTimeout(() => settleCompileCache({ module, root }), 10_000).unref();
}
await start(rest);
