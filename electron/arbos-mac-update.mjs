import fs from "node:fs";
import { homedir } from "node:os";
import { posix as path } from "node:path";
import { isNewerVersion } from "./newer-version.mjs";

export function macFeed(arch) {
  if (arch !== "arm64" && arch !== "x64") throw new Error("Unsupported Mac architecture");
  return `https://arbos.life/updates/mac/stable-${arch}.json`;
}

// Squirrel.Mac can request a privileged ShipIt helper during checkForUpdates when the bundle or its parent isn't writable.
export function macInstallMode(executable = process.execPath, home = homedir(), files = fs) {
  let bundle;
  try {
    bundle = path.resolve(files.realpathSync(executable), "../../..");
    if (!bundle.endsWith(".app")) return "outside";
    if (!bundle.startsWith("/Applications/") && !bundle.startsWith(path.join(files.realpathSync(home), "Applications") + "/")) return "outside";
  } catch {
    return "outside";
  }
  try {
    files.accessSync(bundle, fs.constants.W_OK | fs.constants.X_OK);
    files.accessSync(path.dirname(bundle), fs.constants.W_OK | fs.constants.X_OK);
    return "automatic";
  } catch {
    return "confirm";
  }
}

// Only the version informs the menu. The native updater fetches its own feed and verifies the signed app.
async function updateAvailable(url, version, fetchImpl) {
  const response = await fetchImpl(url, { redirect: "error", credentials: "omit", signal: AbortSignal.timeout(15_000) });
  if (!response.ok || !response.body) throw new Error("Mac feed unavailable");
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > 64 * 1024) throw new Error("Oversized Mac feed");
    chunks.push(chunk);
  }
  const latest = JSON.parse(Buffer.concat(chunks).toString("utf8"))?.currentRelease;
  if (typeof latest !== "string" || !/^\d{1,9}\.\d{1,9}\.\d{1,9}$/.test(latest)) throw new Error("Invalid Mac release");
  return isNewerVersion(latest, version);
}

/** While `cautious` says so, no version is downloaded before the person agreed: a private account rests on this app's own checks. */
export function startMacUpdates({ updater, arch, version, t, refresh, ask, schedule = globalThis, installMode = macInstallMode, cautious = () => false, fetchImpl = fetch }) {
  let stopped = false;
  let phase = "idle";
  let manual = false;
  let confirming = false;
  let watchdog;
  const set = (value) => {
    if (stopped) return;
    phase = value;
    refresh();
  };
  const finish = (result) => {
    schedule.clearTimeout(watchdog);
    const notify = manual && !stopped;
    manual = false;
    set(result);
    if (notify) void ask({ message: t(result === "failed" ? "native.arbos.update.failed" : "settings.updates.latest"), buttons: [t("common.ok")] });
  };
  const restart = async () => {
    if (stopped || confirming || phase !== "ready") return;
    confirming = true;
    try {
      const { response } = await ask({
        message: t("native.arbos.update.ready"),
        detail: t("native.arbos.update.restartDetail"),
        buttons: [t("native.update.notNow"), t("settings.updates.restart")], defaultId: 0, cancelId: 0,
      });
      if (!stopped && response === 1 && phase === "ready") updater.quitAndInstall();
    } catch {
      finish("failed");
    } finally {
      confirming = false;
    }
  };
  const check = async (requested = false) => {
    if (stopped || confirming) return;
    if (phase === "ready") return requested ? restart() : undefined;
    if (phase === "checking" || phase === "downloading") return;
    const mode = installMode();
    if (mode === "outside") {
      if (requested) await ask({ message: t("native.arbos.update.move"), buttons: [t("common.ok")] });
      return;
    }
    manual = requested;
    set("checking");
    try {
      const url = macFeed(arch);
      if (mode !== "automatic" || cautious()) {
        const available = await updateAvailable(url, version, fetchImpl);
        if (stopped) return;
        if (!available) return finish("idle");
        if (!requested) return set("available");
        const { response } = await ask({
          message: t("native.arbos.update.available"),
          detail: mode === "automatic" ? t("native.arbos.update.private") : t("native.arbos.update.permission"),
          buttons: [t("native.update.notNow"), t("native.arbos.update.download")], defaultId: 0, cancelId: 0,
        });
        if (stopped) return;
        if (response !== 1 || installMode() === "outside") {
          manual = false;
          return set("available");
        }
      }
      updater.setFeedURL({ url, serverType: "json" });
      watchdog = schedule.setTimeout(() => finish("failed"), 30 * 60_000);
      updater.checkForUpdates();
    } catch {
      finish("failed");
    }
  };
  updater.on("error", () => finish("failed"));
  updater.on("update-not-available", () => finish("idle"));
  updater.on("update-available", () => set("downloading"));
  updater.on("update-downloaded", () => {
    schedule.clearTimeout(watchdog);
    set("ready");
    if (manual) void restart();
    manual = false;
  });

  const first = schedule.setTimeout(check, 20_000);
  const timer = schedule.setInterval(check, 4 * 60 * 60_000);
  return {
    item() {
      const labels = {
        available: "native.arbos.update.available", checking: "settings.updates.checking", downloading: "native.arbos.update.downloading",
        ready: "native.arbos.update.install", idle: "settings.updates.check", failed: "native.arbos.update.retry",
      };
      return { label: t(labels[phase]), enabled: phase !== "checking" && phase !== "downloading", click: () => check(true) };
    },
    stop() {
      stopped = true;
      schedule.clearInterval(timer);
      schedule.clearTimeout(first);
      schedule.clearTimeout(watchdog);
    },
  };
}
