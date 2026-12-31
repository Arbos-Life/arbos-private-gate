// Checks an Arbos app for the Mac that somebody downloaded: whether all that runs before or outside of the jail of a private
// account (electron/arbos-jail/) is what is public in this folder. It runs nothing of the app, and needs a Mac and Node 24.
//
//   node deploy/arbos-private/check-app.mjs <Arbos.app> <Electron's zip> [<your own build of arbos-private-chats>]
//
// app-release.json beside it names the zip and its fingerprint. Without a build of your own the chats' program is not checked,
// and the answer is that not all was. It ends with 0 when all is as published, 1 when something is not, and 2 when not all
// was checked. An update can bring other code, so each version needs a check.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const TEAM = "25SCF3Q2AK", IDENTIFIER = "life.arbos.app";
/** The fuses of Electron that keep other code out, by their place among the fuses, and how each has to be. */
const FUSES = [[0, "0", "runs as plain Node"], [2, "0", "takes code from NODE_OPTIONS"], [3, "0", "lets a debugger in"], [4, "1", "does not check app.asar"], [5, "1", "runs code from outside of app.asar"]];
const FUSE_MARK = Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX");
/** What a plist of the app may say otherwise than Electron's: names, texts and the archive's fingerprint. */
const NAMES = new Set(["CFBundleDisplayName", "CFBundleExecutable", "CFBundleIconFile", "CFBundleIdentifier", "CFBundleName", "CFBundleShortVersionString", "CFBundleURLTypes", "CFBundleVersion",
  "ElectronAsarIntegrity", "LSApplicationCategoryType", "NSAppTransportSecurity", "NSHumanReadableCopyright", "NSMicrophoneUsageDescription"]);
const RIGHTS = ["com.apple.security.cs.allow-dyld-environment-variables", "com.apple.security.cs.allow-jit", "com.apple.security.cs.allow-unsigned-executable-memory", "com.apple.security.cs.disable-library-validation",
  "com.apple.security.device.audio-input"];
const ASAR = "Contents/Resources/app.asar", CHATS = "Contents/Resources/arbos-private-chats", CLOSED = "Contents/Resources/arbos-desktop-helper";
const FRAMEWORK = "Contents/Frameworks/Electron Framework.framework/Versions/A/Electron Framework";
/** What the app has besides Electron: the archive, two programs, and files that are no code. */
const OURS = new Set([ASAR, CHATS, CLOSED, "Contents/Resources/icon.icns", "Contents/Resources/licenses/OpenMausBot-LICENSE.txt", "Contents/Resources/licenses/OpenMausBot-NOTICE.txt"]);

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** A program without its signature, which each signer writes anew. Throws for one that has more than that at its end. */
export function unsigned(file) {
  const code = Buffer.from(file);
  if (code.length < 32 || code.readUInt32LE(0) !== 0xfeedfacf) throw new Error("is no program for one kind of Mac");
  let end = code.length;
  for (let at = 32, left = code.readUInt32LE(16); left; left--) {
    const kind = code.readUInt32LE(at), size = code.readUInt32LE(at + 4);
    if (size < 8) throw new Error("cannot be read");
    // Where the signature is a part of the last segment, that segment's size is another too.
    if (kind === 0x19 && code.toString("latin1", at + 8, at + 24).startsWith("__LINKEDIT\0")) { code.fill(0, at + 32, at + 40); code.fill(0, at + 48, at + 56); }
    if (kind === 0x1d) {
      end = code.readUInt32LE(at + 8);
      if (left !== 1 || end + code.readUInt32LE(at + 12) !== code.length) throw new Error("has more than a signature at its end");
      code.fill(0, at, at + size);
      code.writeUInt32LE(code.readUInt32LE(16) - 1, 16); code.writeUInt32LE(code.readUInt32LE(20) - size, 20);
    }
    at += size;
  }
  while (end && !code[end - 1]) end--;
  return code.subarray(0, end);
}

/** The files of an archive, as Electron finds them: `read(name)` gives the bytes, or throws. */
export function openAsar(file) {
  const all = fs.readFileSync(file), start = 8 + all.readUInt32LE(4), text = all.toString("utf8", 16, 16 + all.readUInt32LE(12)), header = JSON.parse(text);
  // Two entries of one name, or anything else that two readers could read in two ways, does not come out the same.
  if (JSON.stringify(header) !== text) throw new Error("has an unusual list of files");
  return (name) => {
    let entry = header;
    for (const part of name.split("/")) entry = entry?.files && Object.hasOwn(entry.files, part) ? entry.files[part] : null;
    if (!entry || entry.files) throw new Error("is missing");
    const from = start + Number(entry.offset);
    if (entry.link !== undefined || entry.unpacked || !Number.isSafeInteger(from) || !Number.isSafeInteger(entry.size) || from + entry.size > all.length) throw new Error("is not in the archive itself");
    return all.subarray(from, from + entry.size);
  };
}

/** Each file and link under `folder`, by name. A link is not followed. */
const filesIn = (folder, name = "") => fs.readdirSync(path.join(folder, name), { withFileTypes: true })
  .flatMap((entry) => entry.isDirectory() ? filesIn(folder, path.join(name, entry.name)) : [path.join(name, entry.name)]);
const plist = (file) => JSON.parse(execFileSync("/usr/bin/plutil", ["-convert", "json", "-o", "-", file], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }));

/** The Electron at `electron` is the official one. `team` is null only in the test, whose app nobody signed. */
export function checkApp({ app, electron, root, files, chats = null, team = TEAM }) {
  const wrong = [], open = [], at = (name) => path.join(app, name);
  const check = (what, work) => { try { work(); } catch (error) { wrong.push(`${what} ${error.message}`); } };
  const must = (holds, otherwise) => { if (!holds) throw new Error(otherwise); };

  // 1. The app's own code that runs outside of the jail, and that it is what starts.
  check("app.asar", () => {
    const read = openAsar(at(ASAR));
    for (const file of files) check(file, () => must(read(file).equals(fs.readFileSync(path.join(root, file))), "is not the published file"));
    check("package.json", () => {
      const { main, type, v8Flags } = JSON.parse(read("package.json").toString("utf8"));
      must(main === "electron/boot.mjs" && type === "module", `starts ${JSON.stringify(main)}, and not the launcher`);
      must(v8Flags === undefined, "changes how code is run");
    });
  });

  // 2. Electron, which runs that code, is the official one, and there is nothing else.
  // What signing adds: a list of fingerprints for each part, and Apple's ticket for the whole.
  const signature = (name) => /(^|\/)_CodeSignature\/CodeResources$/.test(name) || name === "Contents/CodeResources";
  const ourName = (name) => name.replaceAll("Electron Helper", "Arbos Helper").replace("Contents/MacOS/Electron", "Contents/MacOS/Arbos");
  const official = new Map(filesIn(electron).filter((name) => name !== "Contents/Resources/electron.icns" && !signature(name)).map((name) => [ourName(name), path.join(electron, name)]));
  const there = new Set(filesIn(app));
  // Electron's own demo, which starts only where there is no app: packing takes it out.
  if (!there.has("Contents/Resources/default_app.asar")) official.delete("Contents/Resources/default_app.asar");
  for (const name of there) if (!official.has(name) && !OURS.has(name) && !signature(name)) wrong.push(`${name} is not a part of Arbos that is known`);
  for (const name of OURS) check(name, () => must(there.has(name) && fs.lstatSync(at(name)).isFile(), "is missing"));
  for (const [name, file] of official) check(name, () => {
    must(there.has(name), "is missing");
    const link = fs.lstatSync(file).isSymbolicLink();
    must(fs.lstatSync(at(name)).isSymbolicLink() === link, "is not Electron's");
    if (link) return must(fs.readlinkSync(at(name)) === fs.readlinkSync(file), "leads elsewhere");
    let [ours, theirs] = [fs.readFileSync(at(name)), fs.readFileSync(file)];
    // The framework is looked at in any case: as Electron ships it, it lets other code in.
    if (name !== FRAMEWORK && ours.equals(theirs)) return;
    if (name.endsWith("Info.plist")) {
      const [mine, its] = [plist(at(name)), plist(file)];
      for (const key of new Set([...Object.keys(mine), ...Object.keys(its)])) must(NAMES.has(key) || JSON.stringify(mine[key]) === JSON.stringify(its[key]), `says something else for ${key}`);
      return;
    }
    [ours, theirs] = [unsigned(ours), unsigned(theirs)];
    if (name === FRAMEWORK) for (const code of [ours, theirs]) {
      const mark = code.indexOf(FUSE_MARK), from = mark + FUSE_MARK.length + 2;
      must(mark > 0 && code.indexOf(FUSE_MARK, mark + 1) < 0 && code[from - 2] === 1 && code[from - 1] > 5, "has unknown fuses");
      for (const [place, value, otherwise] of FUSES) {
        if (code === ours) must(String.fromCharCode(code[from + place]) === value, otherwise);
        code[from + place] = 0;
      }
    }
    must(ours.equals(theirs), "is not Electron's");
  });
  check("Contents/Info.plist", () => must(plist(at("Contents/Info.plist")).CFBundleExecutable === "Arbos", "starts another program"));

  // 3. The program that has the encrypted chats, which private-chats/core/build.sh builds.
  if (chats) check(CHATS, () => must(unsigned(fs.readFileSync(at(CHATS))).equals(unsigned(fs.readFileSync(chats))), "is not the program that you built, or yours was built with another Rust or Xcode"));
  else open.push("The program with the encrypted chats, arbos-private-chats. Build it with private-chats/core/build.sh and name it as the third file.");

  // 4. Arbos signed all of it, and gave it no other rights.
  if (team) check("The signature", () => {
    const run = (...args) => { try { return execFileSync("/usr/bin/codesign", args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }); } catch { throw new Error("is not Arbos', or the app was changed after it was signed"); } };
    const by = `anchor apple generic and certificate leaf[subject.OU] = "${team}"`;
    run("--verify", "--deep", "--strict", `-R=${by} and identifier "${IDENTIFIER}"`, app);
    run("--verify", "--strict", `-R=${by}`, at(CHATS));
    const rights = execFileSync("/usr/bin/plutil", ["-convert", "json", "-o", "-", "-"], { encoding: "utf8", input: run("-d", "--entitlements", "-", "--xml", app) });
    must(JSON.stringify(Object.keys(JSON.parse(rights)).sort()) === JSON.stringify(RIGHTS), "gives the app other rights than published");
  });
  return { wrong, open };
}

function main([app, zip, chats]) {
  if (process.platform !== "darwin" || !app || !zip) return void (console.error("On a Mac: node check-app.mjs <Arbos.app> <Electron's zip> [<your build of arbos-private-chats>]"), process.exitCode = 1);
  const root = fileURLToPath(new URL("../..", import.meta.url)), { electron, files } = JSON.parse(fs.readFileSync(new URL("./app-release.json", import.meta.url), "utf8"));
  if (!Object.values(electron).includes(sha256(fs.readFileSync(zip)))) return void (console.error(`${zip} is not the official Electron. Take the zip for your kind of Mac from https://github.com/electron/electron/releases:\n  ${Object.entries(electron).map(([name, sum]) => `${name}  ${sum}`).join("\n  ")}`), process.exitCode = 1);
  const at = fs.mkdtempSync(path.join(os.tmpdir(), "electron-"));
  try {
    execFileSync("/usr/bin/ditto", ["-x", "-k", zip, at]);
    const { wrong, open } = checkApp({ app: path.resolve(app), electron: path.join(at, "Electron.app"), root, files, chats });
    if (wrong.length) console.log(`DO NOT TRUST THIS APP. It is not what Arbos published:\n${wrong.map((line) => `  - ${line}`).join("\n")}`);
    else if (open.length) console.log(`NOT ALL WAS CHECKED. What was checked is what Arbos published. Left to check:\n${open.map((line) => `  - ${line}`).join("\n")}`);
    else console.log("THIS APP IS WHAT ARBOS PUBLISHED. All that a private account runs before or outside of the jail is the code in this folder.");
    console.log(`
What no check of the download can show:
  - whether that code is any good. It is here for anyone to read. The one built file, connector.js, comes out the same when it
    is built from its own source, https://github.com/Arbos-Life/arbos-private-gate.
  - what Arbos' closed code does. A private account runs it in the jail. An ordinary account runs it outside of the jail, and
    so does arbos-desktop-helper: on a Mac where one was used, that code could have done anything that your user may.
  - whether macOS, and its jail, do what Apple says.
  - the next version. Check again after each update.`);
    process.exitCode = wrong.length ? 1 : open.length ? 2 : 0;
  } finally { fs.rmSync(at, { recursive: true, force: true }); }
}
if (import.meta.main) main(process.argv.slice(2));
