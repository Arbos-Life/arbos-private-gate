// Bundles the gate (main.js and snapshot.js) and the owner's connector into dist-server/private-box. This is the one
// place that does, because the same source must give the same bytes to whoever checks them.
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

await build({
  absWorkingDir: fileURLToPath(new URL("../../", import.meta.url)),
  entryPoints: ["main", "snapshot", "connector"].map((name) => `server/private-box/${name}.ts`),
  outbase: "server", outdir: "dist-server",
  bundle: true, platform: "node", target: "node20", format: "esm",
  minifyWhitespace: true, minifySyntax: true, lineLimit: 500,
  // Some packages are CommonJS and require Node's own modules, which an ESM bundle reaches only through a require of its own.
  banner: { js: 'import { createRequire as __ombCreateRequire } from "node:module";\nconst require = __ombCreateRequire(import.meta.url);' },
  logLevel: "info",
});
