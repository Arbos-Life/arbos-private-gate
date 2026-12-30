// Builds the gate's image inside a TDX machine, which signs what it built and from which source. So nobody has to trust
// whoever publishes the image, and the image need not come out the same twice (docs/arbos/PRIVATE-AGENTS.md).
//
//   node deploy/arbos-private/build.ts compose <https git url> <commit> > builder.json
//   node deploy/arbos-private/build.ts check   <https git url> <commit> <gate@sha256:…> <agent@sha256:…> <browser@sha256:…> <tools@sha256:…> <proof.json> <measurements.json>
//
// The source is the public tree that export.ts writes. Of the agent's three images, `check` proves only that the release names them.
//
// `measurements.json` lists the {mrtd, rtmr0, rtmr1, rtmr2} of MACHINE. Whoever checks must compute them with dstack-mr:
// measurements taken from the publisher would let the publisher run a guest that signs anything.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

import { boxEvidenceSchema, pinnedRelease, verifyProgram, type BoxEvidence, type QuoteVerifier } from "../../server/private-box/attest.ts";
import { boxCompose, inCompose, MACHINE, measuredHash, RELAY, SETTINGS, type Images } from "./release.ts";

const DOCKER = "docker:29-dind@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c";
const NODE = "node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202";

// Git checks what it fetched against the commit's own hash, so the host of the source is not trusted either.
const BUILD = `set -eu
dockerd-entrypoint.sh dockerd &
tries=0
until docker info > /dev/null 2>&1; do tries=$((tries + 1)); test "$tries" -lt 120; sleep 1; done
git init -q /src && cd /src
git fetch -q --depth 1 "$SOURCE" "$COMMIT"
git checkout -q --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = "$COMMIT"
docker buildx build --provenance=false --metadata-file /out/build.json --output type=oci,dest=/out/image.tar -f deploy/arbos-private/Dockerfile .
`;

/** What the builder puts in its quote. The source needs no line: it is in the compose the machine measures. */
export const imageReportData = (digest: string): Buffer => createHash("sha512").update(`arbos/private-image/v1\n${digest}`).digest();

// Plain JavaScript in the compose itself, so that it is measured and rests on nothing the build made but the digest.
const SERVE = `const { createReadStream, readFileSync } = require("node:fs"), http = require("node:http");
const digest = JSON.parse(readFileSync("/out/build.json", "utf8"))["containerimage.digest"];
const report_data = require("node:crypto").createHash("sha512").update("arbos/private-image/v1\\n" + digest).digest("hex");
http.request({ socketPath: "/var/run/dstack.sock", path: "/GetQuote", method: "POST", headers: { "content-type": "application/json" } }, async (res) => {
  let text = "";
  for await (const chunk of res) text += chunk;
  if (res.statusCode !== 200) throw new Error("The TDX module gave no quote.");
  const { quote, event_log } = JSON.parse(text), proof = JSON.stringify({ v: 1, quote, event_log });
  http.createServer((req, out) => {
    if (req.url === "/proof.json") return out.end(proof);
    if (req.url === "/image.tar") return createReadStream("/out/image.tar").pipe(out);
    out.writeHead(404).end();
  }).listen(8080);
}).end(JSON.stringify({ report_data }));
`;

export function builderCompose(source: string, commit: string) {
  if (!/^https:\/\/[\w./-]+$/.test(source)) throw new Error("Name the source by a public https address.");
  if (!/^[0-9a-f]{40}$/.test(commit)) throw new Error("Name the commit by its full hash: a branch or tag can be moved.");
  // The private disk too: nobody may change what is built while it lies there. The log holds no secret.
  return { ...SETTINGS, name: "arbos-private-build", public_logs: true, docker_compose_file: JSON.stringify({
    services: {
      // Docker inside Docker needs `privileged`. The Dockerfile's steps do not run with it.
      build: { image: DOCKER, privileged: true, entrypoint: ["sh", "-c", inCompose(BUILD)], environment: { SOURCE: source, COMMIT: commit }, volumes: ["out:/out"], restart: "no" },
      serve: { image: NODE, command: ["node", "-e", inCompose(SERVE)], volumes: ["/var/run/dstack.sock:/var/run/dstack.sock", "out:/out:ro"], ports: ["8080:8080"],
        depends_on: { build: { condition: "service_completed_successfully" } }, restart: "no" },
    },
    volumes: { out: {} },
  }) };
}

/** Resolves only when a genuine TDX machine built the gate's image from `commit`, and `release` is a box of these images. */
export async function checkBuild(claim: { source: string; commit: string; images: Images; proof: BoxEvidence; guests: unknown; release: unknown }, verify?: QuoteVerifier): Promise<void> {
  const release = measuredHash(boxCompose(claim.images, RELAY), 8443), digest = claim.images.gate.split("@")[1]!;
  await verifyProgram(claim.proof, imageReportData(digest), pinnedRelease({ compose_hash: measuredHash(builderCompose(claim.source, claim.commit), 8080), guests: claim.guests }), verify);
  const pinned = pinnedRelease(claim.release), measured = pinnedRelease({ ...pinned, guests: claim.guests }).guests;
  if (pinned.compose_hash !== release) throw new Error("The release this source pins is not a box of those images.");
  // Security: a guest of the publisher's own could claim to run any program.
  if (!pinned.guests.every((guest) => measured.some((known) => isDeepStrictEqual(guest, known)))) throw new Error("The release this source pins trusts a guest image that is not among your measurements.");
}

/** Throws unless the source in `root` is the built commit's, but for the release that names its image. A release always
 * comes after the commit it was built from, and that commit could be another than the one a reader looks at. */
export function checkSource(root: string, commit: string): void {
  // Security: Git would report a file that only the built commit has as a rename to release.json, and hide it.
  const changed = execFileSync("git", ["-C", root, "diff", "--no-renames", "--ignore-submodules=none", "--name-only", commit, "--"], { encoding: "utf8" }).trim();
  if (changed && changed !== "server/private-box/release.json") throw new Error(`This source is not the one that was built. These files differ:\n${changed}`);
}

if (import.meta.main) {
  const [command, source = "", commit = "", gate = "", agent = "", browser = "", tools = "", proof = "", guests = ""] = process.argv.slice(2);
  const json = (path: string | URL) => JSON.parse(readFileSync(path, "utf8")) as unknown;
  if (command === "compose") console.log(JSON.stringify({ compose_file: builderCompose(source, commit), ...MACHINE }, null, 2));
  else if (command === "check") {
    checkSource(fileURLToPath(new URL("../../", import.meta.url)), commit);
    await checkBuild({ source, commit, images: { gate, agent, browser, tools }, proof: boxEvidenceSchema.parse(json(proof)), guests: json(guests), release: json(new URL("../../server/private-box/release.json", import.meta.url)) });
    console.log(`${gate} was built from this source, and this source pins a box of it and ${agent}. This holds if you computed ${guests} yourself, for ${MACHINE.os_image} on ${MACHINE.instance_type}. Nothing here says what is inside the agent's image.`);
  } else throw new Error("Use `compose` or `check`.");
}
