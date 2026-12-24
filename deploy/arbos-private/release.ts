// Turns the gate's and the agent's images into a release: the compose a private box is measured by, and its hash.
//
//   node deploy/arbos-private/release.ts <gate@sha256:…> <agent@sha256:…> <measurements.json> > private-release.json
//
// Writes server/private-box/release.json, which connectors trust, and prints the file the relay reads
// (ARBOS_PRIVATE_RELEASE). docs/arbos/PRIVATE-AGENTS.md says where the measurements come from.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

import { pinnedRelease } from "../../server/private-box/attest.ts";

type Json = string | number | boolean | null | Json[] | { [key: string]: Json };
const sorted = (value: Json): Json => Array.isArray(value) ? value.map(sorted)
  : value && typeof value === "object" ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, sorted(value[key]!)])) : value;
/** dstack measures these bytes: keys in order, no spaces. */
export const composeHash = (compose: Json) => createHash("sha256").update(JSON.stringify(sorted(compose))).digest("hex");

// dstack's gateway routes only to a machine with an identity from its KMS, and that KMS then knows the disk's key. So what
// the containers keep goes on a volume of its own, whose key is made here at each boot and never leaves this machine's
// memory. dstack runs this before it starts a container, and starts none if a line fails. Phala Cloud takes no script of
// ours that would run before Docker, so Docker is stopped, and must be, while its folders are put on that volume.
const seccomp = JSON.stringify(JSON.parse(readFileSync(new URL("../../connector/profiles/seccomp-omb-home.json", import.meta.url), "utf8")));
const PREPARE = `systemctl stop docker.socket || true
systemctl stop docker.service containerd.service
(umask 077; head -c 32 /dev/urandom > /run/arbos-disk.key)
zfs create -o encryption=aes-256-gcm -o keyformat=raw -o keylocation=file:///run/arbos-disk.key -o mountpoint=/var/volatile/arbos dstack/arbos
rm /run/arbos-disk.key
for name in docker containerd; do mkdir "/var/volatile/arbos/$name"; mount --bind "/var/volatile/arbos/$name" "/var/lib/$name"; done
if systemctl is-active --quiet docker.service containerd.service; then exit 1; fi
systemctl start containerd.service docker.service
printf %s '${seccomp}' > /run/arbos-seccomp.json
`;

// The agent's image is in a private registry, and the login comes from outside (docs/arbos/PRIVATE-AGENTS.md, "Two
// images"). Security: the host can put any text it likes in these values, and this runs as root. So each one is only ever
// an argument's value or the password's input, the registry is the measured image's own, and /run is memory, so nothing of
// the login is written to a disk. Docker then takes no image but the one the digest names.
const LOGIN = ["DSTACK_DOCKER_USERNAME", "DSTACK_DOCKER_PASSWORD", "DSTACK_DOCKER_REGISTRY"];
const login = (registry: string) => `test "$DSTACK_DOCKER_REGISTRY" = '${registry}'
export DOCKER_CONFIG=/run/arbos-docker
printf %s "$DSTACK_DOCKER_PASSWORD" | docker login --username="$DSTACK_DOCKER_USERNAME" --password-stdin '${registry}'
unset ${LOGIN.join(" ")}
`;

// The agent runs as its own user with no way back to root, so it reads neither the start file nor the gate's memory. It
// waits for that file, which the gate writes once the owner has opened the box and their files are back.
const START = "until [ -s /run/arbos/box.env ]; do sleep 1; done; set -a; . /run/arbos/box.env; set +a; exec setpriv --reuid=arbos --regid=arbos --init-groups --no-new-privs node dist-server/server-launcher.js";

/** A script as a compose file must hold it: Compose reads a single `$` as a variable of its own. */
export const inCompose = (script: string) => script.replaceAll("$", () => "$$");

/** Keeps every feature of the agent's server on models in a TEE (server/arbos/private-box.ts), and the engines it starts
 * from calling their makers. */
const PRIVATE = { ARBOS_PRIVATE: "1", PI_OFFLINE: "1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1" };

/** Each by its digest. The gate's source is public, and so is its image. The agent's are not. */
export interface Images { gate: string; agent: string }

/** Only the gate has dstack.sock: whoever reaches it can speak for the box. The gate never starts twice in one boot,
 * because a second start would have no owner beside the first owner's files. */
const containers = ({ gate, agent }: Images, relay: string) => JSON.stringify({
  services: {
    gate: {
      image: gate, user: "root", command: ["node", "/app/main.js"], environment: { ARBOS_PRIVATE_RELAY: relay }, ports: ["8443:8443"],
      volumes: ["/var/run/dstack.sock:/var/run/dstack.sock", "work:/work", "start:/run/arbos"], restart: "no", stop_grace_period: "5m", healthcheck: { disable: true },
    },
    agent: {
      image: agent, user: "root", command: ["sh", "-c", inCompose(START)], environment: { ARBOS_RELAY_URL: "http://gate:7700", ARBOS_RELAY_INTERNAL_HOST: "gate", ...PRIVATE },
      volumes: ["work:/work", "start:/run/arbos:ro"], restart: "unless-stopped",
      // Without both, the agent's inner sandbox stays off, and its shell can read its server's token (docs/arbos/BOX-PROVIDERS.md, section 3).
      security_opt: ["seccomp=/run/arbos-seccomp.json", "systempaths=unconfined"],
    },
  },
  volumes: { work: {}, start: {} },
});

/** Where a published box finds Arbos. */
export const RELAY = "https://relay.arbos.life";

/** The machine a box runs on, and the image of its gate is built on. */
export const MACHINE = { instance_type: "tdx.medium", vcpu: 2, memory_mb: 4_096, os_image: "dstack-0.6.7", disk_gb: 40 };

/** What a box and the builder of its gate have in common: a disk nobody can read, and nothing taken from the host. */
export const SETTINGS = {
  manifest_version: "3", runner: "docker-compose", pre_launch_script: PREPARE, features: ["kms", "tproxy-net"], allowed_envs: [] as string[],
  gateway_enabled: true, tproxy_enabled: true, kms_enabled: true, local_key_provider_enabled: false, no_instance_id: false,
  public_logs: false, public_sysinfo: false, public_tcbinfo: true, storage_fs: "zfs",
  // Signatures and Intel's statements expire by this clock, which would otherwise be the host's.
  secure_time: true,
  // An empty disk at every boot. Guests before 0.6.3 refuse to start with this.
  key_provider: "kms", requirements: { ephemeral_data_disk: true, platforms: ["dstack-tdx"] },
};

export function boxCompose(images: Images, relay: string) {
  // With its registry spelled out, as Docker reads it: a first part with a dot. The name goes into a root script.
  const registry = /^([a-z0-9-]+(?:\.[a-z0-9-]+)+)\/[\w./-]+@sha256:[0-9a-f]{64}$/.exec(images.agent)?.[1];
  if (!registry || !/^[\w./:-]+@sha256:[0-9a-f]{64}$/.test(images.gate)) throw new Error("Name both images by their digests, and the agent's with its registry: a tag can be moved to another image.");
  return { ...SETTINGS, name: "arbos-private-box", docker_compose_file: containers(images, relay), pre_launch_script: PREPARE + login(registry), allowed_envs: LOGIN };
}

if (import.meta.main) {
  const [gate = "", agent = "", measurements = ""] = process.argv.slice(2);
  const compose = boxCompose({ gate, agent }, RELAY), guests = JSON.parse(readFileSync(measurements, "utf8")) as unknown;
  const release = pinnedRelease({ compose_hash: composeHash(compose), guests });
  writeFileSync(new URL("../../server/private-box/release.json", import.meta.url), `${JSON.stringify(release, null, 2)}\n`);
  console.log(JSON.stringify({ compose_file: compose, compose_hash: release.compose_hash, instance_type: MACHINE.instance_type, os_image: MACHINE.os_image, disk_gb: MACHINE.disk_gb, usd_per_hour_micros: 150_000 }, null, 2));
}
