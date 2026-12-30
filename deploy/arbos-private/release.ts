// Turns the gate's image and the agent's three into a release: the compose a private box is measured by, and its hash.
//
//   node deploy/arbos-private/release.ts <gate@sha256:…> <agent@sha256:…> <browser@sha256:…> <tools@sha256:…> <measurements.json> > private-release.json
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

// The box opens with what a first chat needs. The rest of the agent's image is still being downloaded then, and goes into the
// running container piece by piece, so nothing restarts under a chat. Each piece is named by its digest, here in the measured
// script. A piece that fails is taken from the start again: copying a file twice changes nothing. The agent cannot lead the
// copy astray, because it runs without root and the pieces hold no folder that it may write to
// (deploy/arbos-box/Dockerfile.pieces). The gate has no part in this, and is as strict before as after.
const REST = (pieces: Record<string, string>) => `(
set -o pipefail
until agent="$(docker ps -q --filter label=com.docker.compose.service=agent)" && [ "$agent" ]; do sleep 1; done
bring() {
  docker pull -q "$2" || return
  docker rm -f arbos-piece
  docker create --name arbos-piece "$2" none && docker cp arbos-piece:/rest/. - | docker cp - "$agent:/" || return
  docker exec -u 0 "$agent" rm -f "/usr/local/share/arbos/arriving/$1" || return
  docker rm arbos-piece; docker rmi "$2"; true
}
${Object.entries(pieces).map(([name, image]) => `until bring ${name} '${image}'; do sleep 5; done`).join("\n")}
) > /dev/null 2>&1 &
`;

// The agent runs as its own user with no way back to root, so it reads neither the start file nor the gate's memory. It
// waits for that file, which the gate writes once the owner has opened the box and their files are back.
// The door reads what the agent sends to the web, so the agent's programs have to take the door's certificate. A port
// the owner allowed, which is not the web, still shows its own.
const START = "until [ -s /run/arbos/box.env ]; do sleep 0.2; done; cat /run/arbos/door.crt >> /etc/ssl/certs/ca-certificates.crt; set -a; . /run/arbos/box.env; set +a; exec setpriv --reuid=arbos --regid=arbos --init-groups --no-new-privs node dist-server/server-launcher.js";

/** A script as a compose file must hold it: Compose reads a single `$` as a variable of its own. */
export const inCompose = (script: string) => script.replaceAll("$", () => "$$");

/** Keeps every feature of the agent's server on models in a TEE (server/arbos/private-box.ts), and the engines it starts
 * from calling their makers. */
const PRIVATE = { ARBOS_PRIVATE: "1", PI_OFFLINE: "1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1" };

/** The agent's one way out (server/private-box/door.ts). Each program looks for its certificates under a name of its own. */
const CERTIFICATES = "/etc/ssl/certs/ca-certificates.crt";
const DOOR = { HTTPS_PROXY: "http://gate:7701", HTTP_PROXY: "http://gate:7701", NO_PROXY: "gate,localhost,127.0.0.1,::1", NODE_USE_ENV_PROXY: "1", NODE_EXTRA_CA_CERTS: CERTIFICATES, SSL_CERT_FILE: CERTIFICATES, CURL_CA_BUNDLE: CERTIFICATES,
  // The door hands a file over once it has all of it, and these give up after 15 and 30 seconds without a byte.
  PIP_DEFAULT_TIMEOUT: "600", UV_HTTP_TIMEOUT: "600" };

/** Each by its digest. The gate's source is public, and so is its image. The agent's are not. */
export interface Images { gate: string; agent: string; browser: string; tools: string }

/** Only the gate has dstack.sock: whoever reaches it can speak for the box. The gate never starts twice in one boot,
 * because a second start would have no owner beside the first owner's files. */
const containers = ({ gate, agent }: Images, relay: string) => JSON.stringify({
  services: {
    gate: {
      image: gate, user: "root", command: ["node", "/app/main.js"], environment: { ARBOS_PRIVATE_RELAY: relay }, ports: ["8443:8443"],
      volumes: ["/var/run/dstack.sock:/var/run/dstack.sock", "work:/work", "start:/run/arbos"], networks: ["outside", "inside"],
      // It is on both networks, and must not carry what the agent addresses to the other one.
      sysctls: { "net.ipv4.ip_forward": "0" }, restart: "no", stop_grace_period: "5m", healthcheck: { test: ["NONE"] },
    },
    agent: {
      image: agent, user: "root", command: ["sh", "-c", inCompose(START)], environment: { ARBOS_RELAY_URL: "http://gate:7700", ARBOS_RELAY_INTERNAL_HOST: "gate", ...PRIVATE, ...DOOR },
      // Security: this is what makes the agent's own honesty beside the point. It has no route but to the gate.
      networks: ["inside"], cap_drop: ["NET_RAW"], volumes: ["work:/work", "start:/run/arbos:ro"], restart: "unless-stopped",
      // Without both, the agent's inner sandbox stays off, and its shell can read its server's token (docs/arbos/BOX-PROVIDERS.md, section 3).
      security_opt: ["seccomp=/run/arbos-seccomp.json", "systempaths=unconfined"],
    },
  },
  // `internal` gives no route out and no name server. With `inhibit_ipv4` the machine itself has no address on it either.
  networks: { outside: {}, inside: { internal: true, enable_ipv6: false, driver_opts: { "com.docker.network.bridge.inhibit_ipv4": "true" } } },
  volumes: { work: {}, start: {} },
});

/** Where a published box finds Arbos. */
export const RELAY = "https://relay.arbos.life";

/** The machine a box runs on, and the image of its gate is built on. */
export const MACHINE = { instance_type: "tdx.medium", vcpu: 2, memory_mb: 4_096, os_image: "dstack-0.6.7", disk_gb: 40 };

/** What a box and the builder of its gate have in common: a disk nobody can read, and nothing taken from the host. */
export const SETTINGS = {
  manifest_version: "3", runner: "docker-compose", pre_launch_script: PREPARE, features: ["kms", "tproxy-net"], allowed_envs: [] as string[],
  gateway_enabled: true, kms_enabled: true, local_key_provider_enabled: false, no_instance_id: false,
  public_logs: false, public_sysinfo: false, public_tcbinfo: true, storage_fs: "zfs",
  // Signatures and Intel's statements expire by this clock, which would otherwise be the host's.
  secure_time: true,
  // An empty disk at every boot. Guests before 0.6.3 refuse to start with this.
  key_provider: "kms", requirements: { ephemeral_data_disk: true, platforms: ["dstack-tdx"] },
};

/** What Phala Cloud adds to a compose before it measures it. It refuses one that names these itself. The script checks a
 * file that we do not use. When Phala changes any of this, the hashes differ and the relay starts no box: read what it adds
 * then, and make a new release. */
const ADDED = { tproxy_enabled: true, init_script: [readFileSync(new URL("phala-init.sh", import.meta.url), "utf8")],
  key_provider_id: "3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee" };

/** The hash a machine proves for `compose`, whose one published port is `port`. 8090 is dstack's own, for its status page. */
export const measuredHash = (compose: { [key: string]: Json }, port: number) => composeHash({ ...compose, ...ADDED,
  port_policy: { ports: [port, 8090].sort((a, b) => a - b).map((port) => ({ port, pp: false })), restrict_mode: true } });

export function boxCompose(images: Images, relay: string) {
  // With its registry spelled out, as Docker reads it: a first part with a dot. The name goes into a root script.
  const [registry, ...others] = [images.agent, images.browser, images.tools].map((image) => /^([a-z0-9-]+(?:\.[a-z0-9-]+)+)\/[\w./-]+@sha256:[0-9a-f]{64}$/.exec(image)?.[1]);
  if (!registry || others.some((other) => other !== registry) || !/^[\w./:-]+@sha256:[0-9a-f]{64}$/.test(images.gate)) throw new Error("Name each image by its digest, and the agent's three with their one registry: a tag can be moved to another image.");
  return { ...SETTINGS, name: "arbos-private-box", docker_compose_file: containers(images, relay), pre_launch_script: PREPARE + login(registry) + REST({ browser: images.browser, tools: images.tools }), allowed_envs: LOGIN };
}

if (import.meta.main) {
  const [gate = "", agent = "", browser = "", tools = "", measurements = ""] = process.argv.slice(2);
  const compose = boxCompose({ gate, agent, browser, tools }, RELAY), guests = JSON.parse(readFileSync(measurements, "utf8")) as unknown;
  const release = pinnedRelease({ compose_hash: measuredHash(compose, 8443), guests });
  writeFileSync(new URL("../../server/private-box/release.json", import.meta.url), `${JSON.stringify(release, null, 2)}\n`);
  console.log(JSON.stringify({ compose_file: compose, compose_hash: release.compose_hash, instance_type: MACHINE.instance_type, os_image: MACHINE.os_image, disk_gb: MACHINE.disk_gb, usd_per_hour_micros: 150_000 }, null, 2));
}
