// The gate container's entry point (deploy/arbos-private/release.ts). Its one setting is in the measured compose.
import { writeFileSync } from "node:fs";
import { request } from "node:http";
import { fileURLToPath } from "node:url";
import { z } from "zod";

import { createDoor } from "./door.ts";
import { createGate } from "./gate.ts";
import { createKeyCheck } from "./sealed.ts";
import { createVault } from "./vault.ts";

const relay = process.env.ARBOS_PRIVATE_RELAY;
if (!relay?.startsWith("https://")) throw new Error("ARBOS_PRIVATE_RELAY must be an https address.");

/** dstack's guest agent, mounted into this container and no other: whoever reaches it can speak for the box. */
const quote = (reportData: Buffer) => new Promise<{ quote: string; event_log: string }>((resolve, reject) => {
  const asked = request({ socketPath: "/var/run/dstack.sock", path: "/GetQuote", method: "POST", headers: { "content-type": "application/json" }, timeout: 20_000 }, async (res) => {
    try {
      let text = "";
      for await (const chunk of res) text += chunk;
      resolve(z.object({ quote: z.string(), event_log: z.string() }).parse(JSON.parse(text)));
    } catch { reject(new Error("The TDX module gave no quote.")); }
  });
  asked.once("timeout", () => asked.destroy(new Error("The TDX module did not answer.")));
  asked.once("error", reject);
  asked.end(JSON.stringify({ report_data: reportData.toString("hex") }));
});

// Once a boot, and this throws the second time: the files here may be an owner's, and a new process would not know whose.
// Only a restart of the machine, which empties its disk, makes the box anyone's again.
writeFileSync("/run/arbos/started", "", { flag: "wx" });

const vault = createVault({ relay, home: "/work", data: "/work/.arbos-agents", snapshot: fileURLToPath(new URL("snapshot.js", import.meta.url)) });
const door = createDoor({ never: ["arbos.life", new URL(relay).hostname], find: (words) => gate.find(words), gate: () => gate.inner });
writeFileSync("/run/arbos/door.crt", door.ca);
const gate = createGate({ relay, agent: "http://agent:8799", agentEnvFile: "/run/arbos/box.env", quote, vault, keys: createKeyCheck(), door });
gate.inner.listen(7700);
door.server.listen(7701);
gate.outer.listen(8443, () => console.log("gate: waiting for the owner"));
gate.prepare();
// The box may wait for hours for its owner.
const waiting = setInterval(() => gate.state() === "locked" ? gate.prepare() : clearInterval(waiting), 5 * 60_000);
let leaving = false;
const leave = (code: number) => {
  if (leaving) return;
  leaving = true;
  gate.outer.close();
  vault.close().catch((error: Error) => console.error(`gate: the last save failed: ${error.message}`)).finally(() => process.exit(code));
};
process.once("SIGTERM", () => leave(0));
// The gate does not start twice in one boot, so what the agent did since the last save would be lost with it.
// A second one, during that save, must not end it.
process.on("uncaughtException", (error) => { console.error(`gate: stopped: ${error.message}`); leave(1); });
