# Arbos private gate

A private Arbos account has no email and no password. A Bittensor wallet key is the whole account. Its agent runs in a
machine of its own, an Intel TDX virtual machine on Phala Cloud, that Arbos cannot look into.

This repository holds the two parts you have to trust for that, so you can read them:

- **The gate** runs in the machine, around the agent. The agent has no other way out. The gate proves what the
  machine runs, encrypts what is saved, and seals each model call for a protected machine at Chutes. It keeps a
  record of where the agent goes, and keeps the sites you block closed. Offline, it lets nothing out to the web.
- **The connector** runs on your computer. It checks the machine's proof before it sends your key or any text.

## What is not here

The agent's own code is not public. A proof shows that the machine runs exactly the agent image named in `release.json`, not
what that image does inside. That is why the agent sits behind the gate:
nothing it sends leaves the machine any other way.

The desktop app has the connector built in. You can also run it from here.

## Use it without the app

You need Node 24, pnpm and a Bittensor hotkey file without a password. Use a new hotkey that holds no funds, and keep a copy: nobody can
bring the account back without it.

```bash
pnpm install --frozen-lockfile
node deploy/arbos-private/bundle.mjs
node dist-server/private-box/connector.js fund --wallet <hotkey file>
node dist-server/private-box/connector.js up --wallet <hotkey file>
```

`fund` shows where to send TAO. `up` turns the machine on, checks it and prints a link to your agent. `verify` checks it
again. `down` saves the agent and turns the machine off, which ends the hourly cost.

## Check a release

Each release here comes with a proof that its gate was built from this source. Every `release.json` is also in Sigstore's public
log, which Arbos cannot edit:

```bash
gh attestation verify server/private-box/release.json -R Arbos-Life/arbos-private-gate
```

[Checking a release yourself](docs/arbos/PRIVATE-AGENTS.md#checking-a-release-yourself) has the full steps. Read [Limits](docs/arbos/PRIVATE-AGENTS.md#limits)
for what this design does not protect against.
