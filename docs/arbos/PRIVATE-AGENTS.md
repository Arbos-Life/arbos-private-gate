# Private agents

A person who holds only a wallet key can pay for, start and use an agent that its host cannot read, and can check that
for themselves. There is no email, no login and no password.

## The parts

| Part | Where it runs | What it sees |
|---|---|---|
| Connector (`arbos-private`) | the owner's computer | everything; it is the owner's |
| Gate | the private box, its own container and image | everything; it is measured, and its source is public |
| Agent (the ordinary Arbos server) | the private box, a second container and image | everything; it is measured, and its source is not public |
| Relay | Arbos | wallet address, IP address, times, sizes, token counts, model name, and which amount of which subnet's stake the owner asks the worth of |
| TEE host (dstack, on Phala Cloud) | Intel TDX | IP address, times, sizes |
| Model (Chutes) | Intel TDX and confidential GPUs | the prompt, inside its own TEE |
| Storage (Hippius) | subnet 75 | encrypted snapshot files, their sizes and times |

The agent container runs the same server as an ordinary hosted box. Its `ARBOS_RELAY_URL` is the gate, not Arbos. The
gate answers the few calls the server needs and refuses every other one. So no existing feature can send text to
Arbos, and a new one cannot start to.

`ARBOS_PRIVATE=1`, which is in the measured compose, turns off every built-in feature that would send text to a model
outside a TEE (`server/arbos/private-box.ts`). There are no subscriptions, API keys, other providers, voice, calls, image
generation, decision model, agents on other servers, rented machines, friends or connected accounts. The settings that
would bring them back are refused, and are dropped from a restored snapshot. The app hides what is off, and its page
loads no picture, sound or font from another site. The engines are told not to call their makers.

Some features stay, in a form that asks Arbos nothing:

- The safety check asks the agent's own model, sealed like any other call. Only a plain "no" lets an action run.
- Artifacts are listed, previewed and downloaded in the box. They have no share link, and neither do saved apps.
- A notice is shown in the app while it is open, and kept in its list. Nothing is pushed to a phone.
- The agent has no search tool. It searches the web with programs in its shell.
- A skill is not loaded when the box never has a tool that its manifest names in `requiredTools`.

This covers what is built in. The agent has a shell and the web, so it can still send text to a service that its owner
gives it a key for, or an MCP server that they add.

## Two images

The machine measures its compose, which names both images by digest. Neither can be swapped, by the host or by Arbos,
without the owner's app refusing the box. What an outsider can learn about the two is not the same.

- **The gate** proves the box, holds the owner's keys, encrypts the snapshots and seals the model calls. Its image holds
  the gate, restic, OpenSSL and Node on Debian, and nothing else. It is public, and anyone can match it to its public source
  ("Checking a release yourself").
- **The agent** is Arbos' own server with its skills and tools. Its image is in a private registry. You can check that
  every box of a release runs the same agent, and that it is the one the release names. **What is inside that image is Arbos'
  word.** It sees everything you give your agent, and it has the web. If Arbos built it to send your files away, nothing
  here would stop it or show it.

So a private box keeps your agent from its host, the relay, the storage and the model's host. It does not protect you from
an agent image that Arbos made to betray you. Only an agent with public source could.

The private registry keeps the image from the public, not from a box's owner: the agent has a shell in that image, and can
read what its own user can read there, the skills included.

### The registry's login

The compose is public, so it holds no login. The relay sends one as dstack's encrypted envs, `DSTACK_DOCKER_USERNAME`,
`DSTACK_DOCKER_PASSWORD` and `DSTACK_DOCKER_REGISTRY`. Those three names are all that `allowed_envs` lets in. The start
script in the compose logs in with them before a container starts.

The encryption hides these values. It does not say who wrote them: the host can put its own in their place. So the script
treats them as hostile text, and this is what they can do.

- Each value is only ever a quoted comparison, the value of `--username=`, or the password's input. None can become a
  command or another option.
- The registry must equal the one in the measured image name, and Docker is given that one. A login cannot go elsewhere.
- Another account's login, or a wrong or missing one, ends in a start or a pull that fails. Docker checks what it
  pulled against the digest, so no login brings another image.
- The login is kept in `/run`, which is memory. No container is given the values or that folder.

The worst outcome is a box that does not start, which a host can cause anyway.

The login itself is not safe from the host. Phala names the key the relay encrypts to, and decides which programs its KMS
gives the other half to. Checking the KMS's signature on that key would not change this, so the relay does not. The login
must therefore be able to read the agent's image and nothing else.

## What is checked before a secret leaves the owner's computer

The connector sends a fresh 32-byte nonce to `GET /.private/attestation` and accepts the box only when all of these hold.

1. Intel's certificate chain signs the quote, the platform's TCB status is `UpToDate`, and debug is off.
2. MRTD and RTMR0-2 equal one entry of the pinned release (`server/private-box/release.json`).
3. The event log replays to RTMR3, and its one `compose-hash` event equals the pinned release's. An event with a colon
   in its name is refused. The digest puts no lengths between its parts, so such a name would let a machine pass its real
   program off as another event.
4. `report_data` is SHA-512 of these lines, joined by `\n`: `arbos/private-box/v1`, the nonce (hex), SHA-256 of the
   public key (SPKI, hex) of the TLS connection that carried the answer.

The answer does not say whose box it is, because anyone who knows the box's address may ask, its host included.

Step 2 comes before step 3 for a reason: the guest writes the RTMR3 events itself, so they mean something only once the
guest image is known. The `os-image-hash` event is therefore not used.

The connector then speaks only to that TLS key. "See the proof" in the app's account settings, and `verify`, do all of
this again and show the evidence. The connector answers for that page itself, because a box cannot vouch for its own check.

## Claiming and unlocking

A box takes no configuration from the relay or the host but the registry's login. It starts with no owner. The first
wallet to sign an `open` statement becomes the owner until the box restarts. If someone else claims it first, the measured
gate refuses the real owner and keeps nothing they sent.

`POST /.private/challenge` gives `{nonce, expires}`. `POST /.private/open` takes `{address, statement, signature, body}`,
where `body` is a string holding the JSON `{token, vaultKey, savedAt}` and `statement` is these lines:

```
arbos/private-box/v1
action:open
request:POST /.private/open
chain:<genesis hash>
box:<SHA-256 of the box's TLS public key>
address:<wallet>
nonce:<nonce>
expires:<unix seconds>
body:<SHA-256 of body>
```

The gate checks every line, accepts the nonce once, and answers with a session token held in memory on both sides.

## Disk and storage

Everything the containers keep is on a volume whose random key is made in the box at each boot and held only in its
memory. A script in the measured compose makes that volume and puts Docker's folders on it before the first container
starts. When a line of it fails, no container starts. Nobody can carry the disk into another image, the operator
included. The price is that a restarted box is empty and locked until its owner connects again.

The machine itself has an identity from the host's KMS (`key_provider: kms`), because dstack's gateway gives no route
without one. That KMS knows the key of the outer disk, which is why the volume has its own. Nothing else rests on the KMS.

Within one boot the gate never starts twice. A second start would not know its owner, and the first owner's files would
be there for whoever signed next. If the gate stops, the box stays shut until the machine restarts.

What survives is the snapshot. The gate runs restic over the agent's `/work`, every five minutes and
once more before `down` stops it. A machine stopped any other way may be cut off during its last save. restic
encrypts on the box. The key is HKDF-SHA256 of the wallet's secret, with the salt `arbos/private-vault/v1` and the
address as info. The relay and Hippius hold only ciphertext. A signature cannot stand in for the secret here, because
sr25519 signatures are random.

The relay could delete the newest snapshot or hold it back, so that an agent starts from old files. The connector
therefore remembers when the newest one it saw was made (`~/.arbos-private`) and sends that as `savedAt`. The box does not
start on anything older unless the owner says `--accept-older`, and the connector uses no box that already runs on
something older. It puts back the very snapshot it compared, and reports
a save only when the store then shows it. A computer that never connected before has nothing to
compare with.

The snapshots are in a bucket of their own, apart from the one the owner's other agents can use. `.cache` and `.npm` in
the agent's home are not saved.

Hippius is not private by itself: its S3 service encrypts with keys it holds. The privacy comes from the box.

## Private inference

The gate serves `POST /proxy/v1/chat/completions` to the agent. For each call it does the following.

1. Looks up which chute serves the model in Chutes' own catalog, read from Chutes directly. The relay has no say in it.
   The app lists only models that some machine can prove it runs. On 2026-12-23 that was 8 of the 17 confidential ones.
2. Asks the relay to lease one of the instances that can prove themselves, and a one-use nonce. The relay may choose
   among those.
3. Fetches that instance's evidence from Chutes directly, and accepts its ML-KEM-768 key only when all of these hold.
   - The quote verifies and debug is off.
   - The measurements are on Chutes' published list, for guest image 1.6 or later. Older images do not say which model
     they run, so they are refused.
   - `report_data[0:32]` is SHA-256 of SHA-256(`nonce + key`) with the image digest, chute, configuration, GPU evidence
     and switch evidence, and the chute is the one asked for.
   - NVIDIA's attestation service vouches for each GPU, for this nonce and key, with secure boot on and debug off.

   An accepted key is kept until its evidence is an hour old.
4. Encrypts the request to that key and sends it through the relay, which cannot open it.
5. Decrypts the answer.

The relay bills from the token counts that Chutes sends beside the encrypted stream, so every call is a stream upstream.

## Using it

In the Arbos desktop app, choose "Use a private account" on the sign-in screen. The button shows only in a build whose
`release.json` names a published box. The app then creates a key, or takes a key file, and shows the credit, the price
and the address to send TAO to. It starts nothing, and nothing costs, until the person presses "Turn on". The box then opens in the
same window as any Arbos agent.

The app holds the connector in its own process (`electron/arbos-private.mjs`). The key is kept encrypted by the
system's credential store, and an app that has none does not keep it. A new key is used only once its copy is saved.
Quitting the app leaves the box on, but a quit waits for a box that is being turned off. "Turn off your private computer" in the account settings saves the agent and ends the
cost. Signing out does the same and removes the key from the computer. The page of the box can only ask for this. The
app asks the person first.

Without the app, the connector is one file, `dist-server/private-box/connector.js`, run with Node 24. It needs a Bittensor hotkey file
that is not encrypted. Use a new hotkey with no funds on it, and keep a copy.

```bash
node connector.js fund --wallet <hotkey file>
```

```bash
node connector.js up --wallet <hotkey file>
```

`up` prints a link that opens the agent's usual app. The link's host is a name made from the wallet, under `.localhost`,
so that other programs on the computer do not receive the app's cookie. `verify` checks the box again, and `down` saves
the agent and stops the box. `up` stops a box that it started and that does not prove itself. Wallets in browser extensions cannot be used, because they do not give out the secret the
storage key is made from.

## Publishing a release

1. Run `node deploy/arbos-private/export.ts <empty folder>`. It writes the gate's public source and prints its files. It
   takes only the files it names, and refuses exact copies of the agent's parts. Read what changed in them since the last
   release, and commit the folder to the public repository.
2. Build the gate's image inside a TDX machine, so that others can check where it came from.
   1. In that repository, run `node deploy/arbos-private/build.ts compose <https git url> <commit> > builder.json`. Start its
      `compose_file` on the machine and guest image that the file names.
   2. Its port 8080 answers once the build is done. Download `/proof.json` and `/image.tar`, and stop the machine.
   3. Push the archive to a public registry unchanged, for example with `skopeo copy --preserve-digests`. Publish the proof.
3. Build the agent's image for amd64 with `deploy/arbos-box/build.sh`, and push it to the private registry. Its digest is
   the one the registry shows after the push.
4. Compute MRTD and RTMR0-2 with `dstack-mr` for `MACHINE` in `release.ts`. Compare them with the first box started. Write
   them to a file as a list of `{mrtd, rtmr0, rtmr1, rtmr2}`.
5. Run `node deploy/arbos-private/release.ts <gate@sha256:…> <agent@sha256:…> <file> > private-release.json`. It pins the
   release for connectors in `server/private-box/release.json`, and prints the relay's file. Commit that `release.json`
   here, and alone on top of the built commit in the public repository. Publish the agent's image name with the proof.
6. Give the relay that file (`ARBOS_PRIVATE_RELEASE`), `PHALA_CLOUD_API_KEY` and `ARBOS_PRIVATE_REGISTRY_LOGIN`
   (`registry/username:token`). Then publish the connector.

Until step 5 is done, `release.json` is empty and every connector refuses every box.

## Checking a release yourself

The connector trusts two things in `release.json`: the compose hash and the guest measurements. These steps tie both to
source you can read, all but the inside of the agent's image.

1. Compute the measurements with `dstack-mr`, from dstack's production guest image, for `MACHINE` in `release.ts`. The box
   and the builder of its gate run on the same one. Compare them with `release.json`. **Do not take them from the
   publisher.** A guest that the publisher changed could sign any claim, and only these numbers show it.
2. Check out the public repository and run `pnpm install --frozen-lockfile`. Then run `node deploy/arbos-private/build.ts
   check <https git url> <commit> <gate@sha256:…> <agent@sha256:…> <proof.json> <your measurements>`. It passes only when
   that guest ran exactly this builder on that commit, the result was that gate, `release.json` pins a box of it beside
   that agent, and the source you checked out differs from that commit in `release.json` alone.
3. Run `node deploy/arbos-private/bundle.mjs`, and compare the SHA-256 of `dist-server/private-box/connector.js` with the
   connector you were given. The same source gives the same file.

The proof rests on Intel and dstack's guest image, as every box does, and on the two Docker Hub images that `build.ts` names
by digest. It says which source and build steps were used. It does not say that what those steps download is good, nor
which versions they got. The base image, restic and the npm packages are pinned by hash. pnpm is pinned by version, and
Debian's packages (bzip2, OpenSSL and the CA certificates) are the newest of the day.
A proof stops passing when Intel later calls that machine's platform out of date. The answer to that is a new release.

## Relay contract

A person's device token opens these:

| Route | Body, answer |
|---|---|
| `GET /private/offer` | `{v:1, enabled, usd_per_hour_micros, compose_hash}` |
| `POST /private/boxes` | `{request_id: uuid, owner}` → box. `owner` must be a wallet of this account. The same `request_id` returns the same box. One open box a person, and six new ones an hour |
| `GET /private/boxes`, `GET /private/boxes/{id}` | `{v:1, boxes:[box]}`, box |
| `DELETE /private/boxes/{id}` | 204, also when already closed |
| `POST /private/boxes/{id}/token` | `{v:1, token}`; the box's earlier token works for one more hour, so that a save under way ends well |
| `DELETE /private/vault` | 204; removes every snapshot. 409 while a box is open, because it could still save |

A box is `{v:1, id, owner, state, url, compose_hash, usd_per_hour_micros, created_at, ready_at, closed_at, error}`, with
`state` one of `creating`, `running`, `closing`, `closed`, `failed`. `id` is `pb_` and 32 hex digits. Times are unix
milliseconds or null.

A box token (`pbx_` and 64 hex digits) opens these and nothing else:

| Route | Body, answer |
|---|---|
| `GET /private/self` | `{v:1, owner, credits}`, `credits` as in `GET /me` |
| `GET /private/deposit` | as `GET /me/credits/deposit`: where the box's owner sends TAO |
| `GET /private/deposit/subnets`, `GET /private/deposit/quote?netuid=&alpha=` | as the same paths under `/me/credits`: the subnets whose stake the owner can pay with, and what an amount is worth |
| `GET /private/spend?days=30` | as `GET /me/credits/spend`: the owner's own spending, one total a kind |
| `POST /private/e2e/lease` | `{chute_id, instances}`, a confidential chute and the 1 to 256 instances to choose from → `{v:1, instance_id, e2e_pubkey, nonce, expires_at}` |
| `POST /private/e2e/invoke` | headers `x-chute-id`, `x-instance-id`, `x-e2e-nonce`; the sealed bytes, at most 8 MiB → Chutes' event stream |
| `/private/vault/…` | restic's REST protocol v2, the token as a bearer or as the Basic password |

The relay creates a box only when the host's compose hash equals the configured one. A box is charged by the minute from
the time it is ready. When the credit is spent the box is closed; its snapshots stay. The credit must be a deposit, or a
grant by an operator: the welcome grant buys no machine, because anyone can make another wallet and get another one.
Nobody pays for more than ten minutes past the last time the relay saw the machine run. A box that nobody opens is closed
after half an hour.

The relay answers 409 `lease_spent` or 429 `provider_busy` when an instance is gone or full, and the gate then leases
another. A person has at most eight calls in flight and 100 nonces a minute, over all their boxes (429
`too_many_calls` and `too_many_leases`). Each call holds the most it can cost until it is charged.

A box token ends when its owner signs out everywhere, or 15 minutes after the box begins to close. An ordinary sign-out,
which the connector does after each visit, leaves it. An account with an open box cannot be deleted.

## Limits

- The relay can drop or reorder pieces of a model's streamed answer without being noticed. It cannot read them, write its
  own or repeat one, and a cut-off end is refused. A missing piece can change what the agent does, for example the path in
  a command, so keep approvals on for actions that matter. Chutes seals each piece alone and does not number them. A whole answer
  sealed at once would close this, but Chutes then leaves out the token counts the relay bills by. Chutes' next format
  numbers the pieces; move to it when its API serves it.
- The size of each piece is visible to the relay, and may let it guess at some of the text.
- A stranger who floods the box with requests can slow or stop the owner's connection. They learn nothing. `down --force`
  stops the box without connecting to it.
- An agent that is tricked by what it reads can act as its owner inside the box if its inner sandbox is off. The compose
  gives the sandbox what it needs. Check that it reports on in the first real box.
- What the agent's image does is Arbos' word ("Two images"). Its digest is checked, and its contents are not.
- The gate's image does not come out the same twice. The link from source to image is the builder's proof instead, so a
  forged quote (below) could fake that too.
- Arbos still sees who pays, from which address, when, and how much. Pay from a fresh wallet and connect over Tor or a
  VPN to hide that. Deposits are public on the chain.
- What the agent does on the web leaves the box and is seen by the sites it visits. A search engine sees
  what it is asked.
- A page or small app that the agent makes may load code and styles from cdnjs, jsDelivr, unpkg and Google Fonts. Those
  sites then see the owner's network address and which file was asked for.
- Intel TDX does not stop someone who can open the machine. The published TEE.fail attack reads keys off the memory bus
  and can then sign quotes for a machine that is not protected at all. Nothing here checks where a machine stands, so
  this rests on Phala's data centres. Check the machine's chip id against a list of known machines before anyone else
  supplies boxes. The same attack applies to the machines that run the models, where the prompt is decrypted. Those belong
  to Chutes' miners, whose sites nobody here has checked.
- The guarantee rests on Intel, on dstack's image and on Chutes' published measurements. A Chutes that published a bad
  measurement would not be caught. The proof names the chute and the digest of the image it runs. Nothing here reads that
  image, so it is Chutes' word that the image is the model it is listed as.
- The link that `up` prints works until the connector stops. Do not share it.
- A web page cannot give this guarantee, because the page's own code would come from the server. That is why there is a
  connector.
- Work since the last snapshot, at most about five minutes, is lost when the machine under a box fails.
- The wallet's secret opens the snapshots. Losing it loses them, and nobody can recover them.
