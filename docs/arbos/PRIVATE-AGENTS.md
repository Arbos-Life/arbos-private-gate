# Private agents

A person who holds only a wallet key can pay for, start and use an agent that its host cannot read, and can check that
for themselves. There is no email, no login and no password.

## The parts

| Part | Where it runs | What it sees |
|---|---|---|
| Connector (`arbos-private`) | the owner's computer | everything; it is the owner's |
| Gate | the private box, its own container and image | everything; it is measured, and its source is public |
| Agent (the ordinary Arbos server) | the private box, a second container and image | everything; it is measured, its source is not public, and it has no network but the gate |
| Relay | Arbos | wallet address, IP address, times, sizes, token counts, model name, and which amount of which subnet's stake the owner asks the worth of |
| TEE host (dstack, on Phala Cloud) | Intel TDX | IP address, times, sizes |
| Model (Chutes) | Intel TDX and confidential GPUs | the prompt, inside its own TEE |
| Storage (Hippius) | subnet 75 | encrypted snapshot files, their sizes and times |
| Encrypted chats | a window of the desktop app, on the owner's computer | what the people in them write; the box and its agent get nothing of it, and Arbos only who and when |

The agent container runs the same server as an ordinary hosted box. Its `ARBOS_RELAY_URL` is the gate, not Arbos. The
gate answers the few calls the server needs and refuses every other one. So no existing feature can send text to
Arbos, and a new one cannot start to.

`ARBOS_PRIVATE=1`, which is in the measured compose, turns off every built-in feature that would send text to a model
outside a TEE (`server/arbos/private-box.ts`). There are no subscriptions, API keys, other providers, voice, calls, image
generation, decision model, agents on other servers, friends or accounts connected through another company. The settings that
would bring them back are refused, and are dropped from a restored snapshot. The app hides what is off, and its page
loads no picture, sound or font from another site. The engines are told not to call their makers.

Some features stay, in a form that asks Arbos nothing:

- The safety check asks the agent's own model, sealed like any other call. Only a plain "no" lets an action run.
- Artifacts are listed, previewed and downloaded in the box. They have no share link, and neither do saved apps.
- A notice is shown in the app while it is open, and kept in its list. Nothing is pushed to a phone.
- The agent searches the web and opens pages through the gate's door (below).
- Machines are rented at Lium and Targon from in the box, with the owner's own key and balance there ("Rented machines").
- Mailboxes and apps are connected from in the box, straight to the service ("Connected apps").
- A skill is not loaded when the box never has a tool that its manifest names in `requiredTools`.

This covers what is built in. The next section covers everything else that the agent's program could do.

## Two spaces

A private account has two spaces. Each has agents, chats and files of its own, saved under a key of its own, and runs on a
machine of its own. One is on at a time.

- **Sealed** is the one that a box is unless its owner's wallet signed otherwise. Its door stays shut: no page, no search,
  no connected app, no package to install, no rented machine, and no question to the owner that could open one. Files,
  code, memory, several agents and the models that prove their machine work as ever.
- **Open** is the space for the web. The door asks its owner site by site, as the next section says.

The gate enforces this, not the agent. It learns the space from the body that the owner's wallet signs, and keeps it until
the box restarts, also when the start fails. The box gets the storage key of that space and never the other's, so
an agent in the open space has no way to read a sealed file. To move a file, download it in one space and attach it
in the other.

In the desktop app the page of each space has an address of its own, so neither reads what the other left in the
browser. The window's title names the space, and only the app can set it. From the sealed space no link opens. The app
offers to copy the address instead, because the agent wrote it and could have put anything it knows in it.

## The door

This is the door of the open space. In the sealed one it is shut.

The agent's source is not public, so nobody outside Arbos can check that it is honest. The box is built so that this
matters little: the agent holds the owner's words, and has no way of its own to send them anywhere.

The agent's container is on a Docker network with no route out, no name server and no address of the machine
(`networks` in `deploy/arbos-private/release.ts`, which the proof covers). It reaches the gate and nothing else. For the
web, the gate runs a proxy, the door (`server/private-box/door.ts`). Its source is public. It looks up names itself, and
opens TLS itself, so it sees each request in full. These are its rules.

- **A link that came from outside may be opened.** That is a search result, or a link on a page that was itself opened
  this way. The agent did not write such a link, so the link can hold nothing of the owner's. The door sends the same few
  headers each time, and none of the agent's.
- **A few public sites may be read at the addresses that `READABLE` lists**, such as an article, a package or a
  repository. Their answers can repeat what they were asked, so they open no further link.
- **A search asks the owner once.** It goes through Arbos to Desearch, the search company that an ordinary box uses, on
  Arbos's key and at the ordinary price. So Arbos reads the words of a search, and Desearch reads them without learning
  whose they are. Arbos keeps neither them nor the answer. The question says who sees them, and until there is a yes no
  word is sent. The door leaves addresses out of the words, because an address in them could come back as a result.
- **Everything else asks the owner, once a site.** That is every form, sign-in, API, upload and SSH connection, and every
  address the agent made up. A site is one host at one port: a yes to `example.com` covers neither a name under it nor the
  same host without encryption. The question names any port but the usual one, and what goes there need not be encrypted. The question is put by the connector: a window of the desktop app, or a line in the
  terminal. The box can neither draw it nor answer it. A yes lasts until the box is turned off,
  and a no for a day. After ten noes in a day the owner is asked nothing more until the next.
- **Arbos' own servers are never allowed.**
- **A page is read whole before the agent gets it**, at the door's own pace. A site could otherwise see how fast the agent
  reads, and an agent could speak by that. A file of more than 1 GB is refused.

The door counts what it opened and sent at each site for as long as the box is on. It also keeps the last thousand of
these, and the last thousand that it refused, with the first 500 letters of each. The agent cannot change them.
"Verified private" in the app's menu, and there "See the proof", shows all this in a window of the app's own. In a browser the
agent's page draws those words, so go by the app.

The agent also writes the page that the owner looks at, and that page runs on the owner's computer, not behind the door.
So the connector holds it to the box's address with a content security policy. A browser has no policy for WebRTC or for
following a link, and none for looking up a name. The desktop app closes all three: the page's session has no network and no
name server but the box, and opening another site
asks first, with the whole address shown. **In an ordinary browser, a dishonest page could still use those.** Use the
desktop app.

What a dishonest agent could still do is in "Limits".

## Rented machines

The agent can rent a machine at Lium (subnet 51) or Targon (subnet 4) as in any other account: it looks at what is for
rent, makes a quote, and shows a card with the price. Nothing is rented before the owner taps Rent. Everything behind the
card runs in the box (`server/arbos/private-rentals.ts`), so Arbos does not learn that there is a rental. The owner pays
the provider with their own wallet, not with Arbos credits.

1. **Pay.** Both take gamma, which a wallet spends on the chain with `btcli`; 1 gamma is $1 there. When the balance is too low, the agent shows
   the `btcli gamma spend` command to run. The box never spends for the owner, and neither provider pays gamma back.
2. **Sign in.** The first quote at a provider asks the owner once for each start of the box, in the app's own window or the terminal. A yes lasts until the box
   is turned off. The wallet then signs one of two sentences (`rentalStatement` in `server/private-box/rentals.ts`), which
   the connector writes itself. The box says only where and when, so it cannot have anything else signed. The question comes
   from the agent's server by the gate's inner side, with a token that the agent's shell never sees. The key that the provider
   answers with is kept in the server's own folder, which that shell cannot read, for one start of the box. Lium keeps one such key a wallet: signing in here ends an earlier one.
3. **Use.** `ssh <lease id>` works in the agent's shell once the machine runs, as does `scp`. The door opens the
   machine's address without another question, because it reads that address from the provider's own answer.
4. **Stop.** Lium is told the end when the machine is rented, and ends it by itself. It runs until then when the box is turned off. Targon has no such setting. There the box stops the
   machine when its time is up, and again when the owner turns the box off, which is refused while one could not be stopped.

**A Targon machine can outlive its box.** That happens when the box fails, when `down --force` or spent credit stops it,
or when Targon does not take the order to stop. It also happens when Targon ends the box's key while the owner's app is
closed, because only the app can sign in again. The machine then runs until the box is on and signed in at Targon again, or
until the balance there is spent. The box looks there now and then for machines under its own names (`arbos-box-…`) that it
has no record of, and stops them.

The provider sees the wallet, the box's address and what was rented. Whoever runs a rented machine can read all that is on it.
It is not a private box.

Nobody has rented a machine this way yet. It is built from the documentation of both and tested against stand-ins. The
name of the key in Lium's answer, and that Targon gives a token to a hotkey's signature, are not confirmed.

## Connected apps

In other accounts, one company in between holds the sign-ins to most apps, and can read what passes. A private box does
without it. It connects to each service itself, through the door, so the owner is asked before the first connection to
each one. The passwords and tokens stay in the box and its encrypted snapshots.

- **Mail** works with any provider that lets a mail program in with a password. Gmail needs an app password, which Google
  makes for accounts with 2-step verification. Outlook.com takes none, so it cannot be connected. Reading and sending are
  two questions, such as `imap.gmail.com:993` and `smtp.gmail.com:587`, and either can be refused. In an ordinary account
  Arbos looks up a provider's servers on the internet. Here it knows the large providers and otherwise asks for the server's name.
- **Apps** that run their own tool server and let a program sign up by itself connect with one tap: Notion, Linear and
  Sentry have a card, and any other can be added by its address. Google Drive, Google Calendar, Slack and GitHub do not let
  a program do that, so they have no card.

The app's own sign-in page opens in the owner's ordinary browser. It sends that browser back to the connector, at
`http://127.0.0.1:<port>/mcp-oauth/callback`. This is the one address the connector answers without the owner's cookie. It
hands on only `code`, `state`, `iss` and `error`, and the box checks the one-time `state`. The page that the browser
then shows is the connector's own, and holds nothing that the agent wrote.

A yes lasts until the box is turned off. After that, the first task that needs an app asks again and waits 20 seconds. Without an
answer it goes on without that app, and the sign-in is kept for the next time.

Nobody has connected a real account this way yet. It is tested against stand-ins, and which companies let the box sign up is
taken from what their servers say about themselves.

## Two images

The machine measures its compose, which names every image by digest. None can be swapped, by the host or by Arbos,
without the owner's app refusing the box. What an outsider can learn about the two is not the same.

- **The gate** proves the box, holds the owner's keys, encrypts the snapshots and seals the model calls. Its image holds
  the gate, restic, OpenSSL and Node on Debian, and nothing else. It is public, and anyone can match it to its public source
  ("Checking a release yourself").
- **The agent** is Arbos' own server with its skills and tools. Its image is in a private registry. You can check that
  every box of a release runs the same agent, and that it is the one the release names. **What is inside that image is Arbos'
  word.** It sees everything you give your agent, and the door is what keeps it in.

So a private box keeps your agent from its host, the relay, the storage and the model's host, and it keeps the agent's own
program from sending your files away unseen. It does not show you what that program does inside the box.

### How the agent's image arrives

A box downloads its images at every start, and its host may be slow: Phala limits its machines to 10 megabits a second. So
`deploy/arbos-box/Dockerfile.pieces` cuts the agent's image into three. The box opens with the first, which holds the
server, the agent's engine, Git, Python and the small tools. The browser comes next, then the compilers, ffmpeg and the
rest of the tools. The start script copies each into the running container, and restarts nothing. After the last one the
container holds the same programs as the uncut image.

The measured start script names both later pieces by digest, so the proof covers them as it covers the first. The gate and
its door have no part in this, and hold the agent in as strictly before a piece arrives as after. Until then the agent knows
what is missing, its browser says that it is on its way, and the app shows one line (`server/arbos/arriving.ts`).

### What the owner can see of the skills

The private registry keeps the image from the public. A box's owner is closer to it: their agent works from the skills and
has a shell in that image. Three guards keep a plain copy from them (`server/arbos/skill-guard.ts`).

- The agent's shell cannot open the instructions or the manifest of a shipped skill. What lies beside them, such as a
  page template, stays readable, because the agent uses it.
- The server hands a skill to the model only when a message calls for it, and tells the model not to repeat it.
- A reply stops where it repeats 50 words in a row of a skill, and the saved message is cut to before them.

They stop most attempts, not a determined owner. So nothing in a skill may be a secret.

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

The connector then speaks only to that TLS key.

### "Verified private"

This entry in the desktop app's menu and account settings does all of that again, and then checks the models. `verify` does the same in
a terminal. The answer is a dialog of the app's own, which the agent's page can open but neither draw nor answer.

| Line | What the owner's computer checked just now |
|---|---|
| Machine | steps 1 and 2 |
| Program | steps 3 and 4 |
| Model | for each of the last 8 models used, step 3 of "Private inference" for the machine that last answered |

The gate keeps the evidence it accepted for those machines, and `GET /.private/models` gives it to the owner's session. The connector
runs the same public code on it (`check` in `sealed.ts`), and gets the list of models and guest images from Chutes itself. So it asks
Intel or Phala, Chutes and NVIDIA, who see the owner's IP address. NVIDIA also sees that machine's GPU evidence. None is told the wallet.

The dialog also says what is not proved: the code of the agent and of the desktop app is not public, and the gate around the agent is
what controls what leaves the machine.

A box that no longer holds is let go of at once. A check that could not be made says so and changes nothing. A model that does
not hold is named, and the dialog no longer says "Verified private".

**Save the proof** writes one JSON file with the evidence for the box and the models. `arbos-private check <file>` runs those checks
on it with no wallet and nothing from Arbos, and exits with 1 when a model does not hold. The file names the models used and when,
but no wallet, chat or key that opens anything. What it does not show:

- Whose box it was, or when it was checked. Whoever saved the file wrote the time and chose the nonce.
- A box of another release than the one that build pins.
- Models that Chutes no longer lists, or guest images it no longer publishes. They count as not proved.
- Which model a machine runs beyond Chutes' word: the proof covers the machine, its image and its key.

## Claiming and unlocking

A box takes no configuration from the relay or the host but the registry's login. It starts with no owner. The first
wallet to sign an `open` statement becomes the owner until the box restarts. If someone else claims it first, the measured
gate refuses the real owner and keeps nothing they sent.

`POST /.private/challenge` gives `{nonce, expires, space}`, where `space` is the one the box was opened as, or null. `POST /.private/open` takes `{address, statement, signature, body}`,
where `body` is a string holding the JSON `{token, space, vaultKey, savedAt}`, with `space` one of `sealed` and `open`, and `statement` is these lines:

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

The gate checks every line, accepts the nonce once, and answers with a session token held in memory on both sides. It
answers 409 `other_space` when the box was opened as the other space. A computer that joins an opened box therefore uses the
space it is, and sends that one's key. A box that nobody opened yet becomes the space that the person turns on, and is never
opened by a computer that only joins. When a box restarts, a computer that was joined to it opens it as the space it was. When two
computers turn on different spaces at once, the first decides. The app of the other then asks whether to switch, and
`up` says which space it joined.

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
once more before `down` stops it. What the agent still writes while that save is made is not kept. A machine stopped any
other way may be cut off during its last save.

Each of these saves is made whether or not anything changed, and random bytes fill it up to 1, 4, 16 or 64 MB, or to a
multiple of 64 MB. So the relay and Hippius do not learn from it when the owner works, or how much was written beyond
those steps. A test with restic 0.20.0 on 2026-12-26 uploaded 1.03 MB for an idle save, and the same for one with 900 KB of new
data. What they can still tell is about how many files changed, because restic's lists of files are uploads
of their own: 1 KB for one file and 15 KB for three hundred. They also see the last save before `down`, and the clean-up of old snapshots. On
a disk with no room for the filling, it is deleted again and the save is made without it.

restic encrypts on the box. The key is HKDF-SHA256 of the wallet's secret, with the address as info and
the salt `arbos/private-vault/v1` for the sealed space or `arbos/private-open-vault/v1` for the open one. The relay and Hippius hold only ciphertext. A signature cannot stand in for the secret here, because
sr25519 signatures are random.

The relay could delete the newest snapshot or hold it back, so that an agent starts from old files. The connector
therefore remembers when the newest one it saw of each space was made (`~/.arbos-private`) and sends that as `savedAt`. The box does not
start on anything older unless the owner says `--accept-older`, and the connector uses no box that already runs on
something older. The box remembers what it started from and what it saved itself, and refuses a computer whose note is
neither: by the time of its newest save alone, a box on old files looks new after five minutes. The newest
snapshot is unpacked beside the agent's folder, and moved in only once its time was compared. The box reports
a save only when the store then shows it. A computer that never connected before has nothing to
compare with, and sends 0.

The box then says when the newest snapshot was made (state `asking`), puts nothing back and starts nothing. The person
is asked whether they worked after that, and `POST /.private/confirm` with that very time goes on. If another of the owner's
computers opens the box meanwhile, its own note answers for them. A box that waits has nothing to save, so turning it
off writes nothing over what may be old. An empty store is not asked about: an agent that is gone shows by itself.

The snapshots are in a bucket of their own, apart from the one the owner's other agents can use. `.cache` and `.npm` in
the agent's home are not saved.

Hippius is not private by itself: its S3 service encrypts with keys it holds. The privacy comes from the box.

## Private inference

The gate serves `POST /proxy/v1/chat/completions` to the agent. For each call it does the following.

1. Looks up which chute serves the model in Chutes' own catalog, read from Chutes directly. The relay has no say in it.
   The app lists only models that some machine can prove it runs. Chutes gives the proof
   of a busy model about once a minute. Such a model is listed while its proof is waited for, and not used before it holds. On 2026-12-23 that was 8 of the 17 confidential ones.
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
and the address to send TAO to. It starts nothing, and nothing costs, until the person presses "Turn on", which turns on the sealed space, or "Turn on open space", which warns first. The box then opens in the
same window as any Arbos agent.

The app holds the connector in its own process (`electron/arbos-private.mjs`). The key is kept encrypted by the
system's credential store, and an app that has none does not keep it. A new key is used only once its copy is saved.
Quitting the app leaves the box on, but a quit waits for a box that is being turned off. "Turn off your private computer" in the account settings saves the agent and ends the
cost. Signing out does the same and removes the key from the computer. "Open space" there, or "Sealed space" in the open one,
saves this space, turns it off and turns the other on. The page of the box can only ask for this. The
app asks the person first.

**Encrypted chats with people** open in a window of the app's own (`electron/arbos-private-chats.mjs`), from the menu, the
account settings, or the screen shown while the computer is off. They need no box and no credit. The box's page can ask for
the window, and learns nothing. The first time, the app says what Arbos sees and asks once; until then nothing is
registered. The wallet then signs the app in at Arbos as a device of its own, and a key made from the wallet's seed
(`chatKey`) locks the account's chat identity, so that another computer with the same wallet reads the same chats with nothing
to type. People find each other by name, handle or full wallet address. Only encrypted chats are shown or started: no chats
with an agent, no calls and no files.

"Safety code" in an open chat shows 60 digits for each other person, made on the computer from both people's chat
identities (`crates/arbos-matrix/src/safety.rs` in the relay's repository). Two people who read each other the same digits,
in person or on a call, have each other's real identity and no one stands between them. "It matches" signs that identity
with the account's own key, so the check follows the wallet to its other computers. If the identity of a checked person
changes, the app stops sending in every chat they are in, and says so, until the owner compares again or goes on without a
check. Going on is for that computer alone. For now only this app shows the code: two people who both use it can compare.

Signing out ends the device at Arbos and removes the chats' keys from the computer;
turning the computer off, or quitting, leaves them. `scripts/testing/arbos-private-chats-e2e.mjs` runs all of it.

Without the app, the connector is one file, `dist-server/private-box/connector.js`, run with Node 24. It needs a Bittensor hotkey file
that is not encrypted. Use a new hotkey with no funds on it, and keep a copy.

```bash
node connector.js fund --wallet <hotkey file>
```

```bash
node connector.js up --wallet <hotkey file>
```

`up` turns on the sealed space, and `up --open` the open one. It prints a link that opens the agent's usual app. The link's host is a name made from the wallet, under `.localhost`,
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
3. Build the agent's image for amd64 with `PRIVATE=1 deploy/arbos-box/build.sh <tag>`, which leaves out the desktop,
   Tailscale, Claude Code and Codex: a private box uses none of them, and downloads the image at each start. The script also
   cuts it into `<tag>-first`, `<tag>-browser` and `<tag>-tools`. Push these three to the private registry with
   `docker push`. The digests are the ones that it prints.
4. Compute MRTD and RTMR0-2 with `dstack-mr` for `MACHINE` in `release.ts` ("Checking a release yourself", step 2).
   Compare them with a machine that Phala started. Write them to a file as a list of `{mrtd, rtmr0, rtmr1, rtmr2}`.
5. Run `node deploy/arbos-private/release.ts <gate@sha256:…> <first@sha256:…> <browser@sha256:…> <tools@sha256:…> <file> >
   private-release.json`. It pins the
   release for connectors in `server/private-box/release.json`, and prints the relay's file. Commit that `release.json`
   here, and alone on top of the built commit in the public repository. Publish the agent's image name with the proof.
6. Give the relay that file (`ARBOS_PRIVATE_RELEASE`), `PHALA_CLOUD_API_KEY` and `ARBOS_PRIVATE_REGISTRY_LOGIN`
   (`registry/username:token`). Then publish the connector.

Until step 5 is done, `release.json` is empty and every connector refuses every box.

Phala Cloud adds four settings to a compose before the machine measures it, among them a start script of its own
(`deploy/arbos-private/phala-init.sh`, which only checks a file that a box does not use). `release.ts` adds the same, so
the hash is that of what runs. When Phala changes one of them, the relay refuses to start a box until there is a new release.

Phala ran the builder for the first time on 2026-12-25, on the gate's first public commit. The machine's proof held against
Intel's root, and for that program and image alone. No box has run there yet.

The desktop app checks the box, so its updates matter as much. While a private account is on this computer, the Mac app
looks for a new version but downloads none before the person agrees. Apple's signature shows that an update is ours.

### The public log

Each `release.json` pushed to `main` of the public repository is signed by GitHub for that repository and written into
Sigstore's public log (`.github/workflows/release.yml` there). Arbos neither runs that log nor can edit it. The repository's
history can be rewritten, and GitHub's own copy of the signature can be deleted. The log's entry is meant to stay.

## Checking a release yourself

The connector trusts two things in `release.json`: the compose hash and the guest measurements. These steps tie both to
source you can read, all but the inside of the agent's image.

1. Run `gh attestation verify server/private-box/release.json -R Arbos-Life/arbos-private-gate`. It passes only for a release
   that this repository logged, and names the commit and the time. The app does not look this up itself: it trusts the
   `release.json` it was built with, so compare that one. The log makes a release that only some people get visible to whoever looks. It
   does not prevent one.
2. Compute the measurements with `dstack-mr`, from dstack's production guest image, for `MACHINE` in `release.ts`. The box
   and the builder of its gate run on the same one. Compare them with `release.json`. **Do not take them from the
   publisher.** A guest that the publisher changed could sign any claim, and only these numbers show it.
   For `dstack-0.6.7`, build `dstack-mr-cli` from the commit that its `metadata.json` names, and run `dstack-mr measure
   --cpu 2 --memory 4G --qemu-version 8.2.2 --hotplug-off false --json metadata.json`. The last two options are how Phala's
   machines ran on 2026-12-25. dstack's release page shows another MRTD, that of the same firmware loaded in one pass.
   A host with another QEMU can give another RTMR0. The connector then refuses the box until a release lists that one too.
3. Check out the public repository and run `pnpm install --frozen-lockfile`. Then run `node deploy/arbos-private/build.ts
   check <https git url> <commit> <gate@sha256:…> <first@sha256:…> <browser@sha256:…> <tools@sha256:…> <proof.json> <your
   measurements>`. It passes only when that guest ran exactly this builder on that commit, the result was that gate,
   `release.json` pins a box of it beside those three parts of the agent, and the source you checked out differs from that commit in `release.json` alone.
4. Run `node deploy/arbos-private/bundle.mjs`, and compare the SHA-256 of `dist-server/private-box/connector.js` with the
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
| `DELETE /private/vault` | 204; removes every snapshot of both spaces. 409 while a box is open, because it could still save |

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
| `/private/vault/…`, `/private/open-vault/…` | the sealed space's snapshots and the open one's: restic's REST protocol v2, the token as a bearer or as the Basic password |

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
- A sealed space is not without any trace. Arbos sees when a model is called, which one, how much went in and out, how large
  the snapshots are and when they are made, and that the agent looks at its balance. A dishonest agent could signal with
  these, as the limit on slow signals below says.
- An address copied from the sealed space and opened elsewhere tells its site whatever the agent put in it.
- Anyone who can reach a box can ask which space it was opened as.
- A box's token reaches the snapshots of both spaces, as ciphertext. A gate that broke could delete or copy the other
  space's, and could not read them.
- A stranger who floods the box with requests can slow or stop the owner's connection. They learn nothing. `down --force`
  stops the box without connecting to it.
- An agent that is tricked by what it reads can act as its owner inside the box if its inner sandbox is off. The compose
  gives the sandbox what it needs. Check that it reports on in the first real box.
- What the agent's image does inside the box is Arbos' word ("Two images"). Its digest is checked, and its contents are not.
- A dishonest agent could still signal, slowly. In the open space it could choose which links to open, among pages that Arbos prepared. The
  door opens at most 300 links a day at a site and 3,000 in all, which is a few kilobytes a day. When it
  opens them says something too. It could vary how long and how many its model calls are, whose token counts the relay sees
  and the owner pays for, or how large its snapshots are. Nothing here stops these. They could carry a password or a short
  text. The gate makes at most 20,000 model calls a day and 16 at once, so over weeks they could carry more.
- A yes to searching is a yes to up to 500 searches a day of 300 letters, which Arbos and Desearch can read. That Arbos
  keeps none of them is its word.
- A few parties get words that the agent chose, without a question to the owner. Each site in `READABLE`
  gets up to 5,000 addresses a day, and GitHub also the questions that `git` asks. Some of these sites publish how often a
  page was read or a file downloaded, which anyone can read, Arbos too. Arbos itself gets up to 100 amounts of stake a day
  to say the worth of, and which model each call is for. A dishonest agent could write in all of these.
- A yes to renting is a yes for the agent's program to spend the whole balance there. The card is drawn and counted by that
  program, whose source is not public. Keep no more at a provider than you would hand your agent.
- A yes to a site is a yes to everything the agent may send there. On a site where anyone can have a page or a bucket, that is
  a yes to all of them.
- A yes to a mail server that sends, such as `smtp.gmail.com:587`, is a yes to writing to anyone, with anything the agent
  knows. The question says so. A connected service reads what the agent does there, as it reads what the owner does.
- The gate's image does not come out the same twice. The link from source to image is the builder's proof instead, so a
  forged quote (below) could fake that too.
- Arbos still sees who pays, from which address, when, and how much. Pay from a fresh wallet and connect over Tor or a
  VPN to hide that. Deposits are public on the chain.
- In an encrypted chat Arbos sees who writes to whom, when, and how much, and never what. That a wallet address belongs to a
  chat identity is Arbos' word until the two people compare the safety code: one that lied could put itself in another's
  place in a chat that was not checked. The names and addresses beside a code, and beside "Checked", are still Arbos' word.
  A check is stored at Arbos as a signature that it cannot forge but can hold back. A computer that has seen the check then
  stops sending. A new one cannot know of it, and shows the person as not checked.
- Whoever has the wallet's key can read the account's encrypted chats, from any computer.
- The sites the agent visits see the box's address and what was opened.
- A page or small app that the agent makes loads nothing from another site, so one that needs a library from a CDN must hold it.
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
