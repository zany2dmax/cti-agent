# The personal mail lanes

A daily rollup of a personal Proton mailbox, and an optional cleanup of the
junk it finds: the fleet as a personal mail assistant.

- [11r. The mailbrief and mailclean lanes](#11r-the-mailbrief-and-mailclean-lanes)

---

## 11r. The mailbrief and mailclean lanes

These two lanes turn the fleet into a personal assistant for one person's own
mail. Every morning at 07:00, `run-mailbrief` reads the Proton mailbox through
Proton Mail Bridge, sorts each new message, and mails the owner one rollup:

- **Needs you**: act or decide soon (a bill, a delivery problem, an
  appointment, a genuine account notice).
- **Needs a reply**: a person wrote and expects an answer.
- **Worth a look**: what matches the owner's interests (`MAILBRIEF_INTERESTS`).
- **Routine**: receipts, notifications, newsletters with nothing of interest.
- **Junk**: marketing nobody asked for, spam, scams and phishing.

At 06:30 the next day, if it is turned on, `cti-mailclean` moves what the
rollup called Junk into one folder (`Folders/Fleet-Junk` by default). It never
deletes, and the following rollup lists every message it moved.

### How it is different from a personal AI agent

Personal agents such as OpenClaw and NanoClaw give a model tools (a shell,
files, a browser, skills) and let it act on what it reads, which is why a
prompt injection in an email is their biggest risk. These lanes give the
model nothing to act with:

- The model reads one message at a time, as data, and answers a category and
  one line. It has no tools, no MCP servers, no session and an empty home.
- Code checks the answer and can only make it more careful. Mail from a
  sender on your lists is never Junk; a message the model could not sort is
  listed as Not sorted, never as Junk.
- Only code acts: one email to you, and moves into one folder, a day after
  you saw the message listed. Nothing is ever deleted.

The worst a malicious email can do is get itself sorted wrongly in a rollup
you read before anything moves. See
[SECURITY.md](../../SECURITY.md#personal-mail-the-mailbrief-and-mailclean-lanes)
for the controls.

### The model, and where your mail goes

By default (`MAILBRIEF_PROVIDER=claude`) the claude CLI on the box sorts the
mail, signed in with your own Claude account
(`sudo cti-agent-secrets set CLAUDE_CODE_OAUTH_TOKEN`, a token from
`claude setup-token`). It sees each message's sender, subject and text, up
to 24 KiB, with card numbers, bank account numbers and tax ids removed. `MAILBRIEF_MODEL` picks
the model; `haiku` is the default, and sorting mail needs no more.

To keep mail on the box, run a local model with Ollama and set
`MAILBRIEF_PROVIDER=ollama` and `MAILBRIEF_OLLAMA_MODEL`. Ollama must listen on
a loopback address; anything else is refused.

### Turning it on

1. Set up Bridge and the proton lane's settings (in `00-core.env`) first
   ([11q](proton.md#11q-the-proton-lane)): Bridge running as its own service,
   its certificate in `PROTON_BRIDGE_CERT`, and `PROTON_BRIDGE_USER` and
   `PROTON_BRIDGE_PASSWORD` stored. The rollup is sent from
   `PROTON_BRIDGE_USER`, through Bridge's SMTP server (`PROTON_SMTP_ADDR`,
   `127.0.0.1:1025` by default, with the same pinned certificate).
2. In `/etc/cti-agent/fleet.d/mailbrief.env`, set `MAILBRIEF_TO` and
   `MAILBRIEF_ALLOW_TO`, usually both your own address, and
   `MAILBRIEF_INTERESTS`. In `00-core.env`, uncomment and fill in your
   lists: `MAILBRIEF_VIP` (always Needs you) and `MAILBRIEF_KNOWN` (never
   Junk), as addresses or `@domain`s. The cleanup reads them too.
3. Check it: `sudo cti-agent cti-mailbrief --check`. It makes one short test
   call to the model, so a refused Claude login shows here, not in the rollup.
4. Rehearse: `sudo cti-agent run-mailbrief --dry-run` leaves the rollup in
   `/var/lib/cti-agent/dryrun/mailbrief/`. Then `--to-dev` sends it to
   `FLEET_DEV_EMAIL` only.
5. Add `mailbrief` to `FLEET_LANES`, then
   `sudo systemctl enable --now cti-agent-mailbrief.timer`.

Then, after a week of rollups you trust, turn on the cleanup:

1. Create the folder in Proton (`Fleet-Junk` under Folders, or set
   `MAILCLEAN_FOLDER` in `00-core.env`, where `MAILCLEAN_WAIT_HOURS` is
   too).
2. `sudo cti-agent cti-mailclean --check` (Bridge must offer IMAP MOVE).
3. `sudo cti-agent cti-mailclean --dry-run` lists what it would move.
4. Add `mailclean` to `FLEET_LANES`, then
   `sudo systemctl enable --now cti-agent-mailclean.timer`.

### What the cleanup will and won't move

It moves a message only if a rollup that went out listed it as Junk at least
`MAILCLEAN_WAIT_HOURS` (24) earlier, its sender is not on `MAILBRIEF_VIP` or
`MAILBRIEF_KNOWN` as they are today, it is still in the folder the lanes read,
and you haven't flagged or answered it. At most `MAILCLEAN_MAX` (50) a day.
To get a message back, drag it out of the folder and add its sender to
`MAILBRIEF_KNOWN`.

### Reading what it says

- `[mailbrief] sent to ...`: the rollup went out.
- `[mailbrief] warn: ... not sorted`: the model gave no usable answer for one
  message; it is listed as Not sorted and comes again tomorrow.
- `nothing is sorted`: the model did not run (binary, credential, or Ollama).
  The rollup still goes out.
- `FAIL: not calling the model again this run`: the login was refused partway
  through; the messages left are listed as Not sorted. Make a new token
  (`claude setup-token`), store it with `sudo cti-agent-secrets set
  CLAUDE_CODE_OAUTH_TOKEN`, and test it with `sudo cti-agent cti-mailbrief --check`.
- `[mailclean] moved N ...; kept N ...; N already gone`: one run's work.
- `FAIL: the seen log ...`: a damaged log. The rollup refuses to guess, and
  the cleanup moves nothing. Move the file aside to start again.
