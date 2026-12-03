# What's new in Agent Fleet 2.0

**December 2026 | Covers everything since 1.7.2, through ten release candidates**

Agent Fleet 2.0 changes **where the fleet keeps what it knows, and how much it can be trusted to run unattended**. Secrets leave the settings file for encrypted systemd credentials, granted per lane. Settings split into one file per lane. The runtime is Go and shell from end to end. Every lane now says what it didn't cover. The AI analyst's guard fails closed. And the fleet is built to be forked: a lane is a manifest, an organization's own pieces live in one folder, and a box runs only the lanes it wants.

**Highlights**

- **Secrets in systemd credentials.** Encrypted to the machine (TPM-bound where present), granted per lane, never printed, never read from a settings file, and never inherited by a program that doesn't need them.
- **Settings per lane.** `/etc/cti-agent/fleet.d/` holds a shared core file and one file per lane. The 1.x `fleet.env` is no longer read.
- **No Python in the runtime.** About 4,900 lines retired, each Go replacement proven byte for byte against the Python's output first.
- **Lane health.** Each lane reports what it was meant to cover, what it covered, and every gap; the analyst is told once, and escalates what nobody planned.
- **Built to be forked.** Lane manifests, the org pack, `FLEET_LANES`, onboarding, the doctor and rollback.
- **Hardened for unattended running.** The analyst's guard fails closed, the supplier judge can't be steered to a No, floods are bounded, and the box builds exactly the commit it installs, offline.
- **Better briefs.** A contents line, the ADV mark, FLEET ADVISORIES in the weekly, and product names on every weekly row.
- **The manual.** One PDF for a tablet, built from the repository's own documents, with six diagrams.

**Upgrading from 1.x needs two steps by hand.** The first update stops and tells you what they are; see **Upgrading from 1.x** at the end.

---

## Why 2.0

The fleet's version rule is simple: a major version means **the fleet will not work correctly until you act**. 2.0 meets it. Nothing in 2.0 reads `/etc/cti-agent/fleet.env`, and under systemd a secret is read only from its credential. A box that never converted would have lanes with no settings and no way to reach any API. The update is guarded so that can't happen by accident.

---

## Secrets as systemd credentials

In 1.x every secret lived in one file, and every scheduled job's environment held every one of them. The domains check could see the CrowdStrike key, and a program started by any lane inherited the lot.

1. **`cti-agent-secrets import`** encrypts each secret to the machine with `systemd-creds`, into `/etc/credstore.encrypted/`. Values travel on stdin, never on a command line, and are never printed.
2. **Each unit is granted only what its programs read.** The grants are generated from the code, so they can't drift from what the programs actually use.
3. **systemd decrypts a job's credentials for that run only**, into a private directory that disappears when the run ends.
4. **A secret left in a settings file is neither used nor passed on.** Every command and runner removes the environment copy of every secret, so a half-moved box can't hand one to a child such as the analyst's model. The installer names each one it finds.

**The logins move with their secrets.** Client IDs, usernames and API hosts are credentials too, so a lane that doesn't use a system sees none of its login.

**Hand runs get the same grants.** `sudo cti-agent CMD` runs as a short-lived systemd unit with the credentials its timer would get and no others. The journal shows each one as `cti-manual-*`, with who ran it.

| Command | What it does |
|------|----------|
| `sudo cti-agent-secrets status` | Which secrets are stored and which aren't. Names only. |
| `sudo cti-agent-secrets set NAME` | Stores or rotates one, at a prompt that doesn't echo, or piped in. |
| `sudo cti-agent-secrets remove NAME` | Removes one. |
| `sudo cti-agent-secrets import` | Converts a 1.x `fleet.env` (`--dry-run` first). |

---

## Settings per lane

```
/etc/cti-agent/fleet.d/00-core.env     what several lanes read
/etc/cti-agent/fleet.d/<lane>.env      what only that lane reads
```

Each unit loads core, then its own file, and a hand run loads the same ones. **Which file a setting belongs in is generated from the code**, not chosen by hand.

`sudo cti-agent fleet-config check` reports missing settings, settings no code reads (with the nearest real name, in case it's a typo), duplicates, defaults that can go, any secret still in a settings file, and a setting in the wrong lane's file. It never prints a value.

---

## No Python in the runtime

1.7 ran its lanes as a mix of Go, shell and Python. In 2.0 no lane, no runner and nothing the analyst runs is Python. Python is left only for the SQLite tools (`fleet-db`, `fleet-owners`) and tools a person runs by hand.

| Retired | Replaced by | Proven against the Python by |
|-----|-----|-----------|
| `enrich.py` | `cti-enrich` | 4 whole runs, 4,064 scoring cases, 39 scanner titles, 22 product lookups |
| `brief.py` | `cti-brief` | 22 digests and 9 command lines, byte for byte |
| `scout.py` | `cti-scout` | 49 dates, 17 feed bodies (including an entity bomb and malformed XML), 5 whole runs |
| `checkin-bash-guard` | the same name, in Go | the same verdict on 279 calls and 9 counter sequences |
| `fleet-trace` | the same name, in Go | byte-identical traces |
| `fleet-sanitize` | `cti-sanitize` | the shared test cases, now one implementation instead of two |
| `mailer.py` | `cti-mailer` | the mailer's own test suite |

**Why it matters:** one language for the runtime means one set of tests, one HTTP client with the TLS floor, and no interpreter for an attacker to reach from a lane.

---

## Every lane says what it didn't cover

A report that quietly skips half its targets looks exactly like a good day. In 2.0 a lane writes a **health report**: what it was meant to cover, what it covered, and every gap.

- **By design or by accident.** The organization declares the gaps it means to have, each with a reason and an end date. Everything else is an accident, and a declared gap past its end date becomes one again.
- **Told once.** The analyst gets only what changed since it last looked, plus one status line per lane. A gap counts as told only when the analyst escalated it or marked the lane held or failed; otherwise it is told again.
- **First lane: web applications.** `cti-appscan --audit` lists every application in the scanner, when it was last scanned and whether its owner got a report. The weekly AppSec report lists the ones that weren't scanned.

Other lanes say what they missed in their own reports:

- The Daily Brief opens **NOT TICKETED** with every finding Jira refused.
- Advisory triage counts its failed CrowdStrike lookups, instead of reading them as "not seen".
- A report the owners lane couldn't send reaches the operator's hold alert.

---

## Built to be forked

- **A lane is one manifest file plus its program.** Its systemd units, its health entry and the settings it may read are generated from the manifest, so they can't drift.
- **`FLEET_LANES`** runs only the lanes a box wants. A fleet without the registrar, mail gateway or endpoint tool runs every other lane cleanly.
- **The org pack.** An organization's notes for the analyst, its prompts and its extra skills live in one folder outside the core, so every upstream release merges cleanly. A pack can only add, never replace.
- **Vendor setup as settings,** and vendors behind small Go interfaces, so another vendor plugs in without touching a lane.
- **`cti-agent-onboard`** asks only for what each chosen lane can't run without; **`cti-agent-doctor`** checks the box, including a fork's pack.
- **Snapshots and rollback.** Every update takes a snapshot first and puts it back by itself if the install fails; `cti-agent-update --rollback` undoes one by hand.
- **Guides** for a new box and a fork, and a reference for every lane.

---

## Hardened for unattended running

2.0 had two independent reviews before release, PrimeSec AI on every candidate and a full pre-release review, and every finding is fixed or dispositioned in the CHANGELOG.

**The analyst on duty**

- Its guard sees **every tool call**, not only commands, and **fails closed**: if the guard can't start, crashes or times out, the call is refused. The runner refuses a Claude Code too old to honour that.
- It starts with exactly five read-only tools, and its file tools can't reach the credentials, the settings, the state folder or `/proc`.
- It no longer runs the credential checks; they have their own unit.
- Text inside a message can't address it on the message board, and archiving board lines has its own limit.
- Its escalations reach the audit trail.

**Untrusted mail**

- A supplier **"No" needs a form that was read and a thread a member of staff started.** Anything else goes to a person as Unsure. A sender can make the lane ask a person; they can't make it say No.
- **Floods are bounded.** One outside email contributes at most 300 CVEs to the brief, and a run looks up at most 1,500 or for 40 minutes; the rest are reported UNKNOWN and the brief still goes out. The supplier lane takes at most 20 new requests a run, 3 from one sender, with a time budget for the model and a cap on spreadsheets per thread.
- The scanner's report is redacted before anything is written.

**The box and the release**

- **The box builds exactly the commit it installs.** The Go source is fetched at the installer's own commit and built offline (`GOPROXY=off`), after the zero-dependency check, and the installer refuses a checkout that fetches from anywhere else.
- **A release is built and tested before it is published**, and a tag that has moved fails.
- Root no longer writes inside the service account's folders by a name an account could plant a symlink at, in the installer or the rollback.

---

## Better briefs

- **A contents line** under the severity tiles of the Daily and Weekly Brief: one link per section, from the asked-about CVEs to the emails read.
- **The ADV mark** in the emails-read table, beside the CVE mark, on each message advisory triage judged, linking to FLEET ADVISORIES. Fleet advisories now come before fleet tickets.
- **FLEET ADVISORIES in the Weekly Brief**: the week's sightings first, then everything judged likely or possible, the days with no triage report, and the week's model cost.
- **Product names in the Weekly Brief**, as the daily shows them.
- **`run-appowners --resend id:N`** sends an owner the scan report they missed because nobody was on file yet.

---

## For the operator

- **The manual:** one PDF sized for a tablet, built from the repository's documents so it can't drift, with six diagrams of the architecture, guardrails, secrets and trust boundaries. Plus 50 man pages and the cheat sheet.
- **Standard \*IX locations,** printed by the installer on every run with each one's SELinux type: code in `/opt/cti-agent`, settings in `/etc/cti-agent/fleet.d`, secrets in `/etc/credstore.encrypted`, state in `/var/lib/cti-agent`, logs in the journal and `/var/log/cti-agent`.
- **The runbook is split by topic,** and the CHANGELOG now starts at 2.0, with 1.x in `docs/CHANGELOG-1.x.md`.
- **A faster gate:** the Python tests run in parallel, about a minute where they took five, and fail if any test was dropped.

---

## Upgrading from 1.x

2.0 needs **systemd 254 or later**; the installer says if the box is older.

**1. Update.** On a 1.x box the first update stops before it installs anything of 2.0. It installs only the two conversion tools, makes the old `fleet.env` root-only, and prints the next two steps.

```bash
sudo cti-agent-update --for-real
```

**2. Move the secrets and logins into credentials.**

```bash
sudo cti-agent-secrets import --dry-run
```
```bash
sudo cti-agent-secrets import
```

Then delete their lines from `fleet.env`.

**3. Split the settings per lane.** This moves `fleet.env` aside, root-only, so you can go back.

```bash
sudo cti-agent-settings split --dry-run
```
```bash
sudo cti-agent-settings split --for-real
```

**4. Update again, and check.**

```bash
sudo cti-agent-update --for-real
```
```bash
sudo cti-agent fleet-config check
```
```bash
sudo cti-agent-doctor
```

Run each lane's dry run, and let every timer run once, including the Monday weekly. "Coming from 1.x" in the configuration guide has the detail. Every behaviour difference, release by release, is in the CHANGELOG.
