# Agent Fleet — Build Runbook

An always-on junior analyst for a security team, built as a fleet on a Linux
server: an orchestrator plus executor lanes on systemd timers, each doing one
recurring chore. The first and largest is the threat-intel lane, which wraps
`cti-agent`, adds exploitability context to every CVE, and mails a prioritized
digest to a security distribution list on a schedule; the others follow up
Jira tickets, write up Patch Tuesday, report application scans, check the
domains and keep the mailbox tidy. On a box that runs them, three more read
a Proton mailbox for the digest and sort and tidy a personal one.

The fleet pattern — orchestrator, executors, heartbeat, message board,
persistent memory — comes from [Build Your Own Claude Code Agent
Fleet](https://www.limitededitionjonathan.com/docs/build-your-own-agent-fleet).
This applies it to a security team's routine chores instead of a
personal-assistant workload.

**Where to start.** This document is the fleet's complete reference: every
command, every setting, the schedule, and the troubleshooting table. If you are
setting the whole thing up for the first time, start with
[../RUNBOOK.md](../RUNBOOK.md) instead — it covers the Entra app registration,
the scanner credentials, the deploy order and which timer to enable when, and
sends you here for the detail. [../INSTALL.md](../INSTALL.md) walks one new
box from clone to first timer. [../README.md](../README.md) is the overview and
the map of every other document.

**Conventions in this document.** Replace these with your own values:

| Placeholder | Meaning | Example |
|---|---|---|
| `SECURITY_DL` | Where digests are sent | `soc@example.com` |
| `CTI_MAILBOX` | Shared mailbox the agent reads | `threatintel@example.com` |
| `<TENANT>` / `<CLIENT_ID>` | Entra tenant and app registration | |
| `ctiagent` | Local service account | keep as-is unless it collides |
| `/opt/cti-agent` | Where the kit is installed | |

---

## The idea in one paragraph

Each chore is a lane: a deterministic program on a timer that gathers facts and
writes them up, and an orchestrator that watches all of them. The threat-intel
lane shows the shape. The Go agent already does the hard part: read the CTI mailbox, pull CVEs, ask
the vulnerability scanner whether the environment is actually exposed, write
markdown. What it doesn't do is decide what matters, or tell anyone. The fleet
wraps it. An orchestrator wakes every two hours, three executor lanes add
exploitability context and find CVEs the mailbox missed, and a digest lands in
the security inbox each morning with Sev5 items at the top. Nobody has to remember
to run anything, and nobody has to read a fifty-row table to find the four rows
that matter.

---

## Architecture

```
LINUX SERVER · your Claude subscription · user: ctiagent
│
├── ORCHESTRATOR ─ the analyst on duty
│   /checkin every 2h (systemd timer, quota-governed)
│   · reads the board, memory, lane logs
│   · escalates to the operator (cti-alert) when it needs a decision
│   · does NOT run the lanes or send the reports: systemd timers run
│     each lane, and each lane's runner sends its own report
│
├── @ingest   cti-agent (Go)   mailbox → CVEs → scanner → markdown
├── @enrich   cti-enrich (Go)         + NVD CVSS, EPSS, CISA KEV → Sev5–Sev1
├── @scout    bin/cti-scout           advisory feeds → CVEs the mailbox missed
├── @brief    cti-brief (Go)          enriched JSON → HTML digest
├── @jira     cti-jira (Go)           KEV/Sev5/CVSS 9.0+/QDS 91+ tickets, daily re-check, lock-down ticket,
│                                     Defender path and alert tickets
├── @ptuesday cti-patchtuesday (Go)   Microsoft release + scanner → monthly synopsis
├── @appscan  cti-appscan (Go)        DAST scan mail + API → AppSec report
│             cti-appreport (Go)    scanner's own report, attached to tickets (opt-in)
│                                     (own audience: WAS_TO, not SECURITY_DL)
└── @domains  cti-domains (Go)        inventory + GoDaddy + DNS → domains check
                                      (own audience: DOM_TO)
                                            │
      ┌─────────────────────────────────────┴──────────────────────┐
      │ SHARED STATE (survives restarts, compaction, reboots)      │
      │  ~/fleet/state/memory.db   findings, scout items, digests  │
      │  ~/fleet/board.md          append-only, lock-safe          │
      │  orchestrator/CLAUDE.md    standing behavior + autonomy    │
      └────────────────────────────────────────────────────────────┘
                                            │
               cti-mailer → Graph sendMail (allowlisted)
                                            ↓
                   each lane's own audience (DIGEST_TO, WAS_TO, DOM_TO)
```

The diagram leaves out appowners, vmscan, defender, assess, supplier, mailbox, proton,
mailbrief and mailclean; the lane table in [fleet/CLAUDE.md](fleet/CLAUDE.md)
has every lane. The
personal mail rollup (mailbrief) is the one lane that sends through Proton
Mail Bridge rather than `cti-mailer`.

Two things are worth calling out because they're where most fleets go wrong.

**Lanes never mail and never contact a human directly.** They post to the board;
the orchestrator relays. One outbound channel means one place to audit and one
place where the recipient allowlist lives.

**Delivery doesn't depend on the LLM noticing the clock.** The morning digest
runs from a plain systemd timer calling `bin/run-digest` — a deterministic shell
pipeline. The orchestrator's heartbeat does judgment work: chasing UNKNOWNs,
nudging stale Sev5s, correlating scout backlog. If the model has a bad day, the
digest still goes out. If the timer is disabled, the orchestrator notices on its
next beat and says so.

---

## Why Sev5–Sev1 instead of CVSS

CVSS answers "how bad is this vulnerability in the abstract," which is close to
useless for deciding what to do on a Tuesday. A representative report makes the
point: one CVE is PRESENT on 305 hosts with a CVSS of 6.5, while a container
escape most estates don't run scores 8.8 and is NOT_PRESENT. Sorting by severity
buries the first behind the second.

The enrich lane crosses **exploitability in the wild** with **presence in the
environment**:

| | Definition | What it means |
|---|---|---|
| **Sev5** | `PRESENT` with hosts > 0 **and** (on CISA KEV **or** EPSS ≥ 10%) | Being exploited right now, and you have it. Today. |
| **Sev4** | `PRESENT` with hosts > 0, any severity | You have it and nobody is exploiting it yet. This patch cycle. |
| **Sev3** | `UNKNOWN` coverage **and** (KEV **or** EPSS ≥ 50%) | Being exploited, and the scanner could not tell you whether you are exposed. Not a finding; an unresolved question. |
| **Sev2** | Exploited or EPSS ≥ 10% but `NOT_PRESENT` — or `UNKNOWN` with CVSS ≥ 9.0 | Verify scan coverage actually reaches it. |
| **Sev1** | Everything else | Awareness. Suppressed from the daily; appears in the weekly. |

Three deliberate choices, each of which came out of testing the scoring against
real report data:

**Presence alone earns Sev4, regardless of CVSS.** An earlier cut gated Sev4 on
CVSS ≥ 7.0, which put a CVE present on 186 hosts with CVSS 5.5 into Sev2 — *below*
a NOT_PRESENT CVE. That inverts the exact thing this scoring exists to fix. If
it's on your machines, it's a patching obligation.

**`UNKNOWN` + actively exploited lands in Sev4, and `UNKNOWN` + CVSS ≥ 9.0 lands
in Sev2.** A CVE comes back UNKNOWN when the scanner's KnowledgeBase has no QID
mapping for it. That is not "we're clean" — it's "we didn't look." Letting
missing data sink to Sev1 is the failure mode that shows up in a post-incident
review.

**Host count breaks ties before CVSS does.** A 6.5 on 305 hosts outranks a 9.8
on one.

> **Host counts changed in September 2026, downwards.** The Qualys client used
> to *sum* host counts across a CVE's QIDs. A Microsoft CVE routinely maps to
> several QIDs for the same cumulative update, so the same machines were
> counted once per QID and the digest overstated blast radius — and since host
> count is the tiebreak above, it also shuffled the ordering. The client now
> unions the host sets. If yesterday's digest said 379 hosts and today's says
> 140 for the same CVE, today's is the correct one and nothing improved
> overnight. A count prefixed "at least" means the scanner truncated its host
> lists and the figure is a lower bound.

**EPSS** (FIRST's Exploit Prediction Scoring System) is the probability a CVE
will be exploited in the next 30 days, from `api.first.org/data/v1/epss`. **KEV**
membership comes from NVD's `cisaExploitAdd` field, with CISA's catalog feed
layered on for the remediation due date and ransomware association — so if the
catalog fetch fails, KEV detection degrades but doesn't disappear.

Thresholds live in `internal/enrich/score.go` (`prioritize`). They are opinions, not physics —
tune them to your estate and your patch cadence.

---

## Command reference

Every way to run this, in one place. `task` targets wrap `dev-run`; use either.

### Local pipeline

| Task | Direct | What it does | Sends mail? |
|---|---|---|---|
| `task dev:doctor` | `dev-run doctor` | Tools, `.env` completeness, Graph token, granted app roles | no |
| `task dev:ingest:none` | `dev-run ingest --provider none` | Mailbox → CVEs, **no scanner** | no |
| `task dev:ingest` | `dev-run ingest` | Mailbox → CVEs → scanner lookup | no |
| `task dev:enrich` | `dev-run enrich` | + NVD CVSS, EPSS, KEV → Sev5–Sev1 | no |
| `task dev:brief` | `dev-run brief` | Render HTML + text digest | no |
| `task dev:send TO=…` | `dev-run send --to …` | Validate the send path and gate | **dry run** |
| `task dev:send:real TO=…` | `dev-run send --to … --for-real` | Deliver it | **YES** |
| `task dev:all` | `dev-run all` | doctor → ingest → enrich → brief, opens the digest | no |
| `task dev:report` | — | Show the latest report and priority counts | no |
| `task dev:clean` | — | Wipe `.fleet-local/` | no |
| `task kev` | `cti-kev` | CISA KEV deadlines for findings present in the estate | no |
| — | `cti-falcon --check` | Read-only check of the CrowdStrike API client: a token, then one `limit=1` read per scope (Hosts, Assets, IOC Management, Alerts); counts only (needs `FALCON_BASE_URL`, `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET`) | no |
| — | `cti-falcon --find-app NAME` / `--new-apps DAYS` | Falcon Discover: which installed apps match a name, with host, version and platform counts; or which apps first appeared in the last N days that the estate never had before. No host names | no |
| — | `cti-triage --show-input \| --read \| --facts --message FILE` | Advisory triage by hand. The no-tools reader names an advisory's products, versions and techniques, and code removes any claim the advisory doesn't support. Then Falcon lookups: which of those products we run, whether our hosts saw its indicators, alerts on its techniques. Prints each model call's tokens and cost | no |
| — | `cti-podprobe` | Read-only probe of the PoD Log API for one archived window: counts only (needs `POD_CLUSTER_ID`, `POD_API_TOKEN`) | no |
| `task test:kev` | — | Deadline bands, sign convention, present-only filtering | no |
| `task patchtuesday` | `run-patchtuesday --dry-run` | Build the monthly Patch Tuesday synopsis. Never writes the release manifest | **dry run** |
| `task patchtuesday MONTH=2026-08` | `--month 2026-08` | Replay a past month to check the lane | never sends |
| `task test:patchtuesday` | — | Date maths, source parsing, exposure, QQL | no |

### Failure alerting

The fleet's premise is that a quiet inbox means a quiet day. That only holds if
a broken pipeline is loud — otherwise a failed digest timer produces the same
observable result as "no new CVEs", and the outage sits unnoticed.

Every service unit carries `OnFailure=cti-agent-alert@%n.service`, which runs
`cmd/cti-alert`. It gathers systemd's verdict (`Result`, `ExecMainStatus`,
`NRestarts`) plus the last 40 journal lines, then writes to two channels:

| Channel | Survives what | Reaches |
|---|---|---|
| the message board | anything — no network needed | the orchestrator's next heartbeat |
| email via Graph | not a Graph or network fault | your phone |

Both are attempted; email failing does not suppress the board post. If both
fail, everything is dumped to the journal under `cti-agent-alert`.

Three deliberate properties:

- **It always exits 0.** A non-zero exit would mark the alert unit failed too,
  making `systemctl --failed` misleading about what actually broke.
- **The alert unit has no `OnFailure` of its own.** An alerter that alerts on
  its own failure loops every 30 minutes.
- **High importance only for the digest and weekly.** A failed scout sweep is
  not urgent; a digest that did not send means intel reached nobody. A system
  that marks everything urgent has marked nothing urgent.

It reuses `internal/graph`, so it shares the agent's Entra app registration and
token path — no dependency on the Python mailer in the failure path, which
matters because the failure path has to work when other things are broken.

Test it without breaking anything:

```bash
sudo cti-agent-alert-test      # or, directly:
sudo cti-agent cti-alert --unit cti-agent-digest.service --dry-run
```

### Tests

| Task | Covers |
|---|---|
| `task test` | Everything: Go + Python |
| `task test:go` | All Go packages |
| `task test:graph` | Graph URL building and error diagnosis (guards the `$orderby` bug) |
| `task test:report` | Hostname redaction, salt behavior, `0600` file mode |
| `task test:cve` | CVE extraction and numeric CVE ordering |
| `task test:lanes` | Priority truth table, report parsing, digest, mailer gate (33 cases) |
| `task test:syntax` | Byte-compiles the lanes, `bash -n` the scripts, parses the systemd units |
| `task check` | What CI should run: `fmt:check`, `vet`, all tests, syntax |

### Build and quality

| Task | Does |
|---|---|
| `task build` | Build to `bin/cti-agent` |
| `task run` | Run the Go agent directly from env vars |
| `task install` | Copy the binary to `~/bin` |
| `task fmt` / `task fmt:check` | Format / fail if unformatted |
| `<fleet> cti-mailbox --dry-run` | Mailbox cleanup rehearsal: what it would archive, delete and leave. `--for-real` moves the mail |
| `<fleet> run-mailbox-cleanup --dry-run` | The same through the runner, posting the plan to the board. `--for-real` moves mail |
| `task test:mailbox` | The processed-message gate, precedence, retention, backlog note |
| `task test:patchtuesday` | Date maths, source parsing, exposure, QQL, the QID table and the release manifest the daily reads |
| `task test:env` | Settings-file parsing and the per-command credential requirements. A lane that refuses to run over credentials it never uses, or over ones already in the file, has happened twice; this is the regression test for both |
| `task vet` / `task lint` / `task scan` | `go vet` / golangci-lint / staticcheck. **`scan` is staticcheck**, not a vulnerability scan — it predates the security tasks below |
| `task gosec` | Insecure code patterns. Deliberate exceptions carry an inline `#nosec <RULE> -- reason` beside the code, never a blanket exclusion in config: a suppression whose justification lives elsewhere is one nobody re-examines |
| `task govulncheck` | stdlib and dependencies against the Go vulnerability database. `go.mod` has no third-party dependencies, so this is about the stdlib — and the agent parses untrusted HTML and XML off the public internet through `encoding/xml` and `net/http`, so an advisory in either is a live finding here |
| `task secrets` | gitleaks over every commit on the branch, staged and unstaged changes, and new files git does not ignore. The repository is public, so a secret in a commit is published at the push, and the only fix is to rotate it. Findings checked by hand and holding no secret are listed in `.gitleaksignore` |
| `task ship` | fmt, build, all tests, lint, scan, gosec, govulncheck, secrets, **then** push. Task stops at the first failure, so the push cannot outrun a red gate — which it did once, when `task test` and `git push` were separate lines in the same paste |
| `task man:lint` | Every man page in `man/man1/` renders without warnings (mandoc or groff). The drift test that every flag is documented runs with the lane tests |
| `task cheatsheet:pdf` | Render `CHEATSHEET.md` to `CHEATSHEET.pdf` (needs `pandoc` and `pdflatex`) |
| `task clean` / `task clean:all` | Build artifacts / also local state and a Qualys KB cache left at the repo root |

### Production — Fedora/RHEL layout

Via the `cti-agent` wrapper the installer writes:

| Command | Does |
|---|---|
| `sudo cti-agent run-digest daily --dry-run` | Full pipeline into `dryrun/digest-daily/`, sends nothing; leaves the processed log and `memory.db` alone. A rehearsal refuses (exit 75) while its lane is running |
| `sudo cti-agent run-digest daily --lookback 168h --dry-run` | Catch-up after the lane was off. Overrides `GRAPH_LOOKBACK_HOURS` for one run; max 90 days. Cannot be done through the environment - the wrapper's `--preserve-env` list strips it |
| `sudo cti-agent run-digest daily --for-real` | Full pipeline, **sends** |
| `sudo cti-agent run-checkin --for-real` | One orchestrator heartbeat |
| `sudo cti-agent run-appscan --dry-run` | The weekly AppSec report, rendered to `dryrun/appscan/`, sent nowhere |
| `sudo cti-agent cti-appscan --since 336h --out FILE` | The report over any window, by hand. Sends nothing; chain it to `cti-mailer --lane was` |
| `sudo cti-agent run-domains --dry-run` | The weekly domains check, rendered to `dryrun/domains/`, sent nowhere, baseline not advanced, Jira lock-down ticket only previewed |
| `sudo cti-agent run-vmscan --dry-run` | The weekly VM scan report (every scheduled scan Qualys lists, plus the network spreadsheet coverage check), rendered to `dryrun/vmscan/`, sent nowhere, with the network team's spreadsheet ticket previewed. `run-vmscan --to-dev` mails it to `FLEET_DEV_EMAIL` only |
| `sudo cti-agent run-supplier --dry-run` | The supplier-request lane: judges each new request and renders the digest into `dryrun/supplier/` (the request text is not kept); files nothing, sends nothing, records nothing. `run-supplier --to-dev` mails the digest to `FLEET_DEV_EMAIL` only |
| `sudo cti-agent run-defender --dry-run` | The Defender for Cloud attack paths, rendered to `dryrun/defender/`, with the path tickets previewed; `--alerts` does the same for its security alerts. Sends, files and records nothing |
| `sudo cti-agent run-assess --dry-run` | The compromise-assessment summary and brief, rendered to `dryrun/assess/`, sent nowhere, nothing recorded. `cti-assess --check` says which deck a run would read |
| `sudo cti-agent cti-proton --check` | Log in to Bridge, check its pinned certificate and open the folder read-only. Reads no mail, writes nothing. `cti-proton` has no dry run: a run only writes `state/proton-latest.json` |
| `sudo cti-agent run-mailbrief --dry-run` | The personal mail rollup, sorted and rendered to `dryrun/mailbrief/`, sent nowhere, nothing recorded |
| `sudo cti-agent cti-mailclean --dry-run` | What the cleanup would move; connects to nothing. `cti-mailclean --check` logs in and asks whether Bridge offers MOVE, moving nothing |
| `sudo cti-agent cti-vmscan --subnets-file FILE.xlsx --out F.html --text-out F.txt --csv-out F.csv` | The same report and coverage check by hand against a downloaded copy of the spreadsheet. Sends nothing; the files land in `/var/lib/cti-agent/` |
| `sudo cti-agent run-patchtuesday --dry-run` | The monthly synopsis, sent nowhere, manifest untouched. **Run by hand for now** - see [The monthly Patch Tuesday synopsis](#the-monthly-patch-tuesday-synopsis) |
| `sudo cti-agent run-<lane> --to-dev` | Test send for `run-digest`, `run-patchtuesday`, `run-appscan`, `run-vmscan`, `run-supplier`, `run-mailbrief`, `run-defender`, `run-assess` and `run-domains`: the real lane, mailed to `FLEET_DEV_EMAIL` only (subject `[DEV TEST] ...`), with everything else a dry run - nothing recorded, no tickets, no baseline. `cti-alert --to-dev` likewise |
| `sudo cti-agent cti-mailer --to-dev --html FILE --subject S` | Send any rendered file to `FLEET_DEV_EMAIL` only, subject `[DEV TEST] ...`, to see it in a real mail client without mailing the team |
| `sudo cti-agent cti-mailer --check` | Decode the token, list granted app roles |
| `sudo cti-agent cti-audit --check` | Is the audit trail directory writable and, if forwarding is set, is the collector reachable. Exit 1 if not. `cti-audit --prune --days N --dry-run` lists what retention would delete; see `man cti-audit` |
| `sudo cti-agent run-credcheck` | Every in-use lane's `--check` (the fleet-wide `cti-mailer` and `cti-jira` ones too), one line each to `reports/credcheck.txt`, which the check-in reads. Read-only; `cti-agent-credcheck.timer` runs it daily at 05:30 |
| `sudo cti-agent-doctor` | Is this box healthy? One OK/WARN/FAIL line each for the version against the kit, `fleet-config check`, failed units, the in-use lanes' timers, today's credential report, the org pack and `run-checkin --audit`. Read-only; `--json` for scripting |
| `sudo cti-agent-onboard --dry-run` | Which lanes the box runs, which of their settings are empty, which secrets are not stored. `--for-real` asks, writes them and stores the secrets. See [Install, Steps](#steps) |
| `sudo cti-agent-update --rollback --dry-run` | What the snapshot taken before the last update would put back. `--for-real` puts it back |
| `sudo cti-agent fleet-db recent` | Memory, tasks, mailbox, priority counts |
| `sudo cti-agent fleet-board tail 30` | Recent board lines |
| `systemctl list-timers 'cti-agent-*'` | What is scheduled and when |
| `journalctl -u cti-agent-digest -f` | Follow the digest run |

### Run modes that change behavior

| Setting | Values | Effect |
|---|---|---|
| `LOOKUP_PROVIDER` | `qualys` \| `crowdstrike` \| `none` | `none` skips the scanner entirely — everything returns UNKNOWN, which is how you isolate mailbox and parsing problems |
| `REPORT_HOSTNAMES` | `full` *(default)* \| `redact` \| `count` | Real hostnames / non-reversible pseudonyms / counts only. `run-digest` always writes the mailed report with `count` |
| `GRAPH_LOOKBACK_HOURS` | integer, default `24` | How far back to read mail. `168` = one week |
| `GRAPH_FOLDER` | folder name, default `inbox` | Read a subfolder instead |
| `QUALYS_KB_MAX_AGE_HOURS` | integer, default `168` | When the CVE→QID cache refreshes |
| `--provider` | on `dev-run ingest` | Overrides `LOOKUP_PROVIDER` for one run |
| `--for-real` | on `dev-run send` | Required to actually send; absent = dry run |
| `--approve` | on `cti-mailer` | Required for any recipient outside the allowlist |

---

## The NVD API key

Get one before this runs on a schedule. It is free and takes about a minute:
**https://nvd.nist.gov/developers/request-an-api-key**

It is a secret: on the server store it with `sudo cti-agent-secrets set NVD_API_KEY`;
locally put it in `.env`.

| | Rate limit | 20 CVEs | 50 CVEs |
|---|---|---|---|
| Without a key | 5 requests / 30s | ~2 min | ~5 min |
| With a key | 50 requests / 30s | ~15 s | ~35 s |

The enrich lane caches NVD responses for 7 days, so day-to-day runs only fetch
CVEs it has not seen. The cost is worst on the first run and after a quiet
period. It works without a key — it is just slow enough to be annoying, and
slow enough that a 06:00 timer might still be running when you check your
phone.

`cti-enrich` prints which mode it is in: `set NVD_API_KEY to go 10x faster`
appears when the key is missing.

EPSS and the CISA KEV catalog need no key and no registration.

---

## The two-box workflow

Development happens on a Mac; the fleet runs on a Fedora box. The two halves
have different jobs and different gates, and doing them in the wrong order is
how a broken change reaches a mailbox.

### On the Mac — write, prove, push

```bash
# ── once ─────────────────────────────────────────────────────────────────────
brew install go go-task/tap/go-task python@3.12
brew install gosec                        # the security gate
go install honnef.co/go/tools/cmd/staticcheck@latest
go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
go install golang.org/x/vuln/cmd/govulncheck@latest
brew install gitleaks                     # the secret scan (task secrets)
cp .env.example .env && vi .env           # 0600, gitignored, never committed

# ── the inner loop, while changing one thing ─────────────────────────────────
task test:mailbox                         # or test:patchtuesday, test:kev, ...
task test                                 # everything: Go + the Python lanes

# ── exercising a lane against live data, sending nothing ─────────────────────
task dev:doctor                           # tools, .env, Graph token, granted roles
task patchtuesday MONTH=2026-08           # replay a month you already sent
task mailbox                              # what cleanup WOULD do. Moves nothing
./fleet-kit/bin/dev-run all               # whole pipeline, opens the digest

# ── the gate, and the push ───────────────────────────────────────────────────
task ship
```

`task ship` is `fmt → build → test → lint → scan → gosec → govulncheck → secrets → push`,
and Task stops at the first failure, so the push cannot outrun a red gate. That
matters because it did once: `task test` and `git push` on separate lines in the
same paste meant a failing suite scrolled by and the push went out anyway.

**`task ship` is the only thing that pushes.** Nothing else in the Taskfile
touches the remote.

### On the Fedora box — deploy, verify, then enable

Order is the point here. Nothing below enables a timer until a dry run has
been read.

There are **two** clones on a deployed box and they have different jobs:

| | Path | Who updates it |
|---|---|---|
| **The kit** | wherever you put it, e.g. `/root/cti-agent-kit` | you, by hand |
| The Go source | `/opt/cti-agent/agent` | the installer, every run |

The kit is what you pull: `fleet-kit/`, the lanes, the units, the skills. The
installer copies out of its own directory (`SRC` comes from
`dirname "${BASH_SOURCE[0]}"`), so it runs from anywhere.

**Create the kit checkout once.** A box installed straight from a clone may
have only the `/opt/cti-agent/agent` copy, and that is the one place not to run
the installer from — it does `git -C /opt/cti-agent/agent pull --ff-only`
partway through, so the second half of the run would install files from the new
tree using logic from the old script. Nothing warns you.

```bash
# ── 0. once per box: a kit checkout outside the installed tree ───────────────
sudo find / -xdev -name install-fedora.sh -path '*fleet-kit*' 2>/dev/null
# If the only hit is /opt/cti-agent/agent/..., you have no kit checkout yet:
sudo git clone https://github.com/zany2dmax/cti-agent.git /root/cti-agent-kit
# /root or /usr/local/src - NOT a personal home. See below.

# ── 1. every deploy after that ───────────────────────────────────────────────
# No `cd ~/...`: the deploy runs under sudo, so ~ is whichever account is
# logged in, not where the checkout is.
KIT=/root/cti-agent-kit
sudo "$KIT/fleet-kit/update-fedora.sh" --for-real    # pulls the kit, then installs from it
# (the installer leaves this as `sudo cti-agent-update --for-real`; --dry-run
# shows what is incoming and changes nothing)
```

`update-fedora.sh` exists because there are two checkouts on the box. The kit is
this one (`install-fedora.sh`, the runners, the units, the manifest); the Go
source under `/opt/cti-agent/agent` is pulled by the installer itself. Nothing
pulled the kit, and the installer runs from it, so the old two-step
(`git pull`, then the installer) was easy to do halfway. The updater pulls with
tags, refuses a kit with local edits or one inside the installed tree, and says
if the result is not an exact release tag. Then it snapshots what the install
replaces (the kit's and the Go source's commits, `/opt/cti-agent`,
`/etc/cti-agent`, the fleet's units, a copy of `memory.db`) into
`/var/lib/cti-agent-update/`, root-only, the last three kept. It runs the
installer as a child: if the installer fails, the snapshot is put back whole,
database included, and the update exits with the installer's status. It ends
with `cti-agent-doctor`.

To undo an update that installed but misbehaves:

```bash
sudo cti-agent-update --rollback --dry-run     # what the latest snapshot would put back
sudo cti-agent-update --rollback --for-real    # put it back; refuses while a lane is running
```

A rollback by hand leaves `memory.db` as it is, since the lanes have written to
it since; it names the snapshot's copy. The root tools, man pages and
completions stay at the newer version until the next install. A release tag
that moved upstream stops the fetch; the updater prints the two `git tag -d`
commands that fix it and runs neither (`man cti-agent-update`).

The repository is public and `AGENT_REPO` is plain HTTPS, so the clone needs no
credentials on the box.

**Not in a personal home directory.** A kit in `/home/<you>` is invisible to the
next admin, and `find / -xdev` will not even reach it if `/home` is a separate
filesystem. On a box using directory-based SSH logins the home may not survive
a logout at all - which is exactly how a working checkout under one account
became "No such file or directory" under the next login, with `find` reporting
only the copy inside `/opt/cti-agent/agent`. Put it somewhere tied to the
machine rather than to whoever happened to deploy last.

The installer is idempotent, keeps the existing files in `/etc/cti-agent/fleet.d/`,
rebuilds every binary, installs the man pages, rewrites the units, runs `daemon-reload` and
`restorecon`, and refuses to report success if a path or a timezone is wrong.

```bash
# ── 2. add any new settings ──────────────────────────────────────────────────
sudo cti-agent fleet-config check          # missing, misspelt, in the wrong file
sudo cti-agent-onboard --dry-run           # the in-use lanes' empty settings and unstored secrets
sudo cti-agent-onboard --for-real          # ask for them, write them, store the secrets
```

New variables arrive with new lanes, and the installer will not invent values
for them. `cti-agent-onboard` asks for each empty one the box's lanes
(`FLEET_LANES`) need, showing the example's comment, and writes it to
the `fleet.d` file it belongs in. Editing by hand works too:
`fleet-kit/fleet/fleet.d.example/` is the reference, one file per lane — a
variable documented but unset is the quietest kind of missing.

```bash
# ── 3. verify credentials and permissions BEFORE trusting a timer ────────────
sudo cti-agent cti-mailer --check
sudo cti-agent run-credcheck                          # every in-use lane's --check
sudo cat /var/lib/cti-agent/reports/credcheck.txt     # lane, command, ok|FAIL, last line
sudo cti-agent-doctor                                 # the whole box, one line per check
```

`cti-mailer --check` decodes the real token and reports the granted application
roles. Read all of it, not just the exit code: it also names roles that are
consented and that nothing in this codebase calls. `run-credcheck` is what
`cti-agent-credcheck.timer` runs at 05:30; the check-in reads its report
instead of running the checks itself.

```bash
# ── 4. dry run each lane you are about to enable ─────────────────────────────
sudo cti-agent run-digest daily --dry-run
sudo cti-agent run-patchtuesday --dry-run --month 2026-08
sudo cti-agent cti-mailbox --dry-run             # moves nothing
sudo cti-agent run-appscan --dry-run             # needs WAS_TO and WAS_ALLOW_TO
sudo cti-agent run-domains --dry-run             # needs domains.txt, DOM_TO, DOM_ALLOW_TO
sudo cti-agent run-defender --dry-run            # needs DEFENDER_TO, DEFENDER_ALLOW_TO and its app's credentials
sudo cti-agent run-defender --alerts --dry-run   # its security alerts; after the path run works
sudo cti-agent run-assess --dry-run              # needs ASSESS_DRIVE_ID, ASSESS_FOLDER, ASSESS_TO, ASSESS_ALLOW_TO
sudo cti-agent run-iocrecheck --dry-run          # needs the Falcon credentials, TRIAGE_CANARY and a week of triage reports
# proton, mailbrief, mailclean: only once Proton Mail Bridge is set up
# (see "9. Proton Mail Bridge" under Configuration reference)

# ── 5. enable timers ONE AT A TIME, oldest and least surprising first ────────
sudo systemctl enable --now cti-agent-digest.timer
sudo systemctl enable --now cti-agent-checkin.timer
sudo systemctl enable --now cti-agent-credcheck.timer   # its report is what the check-in reads
sudo systemctl enable --now cti-agent-scout.timer cti-agent-weekly.timer
# cti-agent-patchtuesday.timer stays OFF for now: the lane is run by hand
# each month (CHEATSHEET.md section 7a)
sudo systemctl enable --now cti-agent-appscan.timer      # a different audience
sudo systemctl enable --now cti-agent-domains.timer
sudo systemctl enable --now cti-agent-defender.timer    # once its dry run is clean
# cti-agent-defender-alerts.timer waits until the path timer works; then
# sudo systemctl enable --now cti-agent-defender-alerts.timer
sudo systemctl enable --now cti-agent-assess.timer      # once you have read its dry run
# cti-agent-iocrecheck.timer waits until triage has run for a week; then
# sudo systemctl enable --now cti-agent-iocrecheck.timer
sudo systemctl enable --now cti-agent-mailbox.timer      # last: see below
# Later installs turn cti-agent-credcheck.timer on whenever the check-in's is.
# A lane left out of FLEET_LANES has its timer turned off by the installer;
# fleet-timers lists those under "Off on purpose". Enable only the timers of
# lanes in FLEET_LANES. The proton, mailclean and mailbrief timers come after
# Bridge is set up and their dry runs are clean.

# ── 6. watch it ──────────────────────────────────────────────────────────────
systemctl list-timers 'cti-agent-*'
journalctl -u cti-agent-digest -f
journalctl -u cti-agent-mailbox -n 50 --no-pager
sudo cat /var/lib/cti-agent/board.md | tail -20
```

**Mailbox cleanup goes last, and not on the same day as the pull.** It is the
only lane that modifies something other people can see, and its first dry run
will report every message as `leave` — correctly, because it only acts on
messages a completed digest recorded, and the log starts filling from the next
digest. Run the dry run again the following day, read what it proposes, and
enable the timer after that.

It also needs a Graph permission the others do not: `Mail.ReadWrite` as an
*application* permission with admin consent. `Mail.Read` cannot move a message.
Apply the Application Access Policy first if you have not — without it the role
is tenant-wide.

### What runs where, and why the split

| | Mac | Fedora |
|---|---|---|
| `task ship` | yes — the push gate | no |
| `task dev:doctor` | yes — live token check | `sudo cti-agent cti-mailer --check` |
| Unit tests | yes | run by the installer's own gate |
| `gosec` / `govulncheck` / `gitleaks` | yes | no — code is already proven by then |
| Timers | never | yes, one at a time |
| Sending real mail | only with `dev:send:real` | yes, on a schedule |

The live token check is deliberately **not** in `task ship`. It needs
credentials and a network, so in a push gate it would fail on any machine
without `.env`, and a consent problem in Entra would block a code push. Those
are different kinds of broken and they want different gates: `task dev:doctor`
before deploying, `task ship` before pushing.

## Test it locally first

Before any of the server setup below, prove the pipeline works on your laptop.
`bin/dev-run` runs the whole thing from a repo checkout: macOS or Linux, no
root, no service account, no systemd. Nothing sends email except the `send`
stage, and that dry-runs unless you pass `--for-real`. State goes to
`.fleet-local/` inside the repo, which is gitignored.

```bash
cd <repo>
cp .env.example .env && vi .env      # tenant, client secret, mailbox

./fleet-kit/bin/dev-run doctor       # tools, config, Graph token + roles
./fleet-kit/bin/dev-run all          # ingest -> enrich -> brief, opens the digest
```

Work up in stages, so a failure tells you *where* it failed:

| Command | Proves |
|---|---|
| `dev-run doctor` | Go and Python present, `.env` complete, Graph token acquired, which app roles are actually granted |
| `dev-run ingest --provider none` | Graph can read the mailbox and CVEs extract — **no scanner involved**, so a failure here is auth or parsing, never Qualys |
| `dev-run ingest` | the scanner lookup works and returns PRESENT / NOT_PRESENT / UNKNOWN |
| `dev-run enrich` | NVD, EPSS and KEV are reachable and Sev5–Sev1 comes out sane |
| `dev-run brief` | the digest renders; prints a plain-text preview |
| `dev-run send --to you@example.com` | the send path and the recipient gate work — **dry run**, sends nothing |
| `dev-run send --to you@example.com --for-real` | actually delivers, so you can see what lands in an inbox |

Start with `--provider none`. It needs only the Entra credentials, so it
separates "can we read the mailbox and find CVEs" from "does Qualys answer" —
two failures that look identical in a combined run.

`doctor` failing on `Mail.Send` is expected until you test sending: only
`Mail.Read` is needed for ingest. The `send` stage checks for `Mail.Send`
itself and names the Entra fix if it is missing.

**If ingest finds zero CVEs**, check `Emails inspected` in its output first.
Zero emails is an auth, mailbox or folder problem. Non-zero emails with zero
CVEs is a parsing or content problem — try `GRAPH_LOOKBACK_HOURS=168`, or
`GRAPH_FOLDER=<subfolder>` if the CTI mail is filtered somewhere other than the
inbox. `dev-run` prints this checklist when it happens.

Dev runs set `REPORT_HOSTNAMES=redact`, so local reports carry pseudonyms
rather than real machine names. Override with `REPORT_HOSTNAMES=full` when you
specifically need to see hosts, and remember what that file then contains.

---

## Install

### Prerequisites

- Linux server that stays on. Fedora or RHEL 8+ (Rocky and Alma work), 2 vCPU / 4 GB is plenty.
- Python 3.9+ (stdlib only — no pip installs anywhere in this kit).
- Go, at least the `go` line in `go.mod` (1.26), *or* a prebuilt `cti-agent` binary.
- Claude Code, installed **system-wide** from the signed package repository,
  plus credentials it can use unattended — an API key or a `claude
  setup-token` token (see below). The check-in, supplier and mailbrief lanes
  need it, and the digest when `TRIAGE_ENABLED=1`; the other timers do not.
- A shared mailbox receiving CTI email, and an Entra app registration that can
  read it.
- Outbound HTTPS to: `login.microsoftonline.com`, `graph.microsoft.com`, your
  scanner's API endpoint, `services.nvd.nist.gov`, `api.first.org`,
  `www.cisa.gov`, `api.ssllabs.com` when `APPSCAN_SSLLABS_EMAIL` is set, and whichever advisory feeds you keep in `feeds.txt`.

### Steps

There is one installer, [`install-fedora.sh`](#fedora--rhel-install-fedorash).
It lays the kit out under `/opt`, `/etc` and `/var/lib`, which is what keeps
SELinux quiet and, more to the point, keeps the fleet's code owned by root so
the unattended service account cannot rewrite it.

```bash
# 1. Get the kit onto the box, outside the tree the installer deploys into.
#    Deliberately not /opt/cti-agent, which is where the code installs to, and
#    not a personal home - see "On the Fedora box" above.
sudo git clone https://github.com/zany2dmax/cti-agent.git /root/cti-agent-kit

# 2. See exactly what the installer would do, then do it. It creates the
#    ctiagent service account, builds the Go binaries and installs the units.
sudo /root/cti-agent-kit/fleet-kit/install-fedora.sh --dry-run
sudo /root/cti-agent-kit/fleet-kit/install-fedora.sh --for-real

# 3. Choose the lanes, fill in their settings, store their secrets. The
#    installer wrote placeholders (0640 root:ctiagent) and keeps the file on
#    every later run; onboard sets FLEET_LANES, asks each empty setting those
#    lanes need, and stores each secret through cti-agent-secrets set, so no
#    value passes through it. It ends with fleet-config check.
sudo cti-agent-onboard --dry-run
sudo cti-agent-onboard --for-real

# 4. Confirm the box BEFORE trusting any timer. cti-mailer --check only if
#    a chosen lane uses Graph (the digest does).
sudo cti-agent-doctor
sudo cti-agent cti-mailer --check

# 5. Dry run each chosen lane - renders and validates, sends nothing.
#    For the digest:
sudo cti-agent run-digest daily --dry-run

# 6. Enable ONE timer first - the digest, if you chose it - not all of them.
sudo systemctl enable --now cti-agent-digest.timer
systemctl list-timers 'cti-agent-*'
```

The full walk-through, from the clone to the first timer, is
[../INSTALL.md](../INSTALL.md). Until lanes are picked, `cti-agent-doctor` is
all OK: a box with no lanes needs no settings. Once onboard names lanes, it
warns about their timers not yet enabled and the credential report not yet
written; that is expected until step 6 and the check-in's timer.

Step 6 is deliberately one timer. Enabling all of them on day one means
untested lanes failing at once at 06:00, and no way to tell which caused what.
See [Rollout](#rollout--one-primitive-at-a-time) for the order to add the rest.

### Installing Claude Code on the server

Three lanes call Claude: the check-in, supplier and mailbrief. So does the
digest when `TRIAGE_ENABLED=1` (advisory triage), and `assess` when
`ASSESS_MODEL` is set. A box whose `FLEET_LANES`
names none of them can skip this step.

Install **system-wide** from the signed package repository, as
[INSTALL.md step 7](../INSTALL.md#7-claude-code-for-the-check-in) shows for
dnf. The check-in refuses a copy in the service account's own home, which the
account could replace, so the native installer is not an option for the fleet.

```bash
# The signed apt repo (updates come through your normal patch cycle)
sudo apt install curl gnupg
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://downloads.claude.ai/keys/claude-code.asc \
  -o /etc/apt/keyrings/claude-code.asc
gpg --show-keys /etc/apt/keyrings/claude-code.asc   # expect 31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE
echo "deb [signed-by=/etc/apt/keyrings/claude-code.asc] https://downloads.claude.ai/claude-code/apt/stable stable main" \
  | sudo tee /etc/apt/sources.list.d/claude-code.list
sudo apt update && sudo apt install claude-code
```

Updates arrive when you patch the box, never as an unattended version change
under a running timer.

**Authentication.** This is the step that catches people on a headless box:
the normal login opens a browser, and the service account has neither a browser
nor — on the Fedora layout — a login shell. Pick one of three, store it
as a credential (`sudo cti-agent-secrets set NAME`), and `bin/run-checkin` will
verify it before every beat rather than hanging on a prompt nobody can answer.

| | How | Bills against |
|---|---|---|
| **A. Console API key** | `sudo cti-agent-secrets set ANTHROPIC_API_KEY` | metered tokens |
| **B. Subscription token** | `claude setup-token` on a machine you are already logged into, store it with `sudo cti-agent-secrets set CLAUDE_CODE_OAUTH_TOKEN` | a subscription seat |
| **C. Interactive login** | authenticate as the service account itself (below) | a subscription seat |

A is the default recommendation: it is revocable on its own and does not put a
person's login on a server. B is the answer when you want subscription billing,
and it is the *only* one of B/C that works on Fedora, where `ctiagent` is a
system account with no login shell. The token expires — when it does the
heartbeat stops dead, so calendar the renewal.

C, where the account does have a shell:

```bash
sudo -u ctiagent -i          # a login shell, so $HOME is right
claude                       # follow the URL it prints, paste the code back
claude --version && claude doctor
exit
```

If the server has no browser, open the printed URL on your laptop and paste the
code back into the server session. Credentials land in
`$HOME/.claude/.credentials.json` — under `StateDirectory` on the Fedora
layout, so they survive restarts and upgrades.

B and C both require a Pro, Max, Team, or Enterprise account; the free tier does
not include Claude Code.

### Rationing the quota

With B or C the fleet spends **your** subscription. An overrun there does not
cost money — it costs you your own access, in the middle of an afternoon, with
no warning. So the heartbeat rations itself.

It has to ration rather than negotiate. The fleet runs on a different machine
from your own Claude sessions, nothing reports how much of the window is left,
and the only signal either side gets is a rate-limit error *after* the fact.
There is no way to observe contention and yield. So `cti-budget` takes a fixed
slice and leaves the rest alone.

Only `run-checkin` spends anything. The digest, weekly and scout lanes are
stdlib Python and cost nothing, so **your morning email is never at risk from
a quota hold.**

| Guard | Default | What it is for |
|---|---|---|
| Rolling window | 4 beats / 5h | Bursts. `Persistent=true` after an outage fires every missed beat at once |
| Daily ceiling | 14 beats | Total spend. 12 scheduled at the 2h cadence, plus two manual runs |
| Backoff | 30m, doubling to 6h | A throttled fleet that keeps asking digs the hole deeper |

At the shipped two-hour cadence you get 12 beats a day and 2–3 in any five-hour
window, so the window ceiling never binds in normal operation — it exists for
the abnormal case. Raising `FLEET_BUDGET_WINDOW_BEATS` is how you give the fleet
a larger share of your quota; lowering it reserves more for yourself.

```bash
fleet cti-budget status          # ceilings, beats used, cooldown, and why
fleet cti-budget status --json   # same, for scripting
```

A hold is **not** a failure. The unit exits 0, the board line is `INFO`, and the
email is amber and titled *on hold* rather than red and titled *FAILED* — a
brake that reports itself as a crash teaches you to ignore the alerts that
matter. The heartbeat resumes on its own when the window rolls off.

Rate limits are detected from the CLI's output text, not its exit code, because
`claude` exits non-zero for a bad flag and an exhausted quota alike and those
want opposite responses. The match list is deliberately broad: a false positive
costs one skipped beat, a false negative means hammering a quota you are trying
to use.

**Path.** On Linux, `bin/run-checkin` uses only a system-wide claude:
`CLAUDE_BIN` if set, else `/usr/bin/claude` (the dnf package) or
`/usr/local/bin/claude`, and it refuses to start unless that binary is
root-owned and not writable by the service account. A native install in the
account's own `~/.local/bin` is exactly a binary the account could replace,
so it is not used. On macOS it also searches `~/.local/bin`, Homebrew and
`PATH`.

### Fedora / RHEL: install-fedora.sh

`install-fedora.sh` is the only installer.

```bash
sudo ./install-fedora.sh --dry-run     # see exactly what it would do
sudo ./install-fedora.sh --for-real    # do it
```

With neither flag it prints usage and exits 2 without touching anything.
`--uninstall` and `--purge` need a mode too (`--uninstall --for-real`).

There used to be a second, generic installer that put everything under
`/home/ctiagent` and left it owned by the service account. It was retired for
two reasons. A security scan pointed out that the unattended orchestrator then
owned its own runners and tool policy, so a beat steered by a hostile advisory
could rewrite what the next beat, and every later timer run, would execute with
the fleet's credentials. And its `ProtectHome=read-only` plus a
`ReadWritePaths` punch-through back into `/home` is order-dependent in systemd
and the exact shape SELinux is most likely to deny on a box running enforcing.
The Fedora installer uses the layout systemd and SELinux already expect, and
keeps the code out of the service account's reach:

| Path | Holds | Ownership |
|---|---|---|
| `/opt/cti-agent` | code | `root:root` `0755` — read-only to the service |
| `/etc/cti-agent` | config: `fleet.d/` (`00-core.env` plus one file per lane), `feeds.txt` | `root:ctiagent` `0750`, files `0640` |
| `/etc/credstore.encrypted` | secrets and their logins, as systemd credentials | root-only; encrypted to the machine |
| `/var/lib/cti-agent` | state: findings db, reports, caches, `.claude` | created and chowned by systemd `StateDirectory` |
| `/var/log/cti-agent` | the audit trail, RFC 5424 syslog lines | `ctiagent:ctiagent` `0750`, systemd `LogsDirectory` |
| the systemd journal | every run's output: `journalctl -u 'cti-agent-*'`, hand runs `-u 'cti-manual-*'` | journald |
| `/etc/systemd/system/cti-agent-*` | units and timers | `root:root` `0644` |
| `/usr/local/bin/cti-agent` | the wrapper for hand runs | `root:root` `0755` |
| `/usr/local/sbin/cti-agent-update`, `-secrets`, `-settings`, `-onboard`, `-doctor` | root tools, run with `sudo` | `root:root` `0755` |
| `/var/lib/cti-agent-update` | the updater's snapshots, the last three, for `cti-agent-update --rollback` | root-only |
| `/usr/local/share/man/man1` | a man page for every command | `root:root` `0644` |
| `/usr/share/bash-completion/completions`, `/usr/share/zsh/site-functions` | tab completion | `root:root` `0644` |

All standard *IX locations (FHS, systemd, man, bash-completion), so the
default SELinux policy fits with no custom module.

A fork that has to install elsewhere commits a `layout.env` at the top of its
repository, setting the code, config, state and log directories, the service
account and the repository to build. `fleet-kit/layout.sh` reads it (never
sources it) and refuses anything unsafe; unset, every path is the one above.
The rules and caveats are in [../docs/layout.md](../docs/layout.md).

Because nothing lives under `/home`, the units set `ProtectHome=yes` and hide
it entirely — stricter than a punch-through into `/home`, and less likely to break. They also
add `SystemCallFilter=@system-service`, an empty `CapabilityBoundingSet`, and
`RestrictAddressFamilies` to inet/unix only.

The service account is a **system** account with no login shell and `HOME` set
to the state directory, so Claude Code's credentials land in
`/var/lib/cti-agent/.claude` rather than creating a `/home` path the hardening
would have to special-case.

**Running commands by hand.** The split layout means four environment
variables, so the installer writes a wrapper:

```bash
sudo cti-agent cti-mailer --check
sudo cti-agent run-digest daily --dry-run
sudo cti-agent run-digest daily --for-real
sudo cti-agent run-checkin --for-real
sudo cti-agent fleet-db recent
sudo cti-agent fleet-board tail 30
```

**SELinux.** The layout is chosen so the default policy permits it, and the
installer reports the current mode. If a run fails with a permission error that
makes no sense given the file modes, look for a denial before editing the unit:

```bash
sudo ausearch -m avc -ts recent
systemd-analyze security cti-agent-digest.service
journalctl -u cti-agent-digest -n 50 --no-pager
```

**Uninstall.** `--uninstall` removes the units and code but keeps config and
state; `--purge` removes everything and prompts before deleting the client
secret and findings database.

### Entra permissions

The Go agent needs `Mail.Read` to read the mailbox. The fleet needs one more to
send the digest:

| Permission | Type | Why |
|---|---|---|
| `Mail.Read` | Application | read the CTI mailbox |
| `Mail.Send` | Application | send the digest as that mailbox |

Entra ID → App registrations → your CTI app → API permissions → Add permission
→ Microsoft Graph → Application permissions → `Mail.Send` → **Grant admin
consent**. Consent is the step people skip; `cti-mailer --check` decodes the
token and reports which roles are actually present, so you find out now rather
than at 6am.

Then scope it. `Mail.Send` as an application permission is tenant-wide by
default — the app could send as *any* mailbox in the tenant. Restrict it with an
Application Access Policy:

```powershell
New-ApplicationAccessPolicy -AppId <CLIENT_ID> `
  -PolicyScopeGroupId cti-agent-mailboxes@example.com `
  -AccessRight RestrictAccess `
  -Description "CTI fleet: security mailbox only"

Test-ApplicationAccessPolicy -Identity CTI_MAILBOX -AppId <CLIENT_ID>
```

Do this even though it's optional. A leaked client secret that can send as
anyone in the organization is a phishing platform; one scoped to a single
mailbox is a contained incident.

---

## Configuration reference

Every setting the fleet reads lives in `/etc/cti-agent/fleet.d/`:
`00-core.env` for what several lanes share, plus one file per lane for that
lane's own. Each unit loads core, then its lane's file; a hand run through
`sudo cti-agent` loads the same files (the list is `FLEET_ENV_FILES`).
`fleet/fleet.d.example/` is the authoritative copy, with the same notes as
below inline — this section is for reading before you start, those files are
for editing. Which file a setting goes in is `file:` in
`fleet/settings.manifest`. Secrets and logins are systemd credentials, never
in a settings file (`sudo cti-agent-secrets set NAME`).

The example `00-core.env` sets only six settings: `FLEET_HOME`,
`CTI_AGENT_DIR`, `REPORT_PATH`, `FLEET_FEEDS`, `FLEET_ORG` and
`FLEET_USER_AGENT`. Every other shared setting is there commented out, with
its default; `cti-agent-onboard` uncomments what the chosen lanes need. A
box's existing file is not changed.

| Where it lives | Mode |
|---|---|
| `install-fedora.sh` → `/etc/cti-agent/fleet.d/*.env` | `0640 root:ctiagent` |

The `TRIAGE_*` settings (advisory triage) belong in `fleet.d/digest.env`, not
`00-core.env`. One left in core is still read, and `fleet-config check` lists
it under `IN CORE, BELONGS IN A LANE'S FILE`, which `cti-agent-doctor` shows as
a WARN, not a FAIL.

**Check your work rather than discovering a gap one lane at a time:**

```bash
fleet fleet-config check     # missing, misspelt, in the wrong file; never prints a value
fleet cti-mailer --check      # every required setting, its state, then the Graph token
fleet cti-budget status      # the quota ceilings, as actually parsed
```

`fleet-config check` and `cti-mailer --check` report *all* missing settings at
once. Run them before anything else. `sudo cti-agent-onboard --dry-run` lists
the empty settings and unstored secrets of the lanes this box runs, and
`--for-real` asks for each.

### Which lanes this box runs

| Variable | Notes |
|---|---|
| `FLEET_LANES` | The lanes this box runs, comma-separated, by the names in `/opt/cti-agent/share/lanes.list`: `checkin`, `digest`, `scout`, `patchtuesday`, `appscan`, `appowners`, `domains`, `vmscan`, `defender`, `assess`, `supplier`, `mailbox`, `proton`, `mailbrief`, `mailclean`. **Unset or empty: no lanes** (a new box starts there; an upgrade from before opt-in lanes writes the box's lanes out). A name that is no lane stops the install |

For each lane left out: the installer turns its timer off, `fleet-config check`
no longer requires its settings, `fleet-timers` ends with an "Off on purpose"
line naming it, the check-in treats it as off rather than broken, and
`run-credcheck` skips its checks. `cti-agent-onboard` sets this for you.

**Syntax.** `KEY=value`, one per line, no `export`, no spaces around `=`.
Values are read literally — don't quote unless the value contains a space. A
later duplicate of a key wins, which is the failure mode when you paste a
block onto the end of an existing file.

### 1. Microsoft Graph — required by the lanes that use it

A new box's `00-core.env` leaves these commented out. `cti-agent-onboard`
uncomments the ones the chosen lanes need.

An Entra app registration with **application** permissions `Mail.Read` and
`Mail.Send`, both admin-consented. Delegated permissions cannot work: there's
no signed-in user on a timer at 06:00.

| Variable | Where to get it |
|---|---|
| `TENANT_ID` | Entra ID → App registrations → your app → Overview → Directory (tenant) ID |
| `CLIENT_ID` | same page → Application (client) ID |
| `CLIENT_SECRET` | Certificates & secrets → New client secret. Shown once. **Note the expiry** — when it lapses the error says authentication failed, not "your secret expired" |
| `GRAPH_MAILBOX` | the shared mailbox to read and send as. No default |
| `GRAPH_FOLDER` | folder display name as it appears in Outlook. Default `inbox` |
| `GRAPH_LOOKBACK_HOURS` | how far back each ingest reads. Default `24` |
| `CTI_REPLY_MAILBOX` | optional; where replies to fleet questions go. Defaults to `GRAPH_MAILBOX` |

`GRAPH_MAILBOX` has no default on purpose. It used to fall back to a hardcoded
address, which meant an unconfigured install read someone else's mailbox
instead of refusing to start.

If ingest reports 0 CVEs but the mailbox plainly has mail, check
`GRAPH_FOLDER` first — a rule filing CTI email into a subfolder is the usual
cause.

### 2. Vulnerability scanner — required unless `LOOKUP_PROVIDER=none`

| Variable | Notes |
|---|---|
| `LOOKUP_PROVIDER` | `qualys` or `none`. `none` makes every CVE `UNKNOWN` — useful for testing the mail path without scanner credentials |
| `QUALYS_BASE_URL` | your **pod**, not the login page. See below |
| `QUALYS_USERNAME` / `QUALYS_PASSWORD` | a read-only account with KnowledgeBase and Host Detection API access. It does not need scan-launch or admin rights |
| `QUALYS_TAG_IDS` | optional. Qualys tag IDs (numbers, not names), comma-separated. Every Host Detection lookup (tickets, briefs, Patch Tuesday) then counts only hosts with one of these tags, e.g. your Cloud Agent tag. Unset: every host |
| `QUALYS_TAG_LABEL` | optional. The scope's name in tickets' "Hosts counted" row and the start-up log, e.g. `Cloud Agent` |
| `QUALYS_PORTAL_HOSTS` | optional. Links in Qualys mail are trusted only to known Qualys hosts: the US pods, and the UI host of the pod in `QUALYS_BASE_URL` (`qualysapi.X` gives `qualysguard.X`), so an EU or other platform needs no setting. List further UI hosts here, comma-separated, only if that rule misses yours. A value that isn't a plain host name stops the run |

```
US POD1  https://qualysapi.qualys.com
US POD2  https://qualysapi.qg2.apps.qualys.com
US POD3  https://qualysapi.qg3.apps.qualys.com
US POD4  https://qualysapi.qg4.apps.qualys.com
EU POD1  https://qualysapi.qualys.eu
EU POD2  https://qualysapi.qg2.apps.qualys.eu
```

Get the pod wrong and it authenticates, returns nothing, and every CVE reads
`NOT_PRESENT`. That is the most dangerous wrong answer this system can
produce, so confirm it against the URL you use for the Qualys UI.

The weekly VM scan report (`run-vmscan`) reads the network team's spreadsheet
to find networks no scan reaches. How it reads the sheet is set in
`fleet.d/vmscan.env`:

| Variable | Notes |
|---|---|
| `VMSCAN_USER_OCTET` | the third octet that marks a location's user network (`10.X.<octet>` inside its /16). Default `30`; `off` counts only a row labelled corp. The report's "How the spreadsheet is read" guide follows it |
| `VMSCAN_EXTRA_LABELS` | row labels the sheet uses beyond the built-in ones, comma-separated, so a label alone on its row isn't read as a new location |
| `VMSCAN_GAP_TEAMS` | who the report asks why a network isn't scanned. Default: the network team. Name everyone who adds networks, e.g. `VMSCAN_GAP_TEAMS="network and M&A teams"` |

### 3. Paths — the group that differs per machine

**This is the one section you cannot copy between boxes.** Everything else is
portable; these are not. A laptop's paths on a server fail several minutes
into a run rather than at startup.

| Variable | Value under `install-fedora.sh` |
|---|---|
| `FLEET_HOME` | `/var/lib/cti-agent` |
| `CTI_AGENT_DIR` | `/opt/cti-agent/agent` |
| `QUALYS_KB_CACHE` | unset (commented out in the example): defaults to `$FLEET_HOME/state/qualys_kb_cache.json`, which is `/var/lib/cti-agent/state/qualys_kb_cache.json` |
| `REPORT_PATH` | `/var/lib/cti-agent/reports/raw-latest.md` |
| `FLEET_FEEDS` | `/etc/cti-agent/feeds.txt` |
| `QUALYS_KB_MAX_AGE_HOURS` | `168` |

`CTI_AGENT_DIR` is the one that bites. `run-digest` looks for
`$CTI_AGENT_DIR/cti-agent` and falls back to `go run ./cmd/cti-agent`, which
recompiles on every digest; wrong means slow at best and `CTI_AGENT_DIR not
set or not found` at worst.

Past `QUALYS_KB_MAX_AGE_HOURS` the agent tries an incremental refresh, then a
full rebuild, and if both fail it uses the stale cache while marking every
`UNKNOWN` as *coverage UNVERIFIED* rather than implying absence.

`FLEET_CODE` and `FLEET_ENV_FILES` are set by systemd and by the `cti-agent`
wrapper. Set them by hand only when invoking a lane directly with neither in
play.

### 4. Recipients and the send gate — required by the lanes that send

The shared ones are commented out in a new box's `00-core.env`.
`cti-agent-onboard` uncomments the ones the chosen lanes need.

| Variable | Notes |
|---|---|
| `DIGEST_TO` | scheduled digest recipients, comma-separated |
| `DIGEST_CC` | additional recipients on CC, comma-separated. For individuals who should see the digest but are not the DL |
| `DIGEST_CC_FROM_ALLOW_TO` | `true` to also Cc everyone on `VM_ALLOW_TO`. One edit instead of two — read the caveat below |
| `VM_ALLOW_TO` | **hard allowlist, enforced in code, covering To *and* Cc.** A send to any address not listed is refused. Defaults to `DIGEST_TO` only — so a `DIGEST_CC` address must be added here too. Named `FLEET_ALLOW_TO` before 1.3.1; the old name is still read, and both set to different lists refuses to send |
| `WAS_TO` | AppSec report recipients - the people who own application code. **No default, and no fallback to `DIGEST_TO`** |
| `WAS_ALLOW_TO` | allowlist for `WAS_TO`. **Fail-closed:** unset means `cti-mailer --lane was` refuses, naming the variable, and `--approve` does not override an empty list. May reference another list by name - `WAS_ALLOW_TO=$VM_ALLOW_TO,appdev@example.com` - with cycles caught; wildcards such as `$*_ALLOW_TO` are refused |
| `DOM_TO` | domains-check recipients - the security team. **No default, no fallback** |
| `DOM_ALLOW_TO` | allowlist for `DOM_TO`. Fail-closed, same rules as `WAS_ALLOW_TO` |
| `DOMAINS_FILE` | the domain inventory, default `/etc/cti-agent/domains.txt`. Not in the repository. One domain per line plus markers `send`, `receive`, `saas`, `unknown`, `legacy`; no marker means no mail, and `send` alone means send-only |
| `GODADDY_PAT` | GoDaddy Personal Access Token, `domains.domain:read` only. Unset: registrar checks are skipped and the subject says so |
| `DOMAINS_REGISTRAR` | `godaddy` (the default) or `none`, for a registrar the lane can't read. `none`: the report says no registrar is configured and names the checks that don't run, with no `[REGISTRAR NOT CHECKED]` alarm, `--check` passes, and the check-in doesn't escalate. Any other value stops the run |
| `DOMAINS_DKIM_SELECTORS` | DKIM selectors to probe; empty uses a built-in list. DKIM keys cannot be enumerated, so add your mail service's selector |
| `DOMAINS_DNS_SERVERS` | DNS the domains lane asks. Empty = public resolvers, so internal split-horizon DNS cannot hide a domain's public records; `system` = this host's; or a list of IPs |
| `DOMAINS_SMTP` | `off` disables the MX greeting/STARTTLS probe. On by default |
| `DOMAINS_SMTP_PORT` | port for that probe, default 25 |
| `DOMAINS_ALLOW_PRIVATE` | `1` lets the probes connect to a name that resolves to a private or reserved address. Default: such a name is listed ("web not probed"), not fetched |
| `DOMAINS_DMARC_RUA` | when set, every sending domain's DMARC `rua=` must include it; empty only requires that some `rua=` exists |
| `DOMAINS_MAIL_GATEWAY` | `pod` turns on the domains lane's Proofpoint on Demand log read (needs `POD_CLUSTER_ID` and `POD_API_TOKEN`): a domain with outbound mail is never asked to be locked down. A failed read holds the lock-down tickets for the run. Off when unset |
| `DOMAINS_GATEWAY_DAYS` | whole days of the gateway log to read, 1 to 28. Default 7 |
| `PROOFPOINT_POD_TENANT` | Proofpoint on Demand tenant id (the `00xxxxxx` in `mx0a-00xxxxxx.pphosted.com`). Empty: learned from the inventory's MX records; the gateway section is off when no domain is on PoD |
| `PROOFPOINT_POD_IPS` | Proofpoint on Demand addresses (or CIDR ranges) that some SPF records list directly to stay under the 10-lookup limit; an SPF listing one counts as authorising PoD. Empty: none |
| `DOMAINS_SPF_VENDORS` | `suffix=description,...` naming who an SPF include is for, added to or overriding the built-in list shown in the weekly's SPF section |
| `FLEET_OPERATOR_EMAIL` | a person, not the DL (comma-separated for more than one operator). Escalations and failure alerts. `cti-alert` refuses to run without it |
| `FLEET_DEV_EMAIL` | development only: your own address, for `--to-dev` on `cti-mailer`, `cti-alert` and the four mailing runners, which sends a report **only** there (never CC'd, subject `[DEV TEST] ...`). Nothing scheduled uses it |
| `FLEET_ATTRIBUTION` | footer credit on the digest, the Patch Tuesday synopsis, the AppSec weekly and the application-owner emails. Unset keeps `Generated by the <FLEET_ORG>` |
| `FLEET_REPO_URL` | makes the credit a link. Setting this alone is enough — the text then defaults to `Correlated and published by the <FLEET_ORG> Claude Code Agent Fleet`. **Only `http://` and `https://` are rendered**; anything else is refused and logged, because the value lands in an `href` in Outlook. Read the caveat below before pointing it at a public repository |

### Adding recipients

`DIGEST_TO` is comma-separated, so more addresses need no code — but put
individuals on `DIGEST_CC` rather than `DIGEST_TO`. A distribution list plus
four names on the To line reads as a mail to five parties and invites
reply-all.

```bash
DIGEST_TO=soc@example.com
DIGEST_CC=alice@example.com,bob@example.com
VM_ALLOW_TO=soc@example.com,alice@example.com,bob@example.com,you@example.com
```

**The allowlist covers Cc as well as To.** It has to: a Cc is still a delivery,
and exempting it would make the one control that stops a mis-send trivially
bypassable. The `VM_ALLOW_TO` fallback only covers `DIGEST_TO`, so a Cc
added without updating the allowlist is **refused**, not silently delivered.
That is the right direction to fail, but it does mean two edits.

A Cc that duplicates a To recipient is dropped rather than delivered twice.
Operator escalations are never Cc'd — a question addressed to one person
should not become a thread.

#### One edit instead of two

Maintaining the same addresses in both `DIGEST_CC` and `VM_ALLOW_TO` is
annoying and easy to get half-right. Set `DIGEST_CC_FROM_ALLOW_TO=true` and the
Cc is derived from the allowlist:

```bash
DIGEST_TO=soc@example.com
VM_ALLOW_TO=soc@example.com,alice@example.com,bob@example.com
DIGEST_CC_FROM_ALLOW_TO=true
# -> To: soc@  Cc: alice@, bob@
```

**Know what this changes.** `VM_ALLOW_TO` is a *permission* list — addresses
the fleet **may** mail. Enabling this makes it also a *distribution* list —
addresses the fleet **does** mail. The cost is that adding someone to the
allowlist to approve a single off-cycle send then subscribes them to every
digest from then on. Keep the allowlist to standing recipients and use
`--approve` for one-offs.

Three things it deliberately does not do:

- **It does not Cc `FLEET_OPERATOR_EMAIL`.** That address is added to the allow
  *set* in code so the orchestrator can always escalate; Cc-ing them on every
  digest is not what enabling this asks for. List them in `VM_ALLOW_TO`
  explicitly if you want it.
- **It does not Cc the To recipients.** `DIGEST_TO` is in the allowlist by
  definition, so without this every digest would Cc its own To line.
- **It does not apply to escalations.** Still one recipient, still no thread.

It accepts `true`, `yes`, `1`, `on`. Anything else — including a typo — leaves
it off, because a flag that converts a security control into a mailing list
should not be enabled by accident.

`VM_ALLOW_TO` is the control that stops a confused or compromised agent
mailing your findings somewhere else. Keep it as tight as the job allows.
Mail to `FLEET_OPERATOR_EMAIL` is pre-approved and needs no gate — telling you
something is broken is not an outward-facing send.

### Mailbox cleanup

Once a day, after the digest: mail its owning lane has read to **Archive** (CTI
advisories the digest took a CVE from; Qualys WAS notices the AppSec weekly
reported on), automatic replies to **Deleted Items** whether read or not,
anything else left exactly where it is.

| Variable | Notes |
|---|---|
| `FLEET_PROCESSED_LOG` | Where the agent records which messages it read. Default `$FLEET_HOME/state/processed-messages.json` |
| `FLEET_MAILBOX_BACKLOG_THRESHOLD` | Report when this many inbox messages have no processing record (default 25) |
| `MAILBOX_LOOKBACK_HOURS` | How far back the cleanup looks (default 336 = 14 days since 1.3.2, so the weekly AppSec lane's notices are still in view; was 72). `cti-mailbox --lookback 720h` for a one-off sweep |

```bash
sudo cti-agent cti-mailbox --dry-run             # what it would do; moves nothing
sudo cti-agent run-mailbox-cleanup --dry-run     # the same via the runner
sudo systemctl enable --now cti-agent-mailbox.timer
```

**It needs a new Graph permission.** `Mail.Read` cannot move a message; the app
registration needs `Mail.ReadWrite` as an *application* permission with admin
consent. Apply the `New-ApplicationAccessPolicy` restriction first if you have
not already — without it, that role is tenant-wide, and a leaked client secret
goes from "read this mailbox and send as it" to "move and delete mail in any
mailbox". If you are not running this lane, do not grant it.

**Nothing here can permanently delete mail.** `internal/graph` implements
move-to-folder and nothing else. Graph's `DELETE /messages/{id}` and the purge
endpoints are not in the codebase, so "delete" means Deleted Items —
recoverable from there and then from Recoverable Items — and emptying that
folder stays a person's job.

#### Three refusals, and why each one is a refusal rather than a warning

**No processing record, no move.** The operator's rule was "make sure a given
email has been processed before deleting it", and that is a claim about the
past, so something has to have written it down. `cti-agent` now records every
message it reads — id, subject, whether it carried a CVE, and what the sending
system declared about auto-replies — and cleanup will not touch an id that is
not in that log. Inferring "processed" from something adjacent, like a report
existing or a digest having been sent, is true in plenty of cases where the
message was never read.

**No mail read today, no archiving.** A day where the digest read nothing —
it broke, a credential expired, the mailbox went quiet — is a day to file
nothing away. A day it read only out-of-office replies does not count either.
A day with no CVE does: whether the feeds named a CVE says nothing about
whether the fleet is working, and until the fix in 1.6 ([docs/CHANGELOG-1.x.md](../docs/CHANGELOG-1.x.md))
that check held every archive on every quiet day. Since 1.3.2 the auto-replies themselves are still
deleted that day: skipping whole days is how they piled up, and deleting one
needs no fleet health.

**Say how to run it.** `--for-real` moves mail and `--dry-run` moves nothing;
with neither the command prints usage and exits 2. The systemd unit passes
`--for-real` explicitly, so the decision to modify mail is visible in the unit
file rather than buried in a default. `task mailbox` passes `--dry-run`.

#### Precedence (1.3.2)

The rules run in this order and the order is the safety property:

0. The fleet's own report (signed header) → **archive**.
1. An automatic reply → **Deleted Items**, read or not. Headers, or a subject
   that starts like an out-of-office. A subject-only match the digest took a
   CVE from is archived instead: anyone can title a message that way. Only for
   a sender the receiving server authenticated (or internal mail): from an
   unauthenticated sender the marker is the sender's to write, so the message is
   **left** for a person (`auto-reply-unverified` in the plan).
2. No processing record → **leave**.
3. Read by the lane that **owns** it → **archive** after the grace. The digest
   owns what it took a CVE from; the AppSec lane owns the Qualys WAS notices
   its weekly reported on, recorded by `cti-appscan --commit-seen` only after a
   real send (`state/processed-appscan.json`); the VM scan lane owns the "Scan
   Results" notices its weekly combined (`state/processed-vmscan.json`); the
   supplier lane owns the supplier requests it dismissed as not critical or filed
   a Kanban item for, recorded by `cti-supplier --commit-owned`
   (`state/processed-supplier.json`).
4. Anything else → **leave**.

Auto-replies moved above the processed rule on the operator's instruction
that they should always go: below it they went only when the digest happened
to have recorded them, and every out-of-office arriving after the morning read
stayed in the inbox.

#### Rule 4 was "archive", and the first production dry run showed why it cannot be

`CTI_MAILBOX` is not a feed. It is the team's shared reporting mailbox:
everyone reads it, and its contents are how a new starter finds out what has
been happening and how work survives somebody leaving. Mail moved out of it by
a bot is institutional memory taken away from the people who need it, on a
timer, with nobody watching.

With rule 4 as archive, the first real dry run proposed archiving:

```
archive suspicious                                       (processed, no CVE, not an automatic reply)
archive FW: Example Vendor Inc Invoice                   (processed, no CVE, not an automatic reply)
archive Microsoft Defender for Cloud found potential ... (processed, no CVE, not an automatic reply)
archive Qualys: Scheduled Web Application Vuln Scan ...  (processed, no CVE, not an automatic reply)
archive pathway missing again                            (processed, no CVE, not an automatic reply)
```

A colleague reporting a phish in one word, a forwarded invoice, an alert about
an attack path, and two pieces of operational mail — filed away before anybody
triaged them.

The bug is in the reason text. **"The agent read it looking for CVEs and found
none" is not "this has been dealt with"**, and only the first of those is what
the processed-message log records. The instruction was to archive the CTI
emails; archiving everything the agent happened to glance at was a reading of
that instruction nobody asked for.

So only three kinds of message may ever move: mail the lane that owns it has
read (a CTI advisory the digest took a CVE from; since 1.3.2, a scan notice the
AppSec weekly reported on), our own reports, and automatic replies. Everything
else stays where a human can see it - "a lane glanced at it" never archives.

`TestOnlyCTIAdvisoriesAndAutoRepliesEverMove` is the regression test, written
from those real subjects, and `TestEveryInputCombinationIsPinnedDown`
enumerates all ten reachable input combinations so a future edit to the rule
order fails a test instead of losing mail.

Detection is **headers or a subject prefix** — `Auto-Submitted: auto-replied` or
`auto-notified` (never `auto-generated`, whatever `X-Auto-Response-Suppress`
says), or (since 1.3.2) a subject that *starts*
`Automatic reply:`, `Out of Office:`, `Autoreply:` and the like. Until 1.3.2 it was
headers only, and replies from systems that omit them stayed in the inbox for
good. The prefix is matched at the start only (`Re: Automatic reply:` is a
person replying), and a subject-only match that carried a CVE is archived, not
deleted.

#### The backlog count is an ingest monitor

Cleanup reports how many inbox messages it left alone **for want of a
processing record** — not the total it left alone. Once rule 4 became "leave",
the leave count started including a security team's ordinary daily traffic, and
an alarm keyed to it would have fired every day on a perfectly healthy fleet.
An alert that is always on is an alert nobody reads, so the two are counted
separately and the dry run prints both:

```
archive 3   delete 2   leave 5 (0 never read, 5 not CTI mail)
```

Only the first number can indicate a fault. Cleanup escalates above the
threshold. That number is not really about
tidiness: **the digest succeeding every morning while silently reading nothing
looks exactly like a quiet week.** A failed digest is loud; a digest that reads
zero messages and cheerfully reports zero findings is not. A climbing backlog is
the only outward sign, so it is worth an escalation.

#### The footer credit, and what `FLEET_REPO_URL` actually publishes

`FLEET_ATTRIBUTION` and `FLEET_REPO_URL` put a credit line at the foot of the
daily digest and the monthly synopsis. Both unset keeps the wording the emails
have always carried, so a fresh install advertises nobody.

Setting the URL is a small edit with a wide effect, so it is worth being
deliberate about. It puts a clickable link in **every** digest that reaches the
distribution list, which makes it an advertisement for whatever is at the other
end. If that is a public repository, everyone on the DL — and anyone they
forward to — has a direct route to the architecture, the Graph permission
model, and the documented fact that generated reports contain hostname
targeting lists. None of that is secret, and it is reasonable to want the
credit. Just decide it rather than inherit it.

Two specific things to check first:

- **Forks keep old history.** If the repository history was ever rewritten to
  remove internal identifiers, a fork taken before the rewrite still has the
  original commits, and rewriting the origin cannot reach it. Check the fork
  list, not just your own branches.
- **Only `http://` and `https://` become links.** The value ends up in an
  `href` rendered by Outlook, so `javascript:`, `data:` and `file:` are
  refused and logged rather than rendered. Both the Python digest and the Go
  synopsis apply the same rule, and a test asserts they agree — two
  implementations of "is this a safe link" that disagree is a bug waiting for
  whichever email gets the odd URL.

### Audit trail

All optional. The fleet writes one RFC 5424 syslog line for each mail sent or
moved, Jira write and owners change to `AUDIT_DIR`, one file per UTC day. Detail
in [SECURITY.md](../SECURITY.md#the-audit-trail), [Operating the fleet](../docs/guides/operations.md#11l-the-audit-trail)
and `man cti-audit`.

| Variable | Notes |
|---|---|
| `AUDIT_DIR` | Where the trail is written (default `/var/log/cti-agent`). `off` discards it; tests and development only |
| `AUDIT_RETAIN_DAYS` | The daily mailbox cleanup deletes audit files older than this (default 120). A non-numeric or zero value falls back to 120 with a board WARN |
| `AUDIT_SYSLOG_ADDR` | `host:port` of a collector to forward each line to, in addition to the file. Unset: no forwarding |
| `AUDIT_SYSLOG_PROTO` | `tls` (default; verifies certificate and host name, TLS 1.2 or later), `tcp` or `udp`. `tcp` and `udp` are unencrypted, must be asked for by name, and are allowed only to a collector on this host |

```bash
sudo cti-agent cti-audit --check     # directory writable? collector reachable?
```

### 5. Report content

| Variable | Notes |
|---|---|
| `REPORT_HOSTNAMES` | `full`, `redact` or `count` |
| `REPORT_REDACTION_SALT` | required for `redact` to mean anything |

`full` is the default and the right choice for most teams: a finding nobody
can locate is not a finding. Understand what it means, though — the digest
becomes an inventory of vulnerable machines sitting in an inbox.

`redact` produces stable, non-reversible `host-xxxxxxxx` pseudonyms. **With an
empty salt they are trivially reversible** by anyone who can guess a hostname,
so the report header says so when it's unset. Changing the salt changes every
pseudonym and breaks continuity with older digests.

### 6. Enrichment

| Variable | Notes |
|---|---|
| `NVD_API_KEY` | free, from [nvd.nist.gov](https://nvd.nist.gov/developers/request-an-api-key). Without it NVD throttles to 5 req/30s, so a 50-CVE day spends ~5 minutes of the digest window. With it, 50 req/30s |
| `FLEET_USER_AGENT` | what the fleet sends to the sites it polls: NVD, EPSS, CISA and your feeds, Microsoft and the Patch Tuesday wrap-ups, and the domains web check. `GRAPH_MAILBOX` is appended as the contact, `(+mailto:...)`, so a publisher who sees the traffic can write instead of blocking; a `(...)` comment in the value replaces it. Never a browser's agent |

### 7. Claude Code — check-in, supplier, mailbrief and triage

The check-in, supplier and mailbrief lanes call `claude`, and so does the
digest when `TRIAGE_ENABLED=1`. **An unset token never costs the morning
email:** the check-in stops, mailbrief lists every message as Not sorted,
supplier marks every request Unsure, and the digest goes out untriaged.

Set exactly one of these. `run-checkin` verifies before every beat rather than
hanging on a prompt nobody can answer.

| Variable | Bills against | Notes |
|---|---|---|
| `ANTHROPIC_API_KEY` | metered tokens | From platform.claude.com. Revocable on its own without touching anyone's login. Pick this if you have Console access |
| `CLAUDE_CODE_OAUTH_TOKEN` | a subscription seat | `claude setup-token` on any machine you're already logged into. **The only workable option on Fedora**, where `ctiagent` has no login shell. Expires in ~a year and the heartbeat stops dead when it does |
| `ANTHROPIC_AUTH_TOKEN` | your gateway | For an LLM gateway or proxy fronting Claude |
| *(none — log in as the account)* | a subscription seat | Needs a login shell, which the Fedora layout doesn't give it: `sudo -u ctiagent HOME=/var/lib/cti-agent claude` |

`CLAUDE_BIN` pins the binary; blank auto-detects `/usr/bin/claude` (dnf) or
`/usr/local/bin/claude`. It must be root-owned - a copy in the service
account's HOME is refused. `CHECKIN_MODEL` picks the heartbeat's model (`haiku`,
`sonnet`, `opus`, `fable` or a full `claude-...` id); blank is the account's
default, and anything else refuses the beat with an ERROR on the board. `CLAUDE_CONFIG_DIR`
moves credentials elsewhere — leave it blank, the default is already under
`FLEET_HOME`.

All the subscription options share a person's seat with an unattended process.
The API key costs money instead. There is no option that avoids both.

**The check-in unit imports six secrets, no more:** the three Claude
credential names above (store one) and Graph's `TENANT_ID`, `CLIENT_ID` and
`CLIENT_SECRET`, for `cti-alert`. A test holds it to exactly that set. The
beat reads untrusted mail, so it no longer runs any lane's `--check`, nor the
`cti-mailbox --dry-run` and `cti-patchtuesday --dry-run` previews (they read
the mailbox, Jira and the scanner): `run-credcheck`, in its own
`cti-agent-credcheck.service` with the lanes' secrets, runs the checks daily
at 05:30 and writes `reports/credcheck.txt`, which the beat reads. A line that
contains a stored credential's value is withheld whole. When a beat needs a
preview, it asks the operator to run one.

### 8. Quota ceilings

Covered in full under [Rationing the quota](#rationing-the-quota).
`FLEET_BUDGET_WINDOW_HOURS`, `FLEET_BUDGET_WINDOW_BEATS`,
`FLEET_BUDGET_DAILY_BEATS`, `FLEET_BUDGET_BACKOFF_BASE_HOURS`,
`FLEET_BUDGET_BACKOFF_MAX_HOURS`, `FLEET_BUDGET_FILE`.

### 9. Proton Mail Bridge (proton, mailbrief, mailclean)

Only a box that runs one of these three lanes needs these. Proton Mail
Bridge runs on the box as its own service; the fleet does not install it.
The Bridge settings live in `00-core.env`, because three lanes read them
(sections 11 and 12 of the example), all commented out with their defaults.

| Variable | Notes |
|---|---|
| `PROTON_BRIDGE_ADDR` | Bridge's IMAP address. A loopback IP only. Default `127.0.0.1:1143` |
| `PROTON_BRIDGE_SECURITY` | `starttls` (Bridge's default) or `ssl`, as Bridge says. Default `starttls` |
| `PROTON_BRIDGE_CERT` | Bridge's own `cert.pem`, copied here `root:ctiagent 0640`. Only this certificate is accepted; copy it again when Bridge makes a new one. Default `/etc/cti-agent/proton-bridge.pem` |
| `PROTON_FOLDER` | the folder to read, as Bridge names it: `INBOX`, `Folders/<name>` or `Labels/<name>`. ASCII only. Default `INBOX` |
| `PROTON_AUTHSERV_ID` | whose Authentication-Results headers to believe. Default `mail.protonmail.ch` |
| `PROTON_SMTP_ADDR` / `PROTON_SMTP_SECURITY` | Bridge's SMTP side, which the rollup is sent through (mailbrief only). Loopback only, same pinned certificate. Default `127.0.0.1:1025`, `starttls` |

The login is two credentials, never in a settings file:
`sudo cti-agent-secrets set PROTON_BRIDGE_USER` (Bridge's IMAP user name) and
`sudo cti-agent-secrets set PROTON_BRIDGE_PASSWORD` (the mailbox password
Bridge shows, never the Proton account password). Setting up Bridge, and
each lane's own settings: [The proton lane](../docs/lanes/proton.md) and
[The personal mail lanes](../docs/lanes/mailbrief.md).

### 10. Defender for Cloud (defender)

Only a box that runs the defender lane needs these. The lane reads Azure as
its own Entra app registration, separate from the Graph mail app, with the
Reader role on the management group (or on each subscription). The tenant is
`TENANT_ID`, the Graph app's. Section 13 of the example `defender.env`.

| Variable | Notes |
|---|---|
| `DEFENDER_TO` / `DEFENDER_ALLOW_TO` | who gets the attack-path email, and the allowlist it must pass. Its own pair with no fallback: unset, it refuses to send. In `defender.env` |
| `DEFENDER_SUBSCRIPTIONS` | the subscriptions to read, comma-separated. Unset: every subscription the app can read. In `defender.env` |
| `DEFENDER_MIN_RISK` | the lowest attack-path risk to report and ticket: `Low`, `Medium`, `High` or `Critical`. Default `High`. In `defender.env` |
| `JIRA_DEFENDER_PROJECT_KEY` / `JIRA_DEFENDER_ISSUE_TYPE` | where the path tickets go. Unset: `JIRA_PROJECT_KEY` and `JIRA_ISSUE_TYPE`. The project must also be in `JIRA_ALLOW_CREATE`. In `00-core.env` |

The app's login is two credentials, never in a settings file:
`sudo cti-agent-secrets set DEFENDER_CLIENT_ID` and
`sudo cti-agent-secrets set DEFENDER_CLIENT_SECRET`. Then
`sudo cti-agent cti-defender --check`. Detail:
[The defender lane](../docs/lanes/defender.md).

Its security alerts (`run-defender --alerts`, its own timer) use the same app
and recipients, and these:

| Variable | Notes |
|---|---|
| `DEFENDER_ALERT_MIN_SEVERITY` | the lowest alert severity to mail and ticket. Default `High`. In `defender.env` |
| `DEFENDER_ALERTS_LOOKBACK_DAYS` | how many days of alerts each run reads. Default `7`. In `defender.env` |
| `JIRA_DEFENDER_DISMISS_TRANSITION` / `JIRA_DEFENDER_DISMISS_RESOLUTION` | how to close a ticket whose alerts were all dismissed. Unset: the same as for resolved ones. In `00-core.env` |

### 11. The compromise assessment (assess)

Only a box that runs the assess lane needs these. It reads SharePoint as the
fleet's Graph app, with a `Sites.Selected` read grant on the assessor's site.
Section 14 of the example `assess.env`, which holds them all.

| Variable | Notes |
|---|---|
| `ASSESS_DRIVE_ID` / `ASSESS_FOLDER` | the document library, and the folder in it, from the library's root |
| `ASSESS_TO` / `ASSESS_ALLOW_TO` | who gets the summary with the full brief attached, and the allowlist it must pass. No fallback: unset, it refuses to send |
| `ASSESS_SUMMARY_ONLY_TO` / `ASSESS_SUMMARY_ONLY_ALLOW_TO` | a second audience that gets the summary without the brief. Unset: nobody |
| `ASSESS_ASSESSOR` | the name the email gives the assessor. Default `Assessor` |
| `ASSESS_TOP_N` | the length of the top list, 1 to 50. Default `10` |
| `ASSESS_TICKETS` | `1`: file one Jira ticket per action on the top list, in `JIRA_PROJECT_KEY`. Default `0`: the list is a preview |
| `ASSESS_MODEL` | the Claude model that chooses the top list and reads a slide the parser could not: `haiku`, `sonnet`, `opus` or a full id. Unset: no model is asked, and the list is ranked by points |

It has no credential of its own. With the CrowdStrike client stored
(`FALCON_*`), it sets each number beside CrowdStrike's. Then
`sudo cti-agent cti-assess --check`. Detail:
[The assess lane](../docs/lanes/assess.md).

### Starting from existing files

Settings copied in from the Go agent's own `.env` carry only the agent's
variables — the fleet-specific ones won't be there at all. Check before
debugging lane by lane:

```bash
sudo cti-agent fleet-config check          # MISSING lists each required setting not set
sudo cti-agent-onboard --dry-run           # the empty settings and unstored secrets of this box's lanes
```

Both look only at the lanes in `FLEET_LANES`. A diff against the example
files would not: most shared settings are commented out there, and it would
list the settings of lanes the box doesn't run. Add what is missing with
`sudo cti-agent-onboard --for-real`, or by hand in the file the example puts
it in. Secrets never go in these files: `sudo cti-agent-secrets set
NAME`. A box still holding a 1.x settings file: see
[Coming from 1.x](../docs/guides/configuration.md#coming-from-1x).

`install-fedora.sh` validates the four path settings against the box on every
run and prints the expected value for each. It does not rewrite them — mode
and ownership are the installer's business, the contents are yours.

---

## CISA KEV remediation deadlines

Every KEV entry carries a `dueDate` set by CISA under BOD 22-01. The enrich
lane already downloaded the whole catalogue to get the known-exploited flag, so
the deadline was sitting in the enriched JSON unused. It is now the only date in
this system that somebody outside the company set — which makes it far more
durable in a patching argument than an internal opinion about severity, and the
one line item a non-technical reader can act on without translation.

```bash
fleet cti-kev                    # newest enriched file, markdown
fleet cti-kev --horizon 30       # widen the "due soon" window from 14 days
fleet cti-kev --hosts            # sample hostnames (empty for run-digest reports)
fleet cti-kev --json             # for scripting
fleet cti-kev --quiet            # silent when nothing is overdue or due soon
```

**Everything is restricted to findings the scanner actually found here.** A
deadline on a CVE you do not run is not an obligation. Counting those inflates
the number, and the first time someone checks one and finds it irrelevant the
whole section stops being read — which costs more than it ever gained. CVEs
with deadlines that are `NOT_PRESENT` or `UNKNOWN` are reported as separate
counts, never mixed into the overdue list.

Three deliberate choices:

**The deadline does not change the priority.** A due date is an obligation
about a risk, not a change to the risk. If it moved findings between bands, the
same CVE would be Sev5 one week and Sev4 the next with nothing about your
environment having changed.

**Host count still outranks lateness in the digest.** An earlier cut sorted by
lateness first, which pushed a 40-host Sev5 below a 4-host Sev5 — the same
inversion as the CVSS-gated Sev4 bug this scoring exists to prevent. Blast radius
is the risk; lateness breaks ties after it. `cti-kev` orders by lateness
instead, because that is where compliance questions get answered.

**Due today is not overdue.** The day is not over. Comparison is by calendar
date, not wall clock, so "due today" does not flip to overdue at noon.

The digest gains a red banner and a subject-line suffix when something is past
due, and nothing at all when nothing is. A banner that reports "nothing
overdue" every morning is a banner nobody reads by Thursday.

`UNKNOWN` findings with a deadline get their own line, because they are the
genuinely uncomfortable case: a published federal due date on something you
could not check coverage for is not a clean result, it means you did not look.

---

## The monthly Patch Tuesday synopsis

Once a month Microsoft ships a defined set of fixes and the patching team needs
one email. This lane builds it from Microsoft's own release data (the Security
Update Guide API), cross-checked against BleepingComputer's write-up, plus the
one thing neither can tell you — what landed on *our* machines.

```bash
fleet run-patchtuesday --dry-run          # render, send nothing
fleet run-patchtuesday --for-real         # send to DIGEST_TO
fleet run-patchtuesday --month 2026-08    # replay a past month, never sends
```

### Run by hand for now

Both article sites refuse the Azure box (Cloudflare bot checks; the Qualys
blog answers 403), so `cti-agent-patchtuesday.timer` is **disabled** and the
operator runs the lane each month: save the Qualys review and the
BleepingComputer article in a browser, copy them to
`/var/lib/cti-agent/inbox/patchtuesday/YYYY-MM/` (names containing `qualys` /
`bleeping`, `.html` or `.txt`), dry-run, test-send to yourself with
`run-patchtuesday --to-dev`, then send. The lane reads the saved copies instead of fetching
(`cti-patchtuesday --drop-dir`, default that folder). Without them it still
sends from Microsoft's data, and its sources line says where to save them.
Step by step: [CHEATSHEET.md section 7a](../CHEATSHEET.md#7a-patch-tuesday-run-by-hand-monthly).

### Why it is a lane and not part of @scout

`@scout` polls feeds continuously for CVE IDs and dedupes them. It has no
notion of a monthly anchor, cannot lift a QQL query string out of prose, and
produces findings rather than an article. This lane adds a different axis: the
**vendor release cycle**. The question is not "what is new today" but "what did
this release land on us, and what do we tell the people who have to patch it".

It reuses rather than reinvents: the Qualys KnowledgeBase cache for CVE→QID,
Host Detection for presence, the Sev5–Sev1 bands, and `cti-mailer` as the single
outbound channel. Presence still comes only from the scanner.

### What the email contains

In this order, matching the format the team already reads:

1. **Microsoft's numbers** — total, critical, important. From the sources.
2. **Our exposure** — *"The Exposure for <org> is ~1510 new vulnerabilities
   across 777 hosts."* From Host Detection. Detections sum; **hosts are
   unioned**, because the same machine appears under many QIDs and summing
   them produces a host count larger than the estate.
3. **The QQL** — the most-used line in the whole email. Two of them: the
   query Qualys published for the release, verbatim (when the review was
   read), and then ours narrowed to the QIDs with assets here.
4. **The patches present here — one row per QID**, with host count, QDS and the
   date it was last seen, and the CVEs each one fixes.
5. Zero-days, Edge, products covered, the category table, Adobe.
6. Both source links, with any that failed marked as such.

#### Why the table is QIDs and not CVEs

A QID is one thing somebody installs; a CVE is one thing Microsoft fixed, and
a cumulative update carries hundreds of them. Keyed by CVE, the August replay
produced 353 rows, nearly all of them the same two QIDs on the same 331 hosts
— one fact stated hundreds of times, with the other eleven patches pushed
below the cut. Keyed by QID it is a dozen rows that each mean *patch this*.

The old **Sev5–Sev1 column is gone.** It could only be filled from the daily
enrich lane's output file, and the daily has never seen a Patch Tuesday CVE —
so a report about 353 CVEs printed *"severity bands for 0 of 353"*, a column
that as deployed could not hold a value. **QDS** replaces it: the Qualys
Detection Score, 1–100, which arrives in the same Host Detection response as
the host count. It cannot go missing because another lane did not run.

The number is printed without a severity word. Qualys does band QDS, but this
lane has not verified the thresholds against Qualys' own documentation, and a
band that is confidently one step wrong is worse than a bare number.

### The QQL is never paraphrased

Someone pastes this into the Qualys console. A reworded query silently returns
a different set and they act on it. Preference order:

| Source | When | Why first |
|---|---|---|
| Whatever Qualys published, verbatim | whenever the review carries a QQL | Run in the console it returns **every** QID in the release that has assets against it. It is their query for their release, reproduced byte-for-byte |
| QIDs with open detections here | the review published no QQL | Ours is a *subset* of the release, and the source line says so |
| A CVE filter | no QID mapping at all | Still usable on the morning it matters |

The published query used to be *second*, behind one built from whatever QIDs
this lane had managed to correlate. That put a subset in the headline whenever
the KnowledgeBase mapping lagged a release — which is most of the first
week — and said nothing about being one. Both now appear: theirs first, ours
below it, labelled as the narrower one.

The generated form is byte-compatible with what has gone out by hand for
months: `vulnerabilities.vulnerability: ( qid: 110525 or qid: 110526 ... )`.

### The timing is not "the second Wednesday"

It is **the Wednesday after the second Tuesday**, which is not the same thing
and the difference is not cosmetic. Whenever the 1st of the month falls on a
Wednesday, the second Wednesday lands **six days before** Patch Tuesday —
April and July 2026, September and December 2027, and ten of the next
seventy-two months. A timer set on the second Wednesday would wake up before
the content it is meant to summarise exists, find nothing, and report an empty
month.

Patch Tuesday + 1 is always a Wednesday and always falls on the 9th–15th,
verified across 2026–2040. Hence `OnCalendar=Wed *-*-09..15`, and
`FLEET_PATCHTUESDAY_TIME` for the hour.

The lane also refuses to summarise a release that has not happened yet, so a
manual run early in the month reports on last month rather than producing a
confidently empty email.

### Testing it against a month you already sent

```bash
fleet run-patchtuesday --month 2026-08
```

A replay renders and **stops**. Re-mailing August's synopsis in September to
the distribution list is not a test, so sending a replay needs `--for-real` on
top of `--month`.

### Degradation

| Situation | Behaviour |
|---|---|
| Qualys blog unreachable | Listed as "optional, not read". Not a degradation: only its published QQL is lost, and the lane builds one from our detections |
| BleepingComputer unreachable, Microsoft's data loaded | Sends from Microsoft's data; the article is commentary, so the report is not marked incomplete. The sources line says where to save a copy |
| Microsoft's data unreachable | Figures fall back to the articles. Sends with an *Incomplete sources* banner saying what it was built from and what could not be read. The banner says the exposure figures are unaffected — but only when they actually are |
| No source at all | **Sends nothing**, exits non-zero, `cti-alert` fires. A synopsis assembled from nothing looks like a quiet month |
| Qualys correlation fails | Sends the public synopsis. Exposure reads *"was **NOT MEASURED** in this run: <reason>"* and names the reason. It must not say anything about the KnowledgeBase, which it never reached |
| KnowledgeBase cache unavailable, review published QIDs | Correlates on the published QIDs alone and marks the coverage note stale. Losing the mapping degrades the measurement; it no longer cancels it |
| No QID from *either* route | Exposure reads *"not yet measurable"*, never *"0"*. Normal within a day or two of a release, and not a clean result |
| QIDs queried, nothing open | *"no open detections across the N QID(s) checked"* — with the count, so the reader can see the query had something to ask about |

The distinction between rows three and five is the one that matters most.
"We did not look" and "we looked and found nothing mappable" are opposite
facts, and the first version of this lane could not tell them apart: a run
with no Qualys credentials printed *"the Qualys KnowledgeBase has no QID
mapping for any CVE in this release"* — above a QQL listing fifteen usable
QIDs. `Exposure.Attempted` exists so that the zero value cannot be mistaken
for a measurement.

**Both routes to a QID are used, not just the mapping.** The Qualys review
prints the release's QIDs inside the QQL it publishes for readers; the lane
parses them out and queries Host Detection for them in addition to whatever
the CVE→QID mapping resolves. The union matters because neither route
contains the other, and because the mapping is least complete on exactly the
morning the email goes out. The stderr log reports how many QIDs came from
each route, and the exposure line credits the published route when it found
detections the mapping would have missed.

### The daily digest leaves this release alone

A Patch Tuesday drops hundreds of Microsoft CVEs into the mailbox in one
afternoon. They belong here, organised by the update that fixes them —
repeated in the daily digest they are several hundred rows saying "Microsoft
released patches", which buries the two or three things the daily exists to
surface.

So the daily holds them back. Not by guessing:

```
cti-patchtuesday  ->  $FLEET_HOME/state/patchtuesday-2026-09.json   {"sent": false}
cti-mailer        ->  synopsis delivered
run-patchtuesday  ->  cti-patchtuesday --mark-sent                  {"sent": true}
cti-agent (daily) ->  reads the manifest, holds back only what is in it
```

**The `sent` flag is the whole safety property.** A manifest written by a run
whose email never went out must not silence anything — otherwise a broken
monthly lane takes the daily's Microsoft coverage down with it, and those CVEs
appear in *no* email at all, from either lane, with nothing anywhere saying
so. `--mark-sent` is called by the runner after the mailer reports success and
nowhere else.

Every other failure falls open. No manifest, an unsent one, an unreadable one,
no `FLEET_HOME` — all mean the daily reports everything exactly as before. A
noisy daily is a bad morning; a daily that silently drops security mail is the
failure this whole codebase is built against.

Two further limits:

- **The window is this month and last month only.** A September CVE arriving
  in December is not an echo of the September email — something is re-raising
  it, and that is the daily's job. An unbounded window would mean the longer
  the fleet runs, the more it silently declines to mention.
- **Held CVEs are listed in full in the raw report** that goes out as the
  digest's attachment, under their own heading, deliberately *not* in the
  `| CVE-` table format the enrich lane parses. Suppression with no record is
  indistinguishable from a parser that missed them.

To check what is being held, or to stop it:

```bash
cat $FLEET_HOME/state/patchtuesday-*.json | grep -c CVE-   # what is on file
jq .sent $FLEET_HOME/state/patchtuesday-2026-09.json       # is it authorised
rm $FLEET_HOME/state/patchtuesday-2026-09.json             # daily reports them again
```

### Outbound hosts

The lane reads `api.msrc.microsoft.com` (Microsoft's release data, the primary
source) and `www.bleepingcomputer.com` (the cross-check) over 443, and tries
`blog.qualys.com` as an optional extra. All three are in the installer's
connectivity preflight. The Qualys blog answers `HTTP 403` to Azure addresses
whatever the request looks like, and BleepingComputer's Cloudflare check
refuses the box too; that is why the articles are saved by hand into the
release's inbox folder (above). A missing Qualys copy is listed as "optional,
not read" and costs only its published QQL, which the lane rebuilds from our
own detections.

---

## The weekly AppSec report

`@appscan`, `cti-agent-appscan.timer`, Fridays 07:30. Operating detail is in
[RUNBOOK 11f](../docs/lanes/appscan.md#11f-the-weekly-application-security-lane); this is
the shape of it.

### What it reads

The DAST scanner's own **scan-completion emails** in the CTI mailbox - Qualys
WAS / TotalAppSec today - plus per-finding detail from the scanner's API where
the credentials allow. The API is optional by construction: without it the
report still carries every count, from the email.

`internal/appscan` is a provider boundary, the way `internal/vulnlookup` is for
host VM, but **push-shaped** rather than query-shaped: a scanner finishes and
tells you, so the primitive is "recognise and parse a completion notification".
A new scanner (Invicti, Wiz) is a `Provider` - `Name`, `Recognises`, `Parse` -
and needs no credentials at all. An API is a second, optional interface,
`DetailFetcher`.

### Closing the ticket of a deleted web app

Delete the web app in Qualys (the one manual step) and the next Friday run
closes its open Jira ticket with a comment. Guarded: only when the scanner's
complete web-app list was fetched that run; only tickets labelled `cti-appscan`
and `cti-appscan-<numeric id>` that carry the fleet's own state property; the
list must agree with that run's scans and the tickets file be under 24 hours
old; at most 3 per run and never most of the open queue (more closes none and
warns); gated by `JIRA_ALLOW_CLOSE` (project keys, empty = never, separate from
`JIRA_ALLOW_CREATE`) and `--for-real`. The transition is chosen by its Done
status category; `JIRA_CLOSE_TRANSITION` names one when several qualify, and
`JIRA_CLOSE_RESOLUTION` (default `Done`) is the resolution set when its screen
asks for one, for a project that renamed Jira's stock resolution. Needs
the Jira permission "Transition issues". Rehearse with `cti-jira
--appscan-test <id> --for-real`, then `--appscan-close-test CR-NNN` (preview)
and `--for-real`. Detail: [RUNBOOK 11f](../docs/lanes/appscan.md#11f-the-weekly-application-security-lane).

**Ticket priority follows the finding.** `JIRA_PRIORITY_CRITICAL`, `_HIGH`,
`_MEDIUM` and `_LOW` in `00-core.env` name the project's priority for each of
four tiers: CVE tickets by KEV, CVSS and QDS; AppSec tickets by the worst
finding; Defender tickets by the path's risk (critical with a CVE on KEV); the
domains ticket medium, the VM scan ticket low. Unset tiers are filed without a
priority, and a priority Jira refuses is dropped, never the ticket. The fleet
raises a priority it set when the finding gets worse (`JIRA_PRIORITY_RAISE`,
default 1), never lowers one, and never changes one a person set.
`cti-jira --check` lists the names each project offers. Detail: `cti-jira(1)`,
PRIORITY.

### What the email says

- **Open counts, not lifecycle totals.** Qualys reports both and they differ by
  an order of magnitude; the report uses the open (Active) count.
- **Every count says which surface it describes** - *authenticated* or
  *unauthenticated* scan. Both are normal: a public site with no login is fully
  covered by an unauthenticated scan. It is a label, not a gap.
- **SCANNER FAULTS** only for a configured credential that **failed**, or a scan
  that did not finish. A failed login also alerts the operator through
  `cti-alert`, because App Dev cannot fix a scanner credential.
- **A fix under every new finding** - the first sentence of the Qualys
  KnowledgeBase solution for its QID.
- **JIRA TICKETS** - one live ticket per application, assigned to its owner from
  `/etc/cti-agent/app-owners.txt`, carrying every active Serious-or-above
  finding with where, risk, what was found and how to fix it. Commented only
  when the findings change; left alone the week a scan was not trustworthy.
  See [RUNBOOK 11f](../docs/lanes/appscan.md#one-jira-ticket-per-application).
- **NOT SCANNED** - live websites from the domains lane that no Qualys WAS web
  app covers - and **COVERED VIA STAGING** - production sites scanned only
  through a staging copy marked `covers=` in `app-owners.txt`, which tests the
  code but not production's own configuration. See
  [RUNBOOK 11f](../docs/lanes/appscan.md#staging-copies-that-stand-in-for-production).
- **Watchers** - an optional `watchers=a@example.com,b@example.com` field on an
  app's line in `app-owners.txt` (max 10) adds each as a Jira watcher on its
  ticket, on create and every weekly comment. Best-effort: a watcher not found
  or refused is logged and skipped. Needs "Manage watcher list" on the Jira
  API account.
- **New and reopened at Serious or above** get per-finding detail - URL and
  parameter - capped at twelve per application.
- **Its severities are Qualys's, not the fleet's.** The palette matches the
  daily; the words do not, and the footer says so on every send.

### Links

Every URL that arrived in mail is printed as **plain text**: the findings name
attacker-reachable paths on our own sites, and the mail came to a published
address. The one exception is a link this lane **builds** from the scanner's API
record into its own UI - that is clickable, after an https and host check
against hosts registered for that scanner.

### The scanner's own report, attached to each ticket

Optional and **off by default**: `WAS_ATTACH_REPORT=1` in `fleet.d/appscan.env`. On a real
run (not `--dry-run` or `--to-dev`) `run-appscan` previews the tickets to a plan
file, has `cti-appreport` fetch the scanner's report only for applications whose
ticket will be filed or commented, runs `cti-jira --for-real --appscan-reports`
to attach them, then deletes the reports. The scanner is chosen by
`APPSCAN_REPORT_PROVIDER` (default `qualys-was`) behind `appscan.ReportFetcher`.
The scanner's reports contain the scan account's session cookies, so only a
redacted copy is ever written (`0600`, in the unit's PrivateTmp); each is
deleted from the scanner on download and locally after attaching.
Qualys API use is metered from its response headers (`QUALYS_RL_RESERVE`,
`QUALYS_RL_MAX_WAIT`). It never stops the email: no report, no attachment. Test
it by hand first, in the order in RUNBOOK 11f.

Tickets also list the scanner's **unconfirmed** Critical and Urgent findings in
their own "POTENTIAL - please verify" section; potential Serious and below stay
out.

### TLS grades

Off until `APPSCAN_SSLLABS_EMAIL` is set. Before the report, `run-appscan` has
Qualys SSL Labs grade each web app's host and each live website, within
`APPSCAN_SSLLABS_MINUTES` (30). Turning it on:
[TLS grades from Qualys SSL Labs](../docs/lanes/appscan.md#tls-grades-from-qualys-ssl-labs).

### Two weeks instead of one

`run-appscan` takes only `--dry-run`. For any other window, run the binary:

```bash
S=/var/lib/cti-agent/state
sudo cti-agent cti-appscan --since 336h --out $S/a.html --text-out $S/a.txt
sudo cti-agent cti-mailer --lane was --to you@example.com --for-real \
  --html $S/a.html --text $S/a.txt --subject "[TEST 14d] AppSec"
```

The copy still says "this week" - it does not know the window - and each
application still gets one row, from its newest scan.

## The weekly domains check

`@domains`, `cti-agent-domains.timer`, Tuesdays 08:00, security team only
(`cti-mailer --lane dom`: `DOM_TO` against `DOM_ALLOW_TO`, no fallback).
Operating detail is in
[RUNBOOK 11g](../docs/lanes/domains.md#11g-the-weekly-domains-lane). No model is involved.

### What it reads

- **The inventory** - `DOMAINS_FILE`, default `/etc/cti-agent/domains.txt`.
  An operator file, never in this repository: one domain per line, then the
  markers that choose its row in the security team's decision chart - `send
  receive` (active mail domain), `send` (send-only), `receive`, `saas`,
  `unknown`, `legacy`; no marker means no mail at all. **`send` alone is
  send-only**, so mail domains must be `send receive`. Unknown markers and
  duplicates are reported in the email, not ignored. The chart is in
  `man cti-domains` and [RUNBOOK 11g](../docs/lanes/domains.md#1-the-inventory-not-in-the-repository).
- **The GoDaddy account** - `GET /v1/domains` with a read-only Personal Access
  Token (`domains.domain:read`). The client never requests `authCode`; a test
  fails if it ever does. Unset or failing: the report still runs, and its
  subject says `[REGISTRAR NOT CHECKED]`. A fleet whose registrar isn't
  GoDaddy sets `DOMAINS_REGISTRAR=none`: the report says no registrar is
  configured, names the checks that don't run, and raises no alarm.
- **Public DNS and the sites themselves** - ordinary lookups, a GET on 443 and
  80, and the certificate verified separately from whether a page loaded.

### What it checks

| Area | Checks |
|---|---|
| Registrar | every inventory domain is in the account; every account domain is in the inventory - both shown together as **INVENTORY vs GODADDY** at the top of the report when they disagree; a listed registration cancelled, expired or transferred out more than 45 days ago is set aside there for removal and not probed; status ACTIVE; expiry (30/60 days, worse with auto-renew off); transfer lock on; registrar nameservers match DNS |
| Web | **After INVENTORY vs GODADDY (when present) the report opens with WEBSITES: which domains have a live site, which redirect to another domain, which are parked, which have DNS but no working page, and which have no website.** Underneath, everything `sitecheck.go` reported - A/AAAA, CNAME, status, final URL, response time, TLS issuer and names - for the apex and `www.`, one retry on no response. Live means 2xx/3xx, as sitecheck's `active`; a 5xx is a finding. Parked by lander and for-sale markers; sitecheck's GoDaddy markers are kept as **registrar-hosted**, because a real Website Builder site matches them too. Dangling CNAME (takeover); certificate rejected by browsers; HTTP only; `http://` not redirecting to `https://`; a redirect off our domains; certificate expiry 14/30 days |
| Mail delivery (every domain) | sitecheck's `-mxstrict` (every MX host resolves) and `-smtp` (greet the first answering MX, record the banner) plus whether it offers STARTTLS. Each MX host is dialled once per run however many domains share it. If no MX answers at all, outbound port 25 is reported once as blocked rather than 93 times. DKIM key size: under 1024-bit High, 1024 Medium |
| Sending domains | SPF present, single, not `+all`, under 10 lookups; a DKIM key at a known selector; DMARC present, `quarantine`/`reject`, `pct=100`, with `rua=`; an MX unless the domain is send-only |
| Non-sending domains | `v=spf1 -all`; DMARC `p=reject`; a null MX (`0 .`) when it receives nothing either; and anything that suggests it **is** sending - an authorising SPF or a DKIM key - asked as a question. `unknown` domains are reported, never tightened; broken SPF is fixed before any DMARC enforcement is asked for |
| DNS CHANGES FOR IT | the difference between each domain's profile and its DNS: exact records for the lock-down rows (`v=spf1 -all`, DMARC `p=reject`, null MX, DKIM keys deleted), a starting `p=none` DMARC for a sender with none, review items otherwise. A failed lookup never produces a change |
| Week over week | nameservers, MX, SPF, DMARC, CNAMEs, live/parked, certificate issuer, registrar status/lock/auto-renew, and any domain that left the account. Not A records: CDNs churn them |

A lookup that **failed** is reported as not checked, never as a missing
record, and its previous value is carried forward so one timeout cannot
produce a "removed" this week and an "added" next week. A subdomain with no
DMARC of its own is judged by its parent's `sp=`/`p=`.

The footer lists what is **not** checked - CAA, DNSSEC, MTA-STS/TLS-RPT,
DKIM selectors outside the list, subdomains not in the inventory - on every
send.

### The CSV

Every send attaches `domains-<date>.csv`: one row per probed host, with
`sitecheck.go`'s 28 columns first, in its order and under its names, then the
lane's additions (role, registrar-hosted, verified TLS, SANs, HSTS, STARTTLS,
DKIM key size, DMARC policy and rua). A cell starting with `=`, `+`, `-` or
`@` is prefixed with `'`: page titles and banners come from the remote end, and
Excel executes formulas when the file is opened.

### The lock-down ticket

`cti-domains --actions-out` writes the DNS changes as JSON. After the email
has gone, `run-domains` passes that file to `cti-jira --domains-actions`,
which files **one** Jira lock-down ticket for IT (every change needs the same
registrar access); when one is already open it comments only if the list has
changed, and says once when nothing is left. The daily's FLEET TICKETS
section lists it. Subject to the `JIRA_ALLOW_CREATE` write gate; a Jira
failure is logged and never costs the report.

### Dry run

`run-domains --dry-run` probes and renders but passes `--no-state-write`, so
the Tuesday run still reports the week's changes, and it only previews the
lock-down ticket.

---

## Autonomy — where the gates are

The shipped default is **auto-send scheduled digests, gate everything else**,
enforced in three independent places, because a prompt alone isn't a control.

| Layer | Enforces |
|---|---|
| `CLAUDE.md` | The orchestrator's standing instructions — what it may and may not do |
| `cti-mailer` recipient allowlist | `VM_ALLOW_TO` in `fleet.d/00-core.env`. Any recipient not on it **exits non-zero** unless `--approve` is passed. Not advisory. |
| systemd hardening | `ProtectSystem=strict`, `ProtectHome=yes`, `ReadWritePaths` limited to the state directory; the code in `/opt/cti-agent` is root-owned and read-only to the service |

**No approval needed:** running lanes; reading mailbox, scanner, NVD, EPSS, KEV,
feeds; writing to memory, reports, logs, board; sending the scheduled daily and
weekly digests to `SECURITY_DL`, the Friday AppSec report to `WAS_TO`, and the
Tuesday domains check to `DOM_TO`. Both reports are sent by their timers;
the orchestrator cannot run `run-appscan` or `run-domains` at all.

**Approval required:** any off-cycle email, including an "urgent" one; any
recipient outside the allowlist; creating tickets, changing scanner config or
scan exceptions; deleting anything outside logs and archive; touching a
production host.

The Sev5 case is the one you'll be tempted to loosen, so it's explicit: a new Sev5
does *not* buy the fleet an off-cycle blast. It posts to the board tagged
`[Sev5 APPROVE-TO-SEND]`, emails the operator, and waits. It also guarantees
the item leads the next scheduled digest regardless of length. If you later
decide Sev5s should auto-send, wire a separate `FLEET_Sev5_AUTO` path rather than
widening the allowlist — those are different risks and deserve different
switches.

Tightening it further is a one-line change: set `VM_ALLOW_TO` to an address
nobody reads and every send needs `--approve`, which turns the fleet into a
draft-only assistant.

---

### How the orchestrator reaches you

Email, and only email. There is no chat integration — one outbound transport
means one allowlist and one place to audit.

```
lane hits a question it cannot answer
  → posts a line to ~/fleet/board.md addressed to @operator
  → orchestrator emails you on its next beat, with a [FLEET <id>] subject tag
  → you reply to that email, keeping the tag
  → orchestrator reads CTI_REPLY_MAILBOX next beat, posts your answer to the board
  → the waiting lane picks it up
```

Set `FLEET_OPERATOR_EMAIL` for where escalations go, and `CTI_REPLY_MAILBOX`
for where you reply. The default for the second is `GRAPH_MAILBOX`, which is
usually right — the app registration already has `Mail.Read` on it, so no new
permission is needed for the return path.

Escalations to `FLEET_OPERATOR_EMAIL` are **pre-approved**: the orchestrator
has to be able to ask a question without needing permission to ask it. That
address is added to the allowlist automatically. Every other non-scheduled
recipient still requires `--approve`.

```bash
# an escalation by hand (the orchestrator itself escalates through cti-alert)
sudo cti-agent cti-mailer --to-operator --board-id q17 --for-real \
  --subject "Approve off-cycle notice?" \
  --message "CVE-2026-1234 is on KEV and present on 305 hosts."
```

---

## Schedule

| When | What | Fired by |
|---|---|---|
| every 2h | `/checkin` heartbeat — relay, decide, one proactive task. Subject to the quota ceiling below | `cti-agent-checkin.timer` |
| 05:30 daily | credential checks: every in-use lane's `--check`, to `reports/credcheck.txt` for the heartbeat. Turned on by the installer with the heartbeat's timer | `cti-agent-credcheck.timer` |
| 06:00 daily | ingest → enrich → brief → **send** | `cti-agent-digest.timer` |
| 00,04,08,12,16,20:15 | scout sweep + correlate new CVEs | `cti-agent-scout.timer` |
| 00,04,08,12,16,20:40 | Defender for Cloud attack paths; mail to `DEFENDER_TO` only when a path is new, reopened, worse or closed; one Jira ticket per path | `cti-agent-defender.timer` |
| every 15 min, at :05, :20, :35, :50 | Defender for Cloud security alerts; mail to `DEFENDER_TO` and one urgent ticket per resource per day, only when a High alert is new, reopened or closed in Defender. Off until you enable it | `cti-agent-defender-alerts.timer` |
| 02,06,10,14,18,22:45 | indicator re-check: the last 30 days of advisory indicators looked up in Falcon again; the operator is told of a new sighting. Off until you enable it | `cti-agent-iocrecheck.timer` |
| Mon 07:00 | weekly rollup, includes Sev1 | `cti-agent-weekly.timer` |
| Wed after the 2nd Tuesday, 07:30 | Microsoft Patch Tuesday synopsis. **Run by hand for now**; the timer is disabled | `cti-agent-patchtuesday.timer` (disabled) |
| Fri 07:30 | AppSec report to `WAS_TO` | `cti-agent-appscan.timer` |
| 07:00 daily | mailbox cleanup | `cti-agent-mailbox.timer` |
| Tue 08:00 | domains check to `DOM_TO`, CSV attached; then the Jira lock-down ticket | `cti-agent-domains.timer` |
| 07:15 daily | application scan reports to their owners | `cti-agent-appowners.timer` |
| 07:45 daily | supplier requests judged, Kanban items, digest to `SUPPLIER_TO` | `cti-agent-supplier.timer` |
| 09:10 daily | the compromise-assessment deck: one email to `ASSESS_TO` when a final deck is new or changed, about once a month | `cti-agent-assess.timer` |
| Mon 08:00 | VM scan report to `VMSCAN_TO`, with the network sheet's coverage check | `cti-agent-vmscan.timer` |
| 08:30 daily | application-security audit: was every web app scanned and reported? Read-only, for the heartbeat | `cti-agent-appaudit.timer` |
| 05:45 daily | Proton intake for the digest: one Proton folder through Bridge, read-only | `cti-agent-proton.timer` |
| 06:30 daily | personal mail cleanup: yesterday's rollup Junk moved to one folder, never deleted | `cti-agent-mailclean.timer` |
| 07:00 daily | personal mail rollup to `MAILBRIEF_TO`, sent through Bridge | `cti-agent-mailbrief.timer` |
| Sun 02:00 | scanner KB refresh, vacuum, log rotate | orchestrator, on its beat |

Change the times by editing `OnCalendar=` in the relevant timer, then
`systemctl daemon-reload`. The timers are hand-written; `task ship` checks each
one's schedule against its lane manifest (`fleet-kit/lanes/<lane>.toml`), so
change both. A lane left out of `FLEET_LANES` has its timer off;
`fleet-timers` says so under "Off on purpose".

Every timer but the heartbeat's and the mailbox cleanup's is
`Persistent=true`, so a digest missed because the box was down fires on boot.
A silently skipped digest reads as "no news," which is the worst possible
failure for a system like this.

### Timezones — the trap

`OnCalendar=` uses the **system** timezone, and servers are conventionally UTC.
A digest timed for `06:00` therefore arrives at **02:00 US Eastern**: six hours
stale by the time anyone reads it, which defeats the point of a morning digest.
This kit shipped that way, and it only surfaced once a real timer fired.

Set `FLEET_TIMEZONE` in `fleet.d/00-core.env` and `install-fedora.sh` writes systemd
drop-ins pinning the two human-facing timers to it:

```bash
FLEET_TIMEZONE=America/New_York
FLEET_DIGEST_TIME=06:00:00
FLEET_WEEKLY_TIME=07:00:00
```

Use an IANA name, not an offset — systemd handles DST, whereas `11:00 UTC`
drifts an hour every winter. `timedatectl list-timezones` lists valid values,
and the installer fails rather than installing an unknown one.

Only the digest and weekly are pinned. The heartbeat every 2h and the scout
every 4h do not care what a clock on a wall says.

Drop-ins rather than edited units, deliberately: an upgrade reinstalls the
units and would silently revert an edit. To do it by hand:

```bash
sudo mkdir -p /etc/systemd/system/cti-agent-digest.timer.d
sudo tee /etc/systemd/system/cti-agent-digest.timer.d/timezone.conf >/dev/null <<'EOF'
[Timer]
OnCalendar=
OnCalendar=*-*-* 06:00:00 America/New_York
EOF
sudo systemctl daemon-reload
systemctl list-timers cti-agent-digest.timer
```

The bare `OnCalendar=` is required. It is a **list**, so a drop-in that omits
the reset *adds* a schedule rather than replacing it, and the digest sends
twice.

---

## What lands in the inbox

Subject lines are written to be triaged from a lock screen:

```
[Sev5] CTI Aug 18: 3 exploited vulns present in the environment
CTI Aug 18: 12 confirmed present, no Sev5
CTI Aug 18: no new CVEs in the last 24h
```

Body: a one-line lead saying whether to care, Sev5–Sev1 count tiles, then findings
grouped by priority. Each carries KEV / ransomware / CVSS / EPSS / status
badges, a plain-English "why it ranks here," the NVD description, and
the affected host count (never names: email can be forwarded). Table-based layout with inline CSS, because
Outlook. The raw markdown report is attached for anyone who wants every row.
With Jira configured, a **FLEET TICKETS** section lists every fleet ticket the
morning's follow-up re-checked - key and link, CVE, Jira status, hosts the
scanner sees today, and what the re-check did - with tickets closed in the last
30 days below it, the domains lane's lock-down ticket, the VM scan lane's
spreadsheet ticket for the network team, the Defender lane's one ticket per
attack path and its alert tickets, and one line for the supplier lane's
open Kanban items ("N Supplier request tickets opened for TPRM evaluation",
searched in `SUPPLIER_JIRA_PROJECT`). Those are listed, not re-checked: their
own lanes keep them current. Every ticket the fleet files is shown: one carrying
the `cti-agent` label that no lane above accounts for is listed as a fleet
ticket rather than skipped.

With advisory triage on, a **FLEET ADVISORIES** section follows. When the
indicator re-check found an advisory's indicator on more hosts since triage,
that leads the section as **SEEN SINCE TRIAGE**.

Sev1 is suppressed from the daily and appears in the weekly. Sev4 and Sev2 are capped
at 12 and 10 items on the daily, sorted by host count, with a "+N more in the
full report" note — the attachment has everything. If a run couldn't reach NVD
or EPSS, the digest carries an explicit **DEGRADED** banner naming what was
missing; a digest that hides its own gaps is worse than no digest.

A quiet day still sends. "No new CVEs in the last 24h" is signal; silence is
ambiguous with "the timer died three weeks ago."

**A note on hostnames.** The daily and weekly emails never name hosts: since
2.1.0 they show a count, and `run-digest` writes the raw report it attaches
with `REPORT_HOSTNAMES=count`. The names are in each Jira ticket's host CSV and
the Qualys console. Keep `SECURITY_DL` internal anyway: a list of exploitable
CVEs is still sensitive.

For files on the box, real hostnames are the default, deliberately: `REPORT_HOSTNAMES=redact`
produces pseudonyms like `host-69a692a2` that cannot be looked up in the
scanner or resolved back to a machine, so a redacted Sev5 tells the reader
something is wrong without telling them where. Reports and digests are written
mode `0600` under the fleet home and are gitignored. Use `redact` or `count`
for a copy that leaves the distribution list.

---

## Files

```
fleet-kit/
├── README.md                      this runbook
├── install-fedora.sh              idempotent installer (Fedora/RHEL, FHS layout)
├── update-fedora.sh               pull the kit, snapshot, run the installer from it; --rollback (cti-agent-update)
├── stop-fedora.sh                 take the fleet off the schedule without removing it
├── layout.sh                      reads a fork's layout.env (never sources it) and checks it (docs/layout.md)
├── lanes/<lane>.toml              one manifest per lane: handles, units, settings prefixes, beat grants,
│                                  credential checks (docs/lane-manifest.md); scripts/lanes --write
├── bin/dev-run                    local runner: doctor/ingest/enrich/brief/send
├── bin/cti-agent-secrets          root tool: move secrets and logins into systemd credentials (status/import/set/remove)
├── bin/cti-agent-settings         root tool: convert a 1.x settings file into fleet.d/ core + one file per lane (status/split)
├── bin/cti-agent-onboard          root tool: set up a box - its lanes (FLEET_LANES), their settings, their secrets
├── bin/cti-agent-doctor           root tool: is the box healthy? one line per check, read-only
├── bin/org-pack                   find, check and apply the org pack (docs/org-pack.md); the installer runs it
└── fleet/
    ├── CLAUDE.md                  orchestrator standing instructions + autonomy gate (lane table generated)
    ├── agents/                    supplier, triage-reader, triage-judge, mailbrief prompts
    ├── fleet.d.example/           every setting with its notes: 00-core.env + one file per lane, what a box installs
    ├── lanes.list                 generated: each lane, its units, its credential checks, its programs
    │                              (installed in /opt/cti-agent/share/; FLEET_LANES names lanes from it)
    ├── lane-settings.list         generated: each lane's settings and secrets, for cti-agent-onboard
    ├── settings.manifest          every setting, who reads it, which fleet.d file it goes in (partly
    │                              generated); fleet-config check reads it
    ├── commands.manifest          every command and flag: the wrapper's list and tab completion read it
    ├── bin/
    │   ├── fleet-board            lock-safe append-only board (say/post/read/prune/tail/resolve/expire; the beat gets say/read/tail/resolve/expire)
    │   ├── fleet-db               SQLite memory: findings, tasks, mailbox, digests
    │   ├── fleet-journal          the beat's restricted journal reader (cti-agent-* units only)
    │   ├── fleet-timers           the beat's restricted timer lister (--all and cti-agent-* only)
    │   ├── fleet-trace            each beat's record in state/traces (decisions and cost, not mail text; CHECKIN_TRACE_KEEP): show, list, prune (operator only)
    │   ├── checkin-bash-guard     the beat's Bash hook: refuses shell syntax (redirects, pipes, chaining, $ expansion, globs, ~)
    │   ├── run-digest             deterministic ingest→enrich→brief→send
    │   ├── run-credcheck          every in-use lane's --check, to reports/credcheck.txt for the beat
    │   ├── run-*                  one runner per lane (appscan, appowners, domains, vmscan, ...)
    │   └── run-checkin            resolves the claude binary, audits, fires one beat
    ├── checkin-settings.json      root-owned --settings for the beat (one Bash guard hook, deny rules)
    ├── lanes/
    │   └── feeds.txt              feed list for cti-scout — trim to your estate
    ├── skills/
    │   ├── checkin/SKILL.md       the heartbeat's brain
    │   ├── cti-digest/SKILL.md    full pipeline on demand
    │   ├── patch-tuesday/SKILL.md the monthly synopsis
    │   └── scout-sweep/SKILL.md   feed sweep + correlate
    └── systemd-fedora/            hardened units: each .service generated from its lane
                                   manifest (scripts/lanes --write); each .timer hand-written,
                                   checked against the manifest by scripts/lanes --check
tests/                             stdlib unittest, no network: lanes, manifests, onboard,
                                   doctor, credcheck, layout, org pack, update, ...
```

Run the lane tests with `task test:lanes`, or all of them with
`python3 -m unittest discover -s fleet-kit/tests`. They stub the NVD, EPSS and
KEV fetchers, so they are deterministic offline and need no API key.

Don't edit a generated file; edit its source (for a unit, its lane manifest)
and run `task lane:write`,
which runs both generators (`scripts/lanes` and `scripts/settings-manifest`).
`task ship` refuses a stale one.

Before first run, set the `fleet.d` files (addresses, paths) for your
environment and store the secrets (`sudo cti-agent-secrets set NAME`); `cti-agent-onboard` asks for what the box's lanes need. What your
organization wants the orchestrator to know (its escalation habits, who owns
what, house terms) goes in the **org pack**, not in edits to
`fleet/CLAUDE.md`: a folder of notes the installer adds after the core
prompts under "Organization notes", on every install and update. A fork
commits it as `org/`; a box installed from upstream keeps it in
`/etc/cti-agent/org/`. A pack only adds, the core text wins where they
disagree, and `bin/org-pack check` refuses an install whose pack isn't
root-owned, holds a symlink or an unknown file, or reuses a core skill's name.
An edited installed `CLAUDE.md` stops updating; move the edits into the pack.
Detail: [../docs/org-pack.md](../docs/org-pack.md).

---

## Operating it

**The fleet lives in three places.** Code is in `/opt/cti-agent`, config in
`/etc/cti-agent/fleet.d/`, and state, logs and the database in
`/var/lib/cti-agent` (the default `FLEET_HOME`). There is no
`/home/ctiagent`, so a command written against a home-directory path fails
with "no such file or directory".

`install-fedora.sh` installs `/usr/local/bin/cti-agent`, a wrapper that exports
`FLEET_HOME`, `FLEET_CODE`, `FLEET_ENV_FILES`, `FLEET_FEEDS` and `HOME`, drops to the
service account, and loads the command's `fleet.d` files there before starting it
(keeping its own layout variables), so a hand run of any command - Python
lanes, `fleet-db` and `cti-budget` included - sees the same settings as its
timer. That is why the commands are short: the paths are already set. Define `fleet`
and the rest of this section is copy-pasteable as written.

```bash
fleet() { sudo cti-agent "$@"; }
```

```bash
# Health
sudo cti-agent-doctor                       # one line per check; exit 1 on any FAIL
systemctl list-timers 'cti-agent-*'
fleet fleet-timers                          # ends with the lanes off on purpose (FLEET_LANES)
fleet fleet-db recent
sudo cat /var/lib/cti-agent/reports/credcheck.txt   # today's credential checks

# The board
fleet fleet-board tail 30
fleet fleet-board read @you

# Force a digest now (dry run first, always)
fleet run-digest daily --dry-run

# Query findings
fleet fleet-db findings --severity Sev5
fleet fleet-db findings --stale-days 7

# Confirm Graph still sees the mailbox, and which roles the token actually has
fleet cti-mailer --check
```

Logs go to journald — the units set `StandardOutput=journal` deliberately, so
journald handles rotation and retention rather than the kit hand-rolling it:

```bash
journalctl -u cti-agent-digest -f
journalctl -u 'cti-agent-*' --since today
```

The audit trail is separate: `/var/log/cti-agent/audit-YYYY-MM-DD.log`, one
syslog line per mail sent or moved, Jira write and owners change. The
heartbeat and scout do not write there (on purpose), so their events stay in
the journal. See [SECURITY.md](../SECURITY.md#the-audit-trail) and
[Operating the fleet](../docs/guides/operations.md#11l-the-audit-trail).

Asking the fleet something directly needs the orchestrator's own directory
(root-owned; it holds `CLAUDE.md` and `.claude/skills`), since they are
resolved relative to it:

```bash
sudo -u ctiagent env HOME=/var/lib/cti-agent FLEET_ENV_FILES=/etc/cti-agent/fleet.d/00-core.env \
  bash -c 'cd /opt/cti-agent/orchestrator && claude "what Sev5s are open and unremediated?"'
```

### Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `403` on sendMail | `Mail.Send` missing or unconsented | `cti-mailer --check` shows actual token roles |
| `403` with `MailboxNotEnabled` | Application Access Policy excludes the mailbox | `Test-ApplicationAccessPolicy` |
| Enrich takes ~5 min | No NVD API key → 5 req/30s | Free key at nvd.nist.gov/developers/request-an-api-key → 50 req/30s |
| Everything `UNKNOWN` | KB cache predates the CVEs, so the mapping is missing | The agent now auto-refreshes past `QUALYS_KB_MAX_AGE_HOURS`. To force it: delete the cache JSON and rerun (the full build is large). A stale-cache UNKNOWN says "coverage UNVERIFIED" in its reason; a real one says "No Qualys KnowledgeBase mapping" |
| Digest didn't arrive | Timer disabled, or already-sent guard tripped | `systemctl status cti-agent-digest`; `fleet-db was-sent $(date +%F) daily` |
| Duplicate digest | Clock change or manual run after the timer | The guard is per `(kind, day)` — check the `digests` table |
| Heartbeat never runs | `claude` not found, or no usable credentials | `journalctl -u cti-agent-checkin` — run-checkin names which one it is; store `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN` with `sudo cti-agent-secrets set NAME`, or pin `CLAUDE_BIN` |
| Every other beat skipped | Stale `.checkin.lock` from a killed beat | `sudo rmdir $FLEET_HOME/.checkin.lock` (auto-breaks after 30m) |
| Board not growing | Stale lock | `sudo rmdir $FLEET_HOME/.board.lock` (auto-breaks after 60s) |
| `cti-agent-doctor` says `credentials` WARN or FAIL | No report yet, a day old, or a lane's `--check` failed | `sudo cat /var/lib/cti-agent/reports/credcheck.txt` names the lane and the check's last line. Rerun with `sudo cti-agent run-credcheck`; if there is no report at all, `sudo systemctl enable --now cti-agent-credcheck.timer` |
| An update installed but a lane misbehaves | The new release, not the box | `sudo cti-agent-update --rollback --dry-run`, then `--for-real`. A failed install already rolled itself back |
| Check-in calls a lane broken that this box doesn't run | `FLEET_LANES` names it | Take it out of `FLEET_LANES` (`sudo cti-agent-onboard --for-real`), then `sudo cti-agent-update --for-real` turns its timers off |
| Scout finds nothing | Feeds 404'd | `journalctl -u cti-agent-scout`. It names the failed feeds — a dead feed is a blind spot that looks like good news |
| Command not found | Used a home-directory path | There is no `/home/ctiagent`. Use `sudo cti-agent <cmd>` |
| Works by hand, every timer fails | SELinux label, not permissions | `sudo restorecon -RFv /etc/cti-agent /opt/cti-agent /var/lib/cti-agent`. See below |
| `Failed to load environment files: Permission denied` | Same — systemd reads the `fleet.d` files as `init_t` | `ls -Z /etc/cti-agent/fleet.d/` should show `etc_t`. `restorecon` fixes it |
| Heartbeat skipping, unit shows success | Quota ceiling or cooldown — working as designed | `fleet cti-budget status` gives the reason and when it resumes. Raise `FLEET_BUDGET_WINDOW_BEATS` to give the fleet more of your quota |
| A CVE was in yesterday's digest and is gone today, with no remediation | The cleanup archived the advisory while it was still inside the digest's ingest window, so it was not re-read | `MAILBOX_MIN_AGE_HOURS` must be >= `GRAPH_LOOKBACK_HOURS`; the agent now refuses to start otherwise. To check what was lost, move the mail back to the Inbox and run `run-digest daily --dry-run --lookback 48h` — dry run, so no second email |
| A processed advisory was never archived | The cleanup window equals the interval between runs, so mail arriving just before the lane fires ages out before the next one | `MAILBOX_LOOKBACK_HOURS` must EXCEED the time between runs, and cover the weekly AppSec window; 336h is the default since 1.3.2 (72h before). The lane prints its window and grace on every run |
| Today's advisory was archived hours after it arrived | A manual run after the digest, rather than the timer which fires before it | Expected before `MAILBOX_MIN_AGE_HOURS` existed. With the grace set (24h default) the outcome no longer depends on what time the lane runs |
| Heartbeat reports tools "require approval" or a "sandbox block" | No `--allowedTools` list. With nobody present to approve, every command not granted is denied | Not SELinux and not sudo. Check `journalctl -u cti-agent-checkin \| grep "allowed tools"` — if that line is absent, the box is running a build from before the allowlist existed |
| Heartbeat refuses: `files that could steer the beat` | The steering audit found a Claude Code file this fleet never installs (`.claude/settings.json`, `.mcp.json`, `CLAUDE.local.md`, hooks, skills or MCP servers in the service account's home or the orchestrator directory). It posts ERROR to the board and starts nothing | Read what it names. Re-run `install-fedora.sh --for-real`, which moves them into `/etc/cti-agent/quarantine/<timestamp>/` (root-only, nothing deleted); inspect there. Confirm with `sudo cti-agent run-checkin --audit` |
| Heartbeat fails at once with `REFUSING ... is missing` | `CLAUDE.md`, the `checkin` skill, `checkin-settings.json` or `bin/checkin-bash-guard` is not in `/opt/cti-agent` (or the settings do not name the guard, or the guard let a redirect through): a box upgraded without re-running the installer | Re-run `install-fedora.sh --for-real` |
| Heartbeat fails at once with `REFUSING to start: ... is writable by the service account` | `run-checkin` fails closed when it, `$FLEET_CODE`, `$FLEET_CODE/bin` or a binary it grants is not root-owned, or is writable by the service account. It posts nothing to the board and starts nothing; the unit's alert mails the operator | Reinstall with `install-fedora.sh --for-real`, which puts the code in `/opt/cti-agent` as `root:root` `0755`. A box still on the retired generic layout (code under `/home/ctiagent`) cannot pass; move it |
| `Credit balance is too low`, but you configured a subscription token | A stale `ANTHROPIC_API_KEY` is also set, and claude prefers it — so the beat bills a Console balance, not your seat | `sudo cti-agent-secrets status` lists which are stored — remove all but one with `sudo cti-agent-secrets remove NAME`. run-checkin now refuses when more than one is set, and prints `auth: <NAME>` on every beat |
| `digest WAS SENT but the send was not recorded`, run-digest exit 3 | `fleet-db sent` failed after the mail went | **Do not rerun run-digest** - it would mail a second copy. Run the exact `sudo cti-agent fleet-db sent ...` command the log and the board line print |
| `cti-budget: cannot read the ledger at ...`, exit 1 | The ledger file exists but cannot be read, e.g. wrong owner or mode | Fix the path it names. `record` never overwrites a ledger it could not read; a corrupt but readable one is only warned about |
| Heartbeat alert says `HOLD: the account is out of credit` | The balance is empty. Waiting will not clear it | Add credit, or repoint `CLAUDE_CODE_OAUTH_TOKEN` at an account that has some. The unit exits 0 deliberately — a correctly reported hold is not a failed unit, so do **not** disable the timer. It resumes on its own once credit is back |
| `cti-budget status` says `NOT BEATING` | The timer is off or the lane is broken. `state: ready` only means quota is left, which a stopped fleet always has | `systemctl list-timers 'cti-agent-*' --all` — an empty LAST column means never ran. Then `sudo journalctl -u cti-agent-checkin -S -3d` |
| `cti-budget status` shows beats stored but few charged | The lanes are failing, not the budget | Errored beats are recorded and do **not** count against the ceilings. "24 recorded, 0 charged" means the heartbeat ran 24 times and reached the model none of them — a code or environment fault. Read the journal, do not raise the ceiling |
| *You* got rate-limited, not the fleet | The fleet's slice is too large for how you work | Lower `FLEET_BUDGET_DAILY_BEATS`, or widen the timer past 2h. The fleet cannot see your usage, so this is tuned by hand |
| Holds emailed repeatedly for one outage | `AlertedFor` state lost with the ledger | Expected after deleting `budget.json`. One email per distinct cooldown otherwise |
| `missing required environment variables: [...]` from a by-hand run, but the names are all in the `fleet.d` files | Before 1.3 the wrapper passed the `FLEET_*` layout only, and the Python lanes, `fleet-db` and `cti-kev` ran on defaults | Fixed — the wrapper now loads the command's `fleet.d` files as the service account, and every Go command also calls `internal/fleetenv` at startup. If it recurs, the run skipped the wrapper (`FLEET_ENV_FILES` unset), the setting is in another lane's file (`sudo cti-agent fleet-config check`), or the service account cannot read the file: `sudo -u ctiagent head -1 /etc/cti-agent/fleet.d/00-core.env` |
| A missing-variable list naming credentials the command never uses | Wrong config loader — `config.Load()` demands Graph *and* Qualys | `LoadGraphOnly()` for mailbox lanes, `LoadVulnLookup()` for scanner lanes. `task test:env` covers this |
| Microsoft CVEs stopped appearing in the daily digest | Working as designed: a sent Patch Tuesday synopsis covers them | The raw report lists every held CVE under its own heading. `jq .sent $FLEET_HOME/state/patchtuesday-*.json`; delete the file to report them again |
| The brief says `PARTIAL WINDOW`, and the board has a `PARTIAL WINDOW` ERROR from run-digest | More than 5,000 messages arrived in the read window. The read is newest first, so older mail (a trusted feed's advisory included) was not read and is not in the brief | Move the flood out of the folder the digest reads - the cleanup lane leaves mail no lane owns, so it will not drain a flood of ordinary mail by itself. Nothing is lost meanwhile: a partial run does not move the daily's read start, so each daily reads back over the same window (up to 7 days) until its read is whole |
| Patch Tuesday CVEs are still flooding the daily | The manifest was never marked sent — the monthly mailer failed, or the runner did not reach `--mark-sent` | `journalctl -u cti-agent-patchtuesday`. This is the safe direction to fail in, so it is a nuisance, not an incident |
| `no manifest at ... to mark sent` | `--mark-sent` ran without a synopsis run before it | Only `run-patchtuesday` should call it, after the mailer. Running it by hand for a month that was never generated is the error it is reporting |
| `export KEY=value` in a settings file had no effect | The old Go parser set a variable literally named `export KEY` | Fixed in `internal/fleetenv`. Both forms work now, in shell and in Go |


### When it works by hand but every timer fails

This one is worth understanding because the error is actively misleading:

```
cti-agent-digest.service: Failed to load environment files: Permission denied
```

That is systemd, as PID 1, as root, being refused a file whose mode and
ownership are correct. Root is not subject to file modes, so the cause is
SELinux: a settings file staged in a home directory and moved into `/etc` keeps
its original label, because `mv` preserves context. `init_t` cannot read a
home-directory label, and the unit fails before `ExecStart` with
`Result: resources` — so the service's own journal is empty.

The manual path hides it completely. `sudo cti-agent …` runs `sudo -u
ctiagent`, which is plain DAC and never involves `init_t`. So the pipeline
works perfectly by hand and every scheduled run fails, including the alert
unit that exists to tell you about failures.

```bash
ls -Z /etc/cti-agent/fleet.d/                   # want etc_t
sudo ausearch -m avc -ts recent
sudo restorecon -RFv /etc/cti-agent /opt/cti-agent /var/lib/cti-agent
```

`install-fedora.sh` now relabels on every run and fails verification if
a `fleet.d` file does not match policy, so a fresh install cannot land in this
state. Copying a file into `/etc` by hand afterwards still can — use
`install` or `cp` rather than `mv`, or run `restorecon` after.

`$FLEET_HOME` above is `/var/lib/cti-agent`. The lock files live in state, not code, so they follow
`FLEET_HOME` rather than `FLEET_CODE`.

---

## Rollout — one primitive at a time

The fleet guide's advice applies here: don't stand up every lane on day one.

**Week 1 — pipeline only.** Install, run `run-digest daily --dry-run` by hand,
read the HTML yourself. Confirm the Sev5/Sev4 calls match your judgment. Tune the
thresholds in `internal/enrich/score.go` before anyone else sees the output. A
digest that cries wolf in week one gets filtered forever.

**Week 2 — auto-send.** Enable `cti-agent-digest.timer`. Only the daily. Leave
scout off; you want to know the mailbox path is solid before adding a second
source of CVEs.

**Week 3 — heartbeat.** Set `FLEET_OPERATOR_EMAIL` and enable
`cti-agent-checkin.timer`. Now an orchestrator is doing proactive work between
digests: chasing UNKNOWNs, nudging stale Sev5s, and emailing you when it needs a
decision. Watch `journalctl -u cti-agent-checkin` for a few days and judge whether its proactive
picks are useful or busywork.

**Week 4 — scout.** Enable `cti-agent-scout.timer` after trimming `feeds.txt` to
vendors you actually run. Expect a noisy first sweep as it backfills; the dedupe
against `findings` and `scout_items` settles it within a day.

**Later — a fifth lane, when a bottleneck forces it.** The obvious next one is
asset/exposure correlation: map hostnames to owners and criticality so a Sev5 on a
database server routes differently than one on a workstation. A real report puts
servers, laptops and Macs across several domains in one flat list, and sorting
that by hand gets old fast. Add the lane when you catch yourself doing it, not
before.

---

## Adapting it

**A different scanner.** Presence is decided by the Go agent's
`vulnlookup.LookupProvider` interface, so swapping Qualys for CrowdStrike,
Defender, Tenable or Rapid7 is a change upstream in the Go code, not in the
fleet. The lanes only ever see `PRESENT` / `NOT_PRESENT` / `UNKNOWN` plus
normalized evidence, so nothing here needs to know which scanner answered.

**A different mail transport.** `cti-mailer` (`cmd/cti-mailer`, over
`internal/graph`) is the only component that sends digests. Swap Graph for SMTP
behind it — keep the
`VM_ALLOW_TO` allowlist and the `--approve` gate, since those are the control,
not the transport.

**A chat channel instead of email.** The orchestrator reaches you by email and
nothing else — one transport, one allowlist, one thing to audit. Adding Teams,
Slack, or SMS means a second sender in `cti-mailer`'s place; keep the
`VM_ALLOW_TO` gate and the `--approve` flag wherever it lands, since those
are the control and the transport is not.

Note if you reach for Teams: Microsoft retired Office 365 connectors in Teams
between 18–22 May 2026, so `outlook.office.com/webhook/...` URLs no longer
work. The current mechanism is a Power Automate **Workflows** webhook with an
Adaptive Card payload, and it is one-way — replies would still have to come
back by another route.

---

## Upstream changes worth making

Both remove parsing fragility from the fleet.

**1. Emit JSON alongside markdown.** `cti-enrich` parses the markdown report
table, which works, but it's a regex contract that breaks the day a column is
added. A `REPORT_JSON_PATH` env var writing `[]vulnlookup.Result` straight out
of `main.go` would be roughly 15 lines in `internal/report/`, and `cti-enrich`
would read it directly instead.

**2. Port the mailer to Go.** Done: `cmd/cti-mailer` is the port, and every
runner sends through it since 1.6.6. The Python `lanes/mailer.py`, which
implemented the "email the report to a distribution list" feature request,
was removed after 1.7.2. `cti-mailer` uses the token `internal/graph` already
fetches; the endpoint is `POST /users/{mailbox}/sendMail`.

---

## Sources

- [Build Your Own Claude Code Agent Fleet](https://www.limitededitionjonathan.com/docs/build-your-own-agent-fleet) — orchestrator/executor/heartbeat/board pattern
- [How agent memory works](https://www.limitededitionjonathan.com/docs/how-agent-memory-works) — the companion memory deep-dive
- [NVD API 2.0](https://services.nvd.nist.gov/rest/json/cves/2.0) · [FIRST EPSS](https://api.first.org/data/v1/epss) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
