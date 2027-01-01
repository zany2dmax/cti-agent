# How this works, and why it exists

Two pages. The first answers *why would I want this*; the second, *how does it
actually work*. For the full argument see
[AGENT-FLEET-PATTERN.md](AGENT-FLEET-PATTERN.md). After them come three
reference sections for people reading the code: the design decisions that will
surprise you, the thirty-two binaries, and the project layout.

---

## The problem

Every team has chores that have to happen every day, every week or every
month, and nobody has time for all of them. So in practice the chores slip,
and what mattered is found later, by somebody else, under worse
circumstances.

The fleet was built for a security team, whose chores show the shape well.
Fifty vendor advisories arrive overnight, and four of them concern software
you actually run. The tickets for last month's exposures need checking
against the scanner. Patch Tuesday needs writing up. Somebody should notice a
domain's transfer lock came off.

None of this is hard. It is *tedious* work with a fixed rhythm, and it is
exactly the kind of work that gets dropped first when a small team has a bad
week. The fleet does it: each chore is a **lane** on a timer, every lane ends
in a report a person can act on, and one supervisor watches that the lanes
ran and covered what they should. The security lanes are the worked example
this document describes. A fork adds lanes for its own team's chores the same
way.

## What it does

[LANES.md](LANES.md) lists every lane. Two examples show the shape.

The **threat-intel lane**: every morning at 06:00 an email arrives naming the vulnerabilities that are
**both** actively exploited in the wild **and** confirmed present on machines in
our estate, with how many hosts have each and a Jira ticket (host list attached)
already open for IT.

Everything else is counted and not discussed.

The **application-security lane**: every Friday a separate email goes to the
people who own our **application code**: what the web application scanner found open on each of
our sites, which findings are new since the last scan, and whether each scan
logged in or covered only the public pages. Different audience, different
recipient list, enforced in code — the patching team and the application team
each get only the mail meant for them.

---

## The one design decision worth understanding

Most people assume an "AI agent" means the model runs the show. Here it is the
opposite, deliberately. The diagram follows the threat-intel lane; every other
lane has the same shape — a timer, a deterministic program, an allowlisted
email. Most involve no model, and the few that ask one (supplier, triage,
the personal mail rollup) still deliver without it:

<!-- manual-image: docs/diagrams/delivery-and-judgment.svg | The delivery path and the judgment path -->
```mermaid
flowchart TB
    subgraph G["DELIVERY PATH &mdash; guaranteed, no model involved"]
        direction LR
        T["systemd timer<br/>06:00 every day"] --> ING["read the mailbox<br/>+ poll vendor feeds"]
        ING --> CONF["confirm against<br/>the vulnerability scanner"]
        CONF --> SCORE["score Sev5 to Sev1<br/>render the brief"]
        SCORE --> MAIL["email the<br/>security distribution list"]
    end

    subgraph J["JUDGMENT PATH &mdash; where the model lives"]
        direction LR
        HB["heartbeat<br/>every 2 hours"] --> ORCH["orchestrator<br/>a Claude session"]
        ORCH --> NOTE[("append-only board<br/>+ SQLite memory")]
        ORCH --> ALERT["cti-alert<br/>its only route to a human"]
    end

    CONF -. "writes state" .-> NOTE
    NOTE -. "chases what was<br/>left unresolved" .-> ORCH

    %% Every node is styled, and every style sets a text colour.
    %% Leaving it to the theme makes GitHub's dark mode draw white text
    %% on these pale fills, which is unreadable.
    classDef guaranteed fill:#cde9d5,stroke:#1b5e3f,stroke-width:2px,color:#10261b
    classDef judgment   fill:#fadfc0,stroke:#9a4a08,stroke-width:2px,color:#3a1c02
    classDef store      fill:#e7e1cf,stroke:#6f6134,stroke-width:2px,color:#2a2410
    class T,ING,CONF,SCORE,MAIL guaranteed
    class HB,ORCH,ALERT judgment
    class NOTE store
    style G fill:#f2faf4,stroke:#1b5e3f,stroke-width:2px,color:#10261b
    style J fill:#fff7ee,stroke:#9a4a08,stroke-width:2px,color:#3a1c02
```

**No report passes through the model.** If the model is slow, rate-limited,
out of credit, or refuses for reasons nobody can reproduce, the morning brief
still lands at 06:00, and every other lane's report on its own schedule. That is the difference between a tool you can put in
a compliance narrative and a demo.

The model does the work that genuinely needs judgment and where being wrong is
recoverable: chasing a finding nobody resolved, noticing a Sev5 that has been
open eleven days, spotting that a timer got disabled. It advises. It does not
deliver.

> **The general principle:** put the model where being wrong is recoverable, and
> keep it out of the path where being absent is unacceptable. A system that
> routes its guaranteed deliverable through a probabilistic component has a
> probabilistic deliverable.

## Why you can trust the output

| Property | How it is achieved |
|---|---|
| **Every report arrives even when the model does not** | No model in the delivery path at all |
| **"We have this" is a scanner fact, not a guess** | Every reported CVE is confirmed present by host detection before it is scored |
| **Silence means a quiet day, not a dead pipeline** | A failed lane escalates by email; a growing unread backlog escalates on its own |
| **It cannot mail the wrong people** | Recipients are a hard allowlist enforced in code, one per report; there is no default recipient, and a report never falls back to another report's list |
| **A wrong answer can be traced** | Every claim names its source; every ticket carries the full host list |

## What it will never do

It does not patch anything, change a firewall, or touch production. Remediation
is IT's job — the fleet does the legwork and people make the calls: it opens the
ticket and then reports that ticket's status in the brief until it closes.

It does not decide what a human may see. The analysis step annotates; it is
structurally unable to drop an item.

---

<div style="page-break-after: always;"></div>

## How it is built

Five boring parts. That is the point — each can be understood, tested and
repaired by someone who has never read the others.

<!-- manual-image: docs/diagrams/how-it-is-built.svg | How it is built: sources, lanes, shared packages, outputs -->
```mermaid
flowchart TB
    subgraph SRC["Sources"]
        MBX["CTI mailbox<br/>vendor advisories, CERT"]
        FEEDS["RSS feeds<br/>CISA, vendors, press"]
        NVD["NVD · EPSS · CISA KEV"]
        QUALYS["Vulnerability scanner<br/>host detection"]
        DAST["Web app scanner<br/>scan-complete mail + API"]
        DNSREG["Public DNS + our sites<br/>GoDaddy account (read-only)<br/>Proofpoint gateway logs"]
        MSRC["Microsoft release data<br/>MSRC API + saved articles"]
        FALCON["CrowdStrike Falcon<br/>installed apps, indicators, alerts"]
        SHEET["Network team's subnet sheet<br/>+ Qualys scans and schedules"]
        SUPMAIL["Supplier requests<br/>shared mailbox"]
        PROTON["Proton Mail (Bridge)<br/>one person's mailbox, loopback"]
        AZURE["Microsoft Azure<br/>Defender attack paths and alerts<br/>(Resource Graph, read-only)"]
        DECK["Outside assessor's monthly deck<br/>SharePoint folder, read-only"]
    end

    subgraph LANES["Executor lanes — on timers, deterministic, cannot talk to a human"]
        DIGEST["daily brief 06:00<br/>+ advisory triage<br/>+ weekly Monday"]
        SCOUT["feed poll<br/>every 4 hours"]
        PT["Patch Tuesday<br/>monthly, by hand for now"]
        CLEAN["mailbox cleanup<br/>07:00"]
        OWNERS["owner reports<br/>07:15"]
        SUPP["supplier requests<br/>07:45"]
        APPSEC["AppSec report<br/>Friday 07:30"]
        DOMS["domains check<br/>Tuesday 08:00"]
        VMSCAN["VM scan report<br/>Monday 08:00"]
        PINTAKE["Proton intake<br/>05:45"]
        MAILBRIEF["personal mail rollup<br/>07:00"]
        MAILCLEAN["personal mail cleanup<br/>06:30"]
        DEFENDER["cloud attack paths, every 4 hours<br/>security alerts, every 15 minutes"]
        ASSESS["compromise assessment<br/>daily look, monthly email"]
    end

    subgraph GO["Shared Go packages — the lanes' toolbox"]
        direction LR
        P1["graph<br/>read + send mail"]
        P2["vulnlookup<br/>is it on our estate?"]
        P3["kev<br/>federal deadlines"]
        P4["jira<br/>open + track tickets"]
        P5["mailer<br/>the recipient gate"]
        P6["triage + falcon<br/>advisories with no CVE"]
        P7["appscan<br/>any DAST scanner"]
        P8["domains<br/>registrar · DNS · mail records"]
        P9["vmscan + netmap<br/>scan coverage by address"]
        P10["httpx · audit · statefile<br/>TLS, the audit trail, safe writes"]
    end

    subgraph OUT["Outputs"]
        EMAIL["Security DL<br/>the morning brief"]
        TICKET["Jira<br/>one ticket per confirmed exposure<br/>+ DNS lock-down + network sheet tickets<br/>+ supplier Kanban items<br/>+ Defender attack paths and alerts"]
        APPDEV["App Dev<br/>the AppSec report"]
        APPOWN["Application owners<br/>their scanner report, by email"]
        PERSONAL["Mailbox owner<br/>personal rollup"]
    end

    ORCH2["ORCHESTRATOR<br/>Claude, every 2h<br/>no mailbox · no shell · no send"]
    STATE[("board.md + memory.db<br/>what happened, what is unresolved")]

    MBX --> DIGEST
    FEEDS --> SCOUT
    NVD --> DIGEST
    QUALYS --> DIGEST
    DAST --> APPSEC
    DNSREG --> DOMS
    MSRC --> PT
    FALCON --> DIGEST
    SHEET --> VMSCAN
    SUPMAIL --> SUPP
    DAST --> OWNERS
    PROTON --> PINTAKE
    PINTAKE --> DIGEST
    PROTON --> MAILBRIEF
    PROTON --> MAILCLEAN
    AZURE --> DEFENDER
    DECK --> ASSESS
    FALCON --> ASSESS
    MAILBRIEF --> PERSONAL
    LANES --> GO
    DIGEST --> EMAIL
    DIGEST --> TICKET
    APPSEC --> APPDEV
    OWNERS --> APPOWN
    DOMS --> EMAIL
    DOMS --> TICKET
    VMSCAN --> EMAIL
    VMSCAN --> TICKET
    SUPP --> EMAIL
    SUPP --> TICKET
    PT --> EMAIL
    DEFENDER --> EMAIL
    DEFENDER --> TICKET
    ASSESS --> EMAIL
    LANES --> STATE
    STATE <--> ORCH2
    ORCH2 -->|"escalate only"| EMAIL

    %% Same reasoning as the first diagram: no node is left to the theme.
    classDef source fill:#d6e4f5,stroke:#1f4b7a,stroke-width:2px,color:#0d1f33
    classDef lane   fill:#cde9d5,stroke:#1b5e3f,stroke-width:2px,color:#10261b
    classDef pkg    fill:#e4e9ee,stroke:#44525e,stroke-width:1px,color:#161c22
    classDef out    fill:#e0d6f2,stroke:#4e2f85,stroke-width:2px,color:#1d1133
    classDef orch   fill:#fadfc0,stroke:#9a4a08,stroke-width:3px,color:#3a1c02
    classDef store  fill:#e7e1cf,stroke:#6f6134,stroke-width:2px,color:#2a2410
    class MBX,FEEDS,NVD,QUALYS,DAST,DNSREG,MSRC,FALCON,SHEET,SUPMAIL,PROTON,AZURE,DECK source
    class DIGEST,SCOUT,PT,CLEAN,OWNERS,SUPP,APPSEC,DOMS,VMSCAN,PINTAKE,MAILBRIEF,MAILCLEAN,DEFENDER,ASSESS lane
    class P1,P2,P3,P4,P5,P6,P7,P8,P9,P10 pkg
    class EMAIL,TICKET,APPDEV,APPOWN,PERSONAL out
    class ORCH2 orch
    class STATE store
    style SRC   fill:#f1f6fb,stroke:#1f4b7a,stroke-width:2px,color:#0d1f33
    style LANES fill:#f2faf4,stroke:#1b5e3f,stroke-width:2px,color:#10261b
    style GO    fill:#f6f8fa,stroke:#44525e,stroke-width:2px,color:#161c22
    style OUT   fill:#f6f2fc,stroke:#4e2f85,stroke-width:2px,color:#1d1133
```

### The five primitives

| Primitive | Here | Why it exists |
|---|---|---|
| **Orchestrator** | A Claude session every 2 hours | Judgment. Decides what to chase and what to say nothing about |
| **Executor lanes** | Eighteen systemd timers for fourteen lanes (appscan and defender have two each; the digest three: daily, weekly and the indicator re-check), plus the heartbeat's and the daily credential checks' (Patch Tuesday's is off for now; the operator runs that lane by hand). Advisory triage runs inside the daily digest's unit. A box runs only the lanes `FLEET_LANES` names, none by default | Deterministic work. Each does one thing and cannot reach a human |
| **Heartbeat** | `cti-agent-checkin.timer` | Turns a program into a presence. It wakes whether or not you asked |
| **Message board** | Append-only markdown | How parts that never run at the same time talk to each other |
| **Persistent memory** | SQLite | Continuity. Without it every beat is a stranger starting over |

### How a lane is defined

Each lane is described once, in `fleet-kit/lanes/<lane>.toml`: its board
handles, a summary, the settings that belong in its `fleet.d` file, its
credential checks, what it adds to the beat's grant, and per unit the command,
timeout and nice level. `scripts/lanes --write` (`task lane:write`) generates
from the manifests every lane's `.service` unit, the lane table in the
orchestrator's `CLAUDE.md`, the lanes every verdict must account for
(`internal/checkin/lanes_gen.go`), `lanes.list` for the tools on the box and
the `fleet.d.example/` files. Timers stay hand-written, with their reasons,
and `task lane:check` (in `task ship`) fails when one disagrees with its
manifest. [docs/lane-manifest.md](docs/lane-manifest.md) has the schema.

Three things a fork changes live outside core files. Settings say who you are
and what you run; `FLEET_LANES` says which lanes this box runs (unset, none). The **org
pack** (`org/` in a fork, `/etc/cti-agent/org/` on a box installed from
upstream) holds what one organization adds to the prompts; the installer
appends it to the core text on every install
([docs/org-pack.md](docs/org-pack.md)). A fork's `layout.env` moves the code,
config, state and log directories and the service account
([docs/layout.md](docs/layout.md)).

### What each lane adds

Each answers a different question. Several feed the threat-intel brief, which
is the join across them; the rest report on their own.

- **What is being talked about?** — the mailbox and the feeds
- **Do we actually have it?** — the scanner, which turns an advisory into an
  inventory fact
- **Is the world attacking it?** — CISA KEV and exploit-prediction scoring
- **What didn't arrive in the mailbox?** — the feed poller, so coverage does not
  depend on who remembered to subscribe us
- **Has someone external set a deadline?** — federal remediation due dates
- **What did this month's Microsoft release land on us?** — Microsoft's own
  release data, cross-checked against a news write-up and correlated with the
  scanner, one row per update somebody installs
- **What does a human do with this?** — a Jira ticket, with the hostnames
  attached, because our team reports and IT remediates
- **Does an advisory with no CVE concern us?** — advisory triage, in the daily
  digest: a no-tools reader names the products and techniques, CrowdStrike
  Falcon says whether we run them, saw the indicators or alerted on the
  techniques, and a no-tools judge rates each from those facts alone
  (FLEET ADVISORIES). Code checks both models, and reports sightings itself
- **Are our own applications exposed?** — the web application scanner, read
  from its own completion mail and API, and reported to the people who write
  the code. Every count says whether that scan logged in, because a zero from a
  scan that only saw the public pages is a different number. The scanner is
  behind a provider boundary, so a second one is a parser, not a rewrite
- **Does each application's owner know?** — the owner reports: the scanner's
  own report for every scan that finished, emailed daily to the owner and
  watchers, because most owners are outside the company or have no Jira login.
  Application tickets exist only when a site asks for them (`WAS_TICKETS=1`)
- **Did the scans run, and do they reach every network?** — the VM scan
  weekly: which scans ran and which should have, from Qualys's own scan list and
  schedules, then the network team's subnet spreadsheet against the Asset Groups
  the scans targeted, by address. What the sheet gets wrong goes to the help
  desk as one ticket for the network team
- **Does this supplier need a third-party risk review?** — the supplier lane:
  each new request's form and text (never the tax or bank attachments), judged
  by a no-tools model and checked in code, which can only move an answer toward
  Unsure. Each Yes or Unsure becomes an item on the security team's board
- **What did the outside assessor find, and is it still true?** — the assess
  lane: the monthly compromise-assessment deck on one page, each number beside
  what CrowdStrike says now, and the ten things to do first. Counts only, and
  what no source can check is said to be unknown
- **Is something happening in the cloud right now?** — `run-defender --alerts`,
  every 15 minutes: Defender for Cloud's High security alerts, mailed and
  ticketed when new, and whether the VM is also on an open attack path
- **Can somebody impersonate us, or take a domain from us?** — the weekly
  domains check: registrar state (expiry, transfer lock, a domain leaving the
  account), dangling CNAMEs, certificates, and whether each domain's mail
  records match its row in the security team's decision chart (sends,
  receives, both, a SaaS sender, or no mail at all). The exact DNS changes go
  to IT as one Jira lock-down ticket. A nameserver change nobody planned is how
  a hijack looks from outside, so changes are diffed week over week
- **Is the fleet itself healthy and affordable?** — the heartbeat, rationed
  against the model subscription so a crash loop cannot exhaust it, and ending
  every beat with a `cti-checkin/1` verdict checked against counts the model
  cannot change
- **Will tomorrow's runs get past their logins?** — `run-credcheck`, daily at
  05:30 in its own unit: every in-use lane's `--check`, one line each in
  `reports/credcheck.txt`, which the heartbeat reads
- **Is any lane missing something nobody chose to miss?** — each lane's
  health report, `reports/health/<lane>.json`, matched to the org's declared
  gaps; the heartbeat is handed only what changed. In 2.0, appscan's:
  `run-appaudit`, daily at 08:30, every web app scanned or not
- **Can we show what the fleet did?** — the audit trail: one RFC 5424 syslog
  line for every mail sent or moved, every Jira write and every owners change,
  kept 120 days and forwardable to a SIEM

### The constraints on the model

The orchestrator has no mailbox, no shell and no ability to address mail. It
may call a short allowlist of commands — named **per subcommand**, so it can
write its own notes but cannot record a digest as sent, rewrite a finding, or
mark a monthly release delivered — and nothing else. It cannot run any lane:
every one of them sends or moves mail, and timers (or the operator) own them. It does not run
the credential checks either: those run in their own unit, `cti-agent-credcheck`, which holds
the lanes' secrets, and the beat reads their report. So the unit that reads untrusted mail holds
only the Claude credential and the Graph secrets `cti-alert` needs. Its only route to a
person is `cti-alert`, which has no recipient argument. It reads the journal
only through `fleet-journal`, which takes `cti-agent-*` units and no option that
writes, and lists timers only through `fleet-timers`, which takes `--all` and
`cti-agent-*` patterns and no option that reaches another host. A Bash hook, `checkin-bash-guard`, refuses
any beat command with redirection, pipes, chaining, expansion (`$`, globs, `~`) or a
`NAME=` prefix, so a granted prefix cannot become a file write or leak a secret; the board
grant is `say`, `read`, `tail`, `resolve` and `expire` (no `post`, which names its own
sender, and no `prune`) and the budget grant is `status` only. It starts in a root-owned directory (`/opt/cti-agent/orchestrator`) that
holds its instructions, under a root-owned settings file, and `run-checkin`
refuses a beat if the service account's reach holds any Claude Code file that
could steer it. A test checks that
everything its instructions tell it to run is on that list, and that nothing
they forbid is.

Separately, the components that read hostile input — advisory text, which
arrives at a published address anyone can write to, supplier requests from
outside senders, the personal mail the rollup sorts, and an outside
assessor's slides — run with **no tools at all**, no fleet secrets in their
environment and an empty home directory. Each is handed one file and writes one
JSON object, and code checks it before it reaches anyone: triage's reader is
checked back against the advisory, and triage's judge never sees the advisory,
only the numbered facts the Falcon lookups returned, so planted text cannot
steer a verdict. Every lane that calls a model gets these controls from one
shared library (`share/model-lane.sh`), and the heartbeat's behaviour is
measured by evals (`task eval:checkin`) before a change to its instructions,
grants or model ships; see [HARNESS.md](HARNESS.md).

---

## Design decisions worth knowing

These are the ones that will surprise you if you read the code without them.

**Presence comes only from the scanner.** An advisory saying a CVE is exploited
is context. Whether it is *here* is a separate question with a separate source,
and the report never conflates them. Every CVE comes back as one of
`PRESENT`, `NOT_PRESENT` or `UNKNOWN` — and `UNKNOWN` is load-bearing: it means
the scanner had no answer, not that the estate is clean.

**A QID is the unit of work, not a CVE.** Qualys maps every CVE in a monthly
cumulative update to the same QID, so 353 "present" CVEs can be twelve missing
patches. Keyed by CVE, the Patch Tuesday table was 353 rows stating one fact
hundreds of times; keyed by QID it is a dozen rows that each mean *patch this*.

**The vendor's own query leads.** The QQL Qualys publishes with each review,
reproduced byte-for-byte, returns every QID in the release with assets against
it. A query built from whatever this lane managed to correlate is a subset, and
is labelled as one.

**Four states, not three.** Exposure distinguishes "not measured" (the scanner
was never reached) from "not yet measurable" (no QID mapping exists yet) from
"measured, nothing open" from a real finding. An early version printed a
confident diagnosis of a KnowledgeBase it had never contacted.

**Suppression requires evidence.** The daily digest holds back a Patch Tuesday
release's CVEs only when a manifest says that synopsis was *delivered* — never
on a heuristic about vendors and dates, and never on a manifest from a run
whose email failed.

**Mailbox cleanup leaves things alone by default.** A message moves only when a
lane has recorded that it dealt with it (an advisory the digest took a CVE
from, a scan notice a report used, a supplier request the supplier lane judged),
when its own headers declare it an automatic reply, or when it is one of a short
list of known notices (Qualys's companion notices, the mail filter's quarantine
digest unless it holds fleet mail). "The agent read it looking for CVEs and
found none" is not "this has been dealt with."

**Nothing can permanently delete mail.** `internal/graph` exposes
move-to-folder and nothing else; Graph's `DELETE` and purge endpoints are
deliberately not implemented.

**Every failure falls open.** A missing manifest, an unreadable state file, an
absent `FLEET_HOME` — each means *report more*, never *report less*. The
recurring bug in this system was never a crash; it was a check that ran and had
no effect, or a refusal indistinguishable from a quiet day.

**The beat holds no lane's secrets.** Checking that a lane's login still
works needs that lane's credentials, and the heartbeat is the unit that reads
untrusted mail. So the checks run in `cti-agent-credcheck.service` and write
`reports/credcheck.txt`; the beat reads the file. A report line that contains
a stored credential's value is withheld whole. The beat's grant is declared
lane by lane (`beat_grants`), and `task lane:check` fails when `run-checkin`
grants anything no lane declared.

**A lane is one file, not eight.** The units, the orchestrator's lane table
and the verdict's lane list are generated from the lane's manifest, and the
checks fail when a hand-written timer, a unit's command or the commands
manifest disagree with it. A forker adds a manifest, not a copy of a unit.

**One fleet, one organization.** Every lane runs as one service account and
the heartbeat reads every lane's reports, so the box is one trust boundary.
Running several organizations on one box is not supported; give each its own
fleet and box ([SECURITY.md](SECURITY.md#one-fleet-per-organization)).

**An organization's notes are added, never edited in.** The org pack is
appended to the core prompts on every install, under a heading that says the
core text wins. An update never overwrites the notes, and a fork's pull from
upstream never conflicts with them. The installer refuses a pack that isn't
root-owned, holds a symlink, or reuses a core skill's name.

**An update can be undone.** `cti-agent-update --for-real` snapshots the code,
config, units and a copy of `memory.db` before the installer runs, and puts
it all back if the installer fails. `--rollback` restores the latest snapshot
by hand. `cti-agent-doctor` then checks the box, one line per check.

**Reports are targeting lists.** They pair "exploitable" with "these machines",
are written `0600`, are gitignored, and go only to an allowlisted internal
distribution list. See [Report
sensitivity](docs/guides/operations.md#13-report-sensitivity).

---

## The thirty-two binaries

| Binary | Run by | Purpose |
|---|---|---|
| `cti-agent` | `run-digest`, or by hand | Reads the mailbox, extracts CVEs, asks the scanner what is present, writes markdown. Holds back CVEs already covered by a **sent** Patch Tuesday synopsis, and lists every one it held |
| `cti-alert` | systemd `OnFailure=`, and `run-appscan` | Makes a failed unit loud. Always exits 0 — a non-zero exit would mark the *alerter* failed and make `systemctl --failed` misleading |
| `cti-appscan` | `run-appscan`, weekly | The application-security report for the developers, from the DAST scanner's own completion emails, with the KnowledgeBase fix for each finding. Labels every count *authenticated* or *unauthenticated* scan, because a zero from a scan that never logged in is not the same number. Raises a fault only when a configured credential **failed**, or a scan did not finish. Files no tickets by default: owners get their results by email (`cti-appreport`, `cti-mailer --lane owner`). With `WAS_TICKETS=1` it also writes one ticket per application for `cti-jira --appscan-tickets`, assigned to the owner in `owners.db`, with watchers |
| `cti-vmscan` | `run-vmscan`, weekly | The Qualys VM scan report. Which scans ran comes from the Qualys API (with each scan's Asset Groups), which should have from every active scan schedule, and host counts from each scan's "Scan Results" notice, matched by scan reference; a scan whose notice was lost is still reported. A schedule that launched nothing is the first thing it says. Then the coverage check: the network team's subnet spreadsheet (read over Graph) against the Asset Groups targeted, by address, with a CSV worksheet. `--fixes-out` writes the sheet's corrections for `cti-jira --vmscan-fixes`, and `--stamp-ticket` names that ticket in the email. Sends nothing itself |
| `cti-defender` | `run-defender`, every 4 hours; `run-defender --alerts`, every 15 minutes | Defender for Cloud attack paths from Azure Resource Graph, read-only, as its own app registration with the Reader role: the exposed VM, its open port and source, its OS, power state and owner tag, and one line per vulnerable package with its CVEs on KEV. Keeps its own first seen (Azure has none) and writes a report only when a path is new, reopened, worse or closed; `--commit-state` after the send records it. `--tickets-out` lists the paths for `cti-jira --defender-paths`, and `--stamp-tickets` names each path's ticket in the email. With `--alerts` it reads Defender's security alerts instead, reports a High one that is new, reopened or closed there, and lists them for `cti-jira --defender-alerts`. Sends nothing itself |
| `cti-assess` | `run-assess`, daily | The monthly compromise-assessment deck: lists the assessor's SharePoint folder (read-only, the fleet's Graph app with Sites.Selected), picks the newest final .pptx that is new or changed by content tag, parses it from the slide XML (trend tables, lettered findings, severity and NEW/RESOLVED tags, counts), checks it against itself (printed changes, "Five (7)"), asks a model only about slides it could not read (`ASSESS_MODEL`, marked read by AI), sets each number beside CrowdStrike's own count now (read-only, `internal/falcon`; optional, and a failure never stops the email), scores the findings, has a no-tools model choose and order the top list from the best 40 with code checking its answer (`internal/assess/judge`; the points' order stands without it), and renders the executive summary and the full brief (HTML and PDF), counts only. With `ASSESS_TICKETS=1`, `--tickets-out` hands the top list to `cti-jira --assess-tickets` before the send and `--stamp-tickets` puts each key in the email. `--commit-state` after the send records the deck as mailed. Sends nothing itself |
| `cti-supplier` | `run-supplier`, daily | The supplier-request lane: finds new requests in the shared mailbox (address in To or Cc), reads each one's form (an `.xlsx`; never the tax or bank attachments) and message text, and after a no-tools model has judged each, checks the answer in code (it can only move toward Unsure), files a Kanban item for each Yes or Unsure, and writes one digest. Sends nothing itself; chained to `cti-mailer --lane supplier` |
| `cti-appreport` | `run-appowners`, daily; `run-appscan` when `WAS_TICKETS=1` and `WAS_ATTACH_REPORT=1`; by hand to test | Fetches the DAST scanner's own per-application report (Qualys WAS: create, poll, download, delete) for the daily owner emails, or as a zip for `cti-jira --appscan-reports` to attach. Writes files only; the report carries the scan account's session cookies, so it is `0600` and deleted after attaching. The scanner is chosen by `APPSCAN_REPORT_PROVIDER` through `appscan.ReportFetcher` |
| `cti-domains` | `run-domains`, weekly | The domains check: registrar (read-only GoDaddy token, never auth codes), DNS, web, verified TLS, and mail posture by role, diffed against last week's state. Sends nothing; chained to `cti-mailer --lane dom`. `--actions-out` writes the DNS changes for `cti-jira --domains-actions` |
| `cti-budget` | `run-checkin`, before each beat | Rations the orchestrator's share of a shared Claude subscription: window and daily ceilings, exponential backoff after a rate limit |
| `cti-kev` | by hand, or a quiet heartbeat | CISA KEV remediation deadlines for CVEs the scanner actually found |
| `cti-patchtuesday` | `run-patchtuesday`, monthly (by hand for now) | The Patch Tuesday synopsis from Microsoft's release data (MSRC API), cross-checked against BleepingComputer: correlates the release against Host Detection using both the KnowledgeBase CVE→QID mapping **and** the QIDs Qualys publishes in the review's own QQL. One row per QID. Writes the release manifest the daily digest reads |
| `cti-mailer` | every lane but mailbrief, and by hand | The **single outbound channel** for every lane's mail but the personal rollup, which `cti-mailbrief` sends through Bridge's SMTP. Holds the recipient gate: one allowlist per lane (`--lane`; `VM_ALLOW_TO`, `WAS_ALLOW_TO`, `DOM_ALLOW_TO`, `SUPPLIER_ALLOW_TO` and the rest; the owner lane's allowed domains from `owners.db`), covering Cc as well as To, with no default and no fallback to another lane's list. Every send is written to the audit trail. `--check` decodes the token and reports the roles the tenant actually consented to. `--to-dev` sends a preview to `FLEET_DEV_EMAIL` only, subject prefixed `[DEV TEST]`. A port of `mailer.py`; see [SECURITY.md](SECURITY.md#why-two-languages-and-why-that-is-the-security-decision) |
| `cti-mailbox` | `run-mailbox-cleanup`, daily | The only binary that **modifies** the mailbox. Dry-run unless `--for-real`. Needs `Mail.ReadWrite`; cannot permanently delete. Archives the fleet's own reports only when their `X-CTI-Agent-Sent` header carries a valid signature, and the mail a lane owns once that lane has recorded it (`state/processed-<lane>.json`: the AppSec and VM scan notices, and the supplier requests the supplier lane dismissed or filed an item for) |
| `cti-jira` | `run-digest`, between enrich and brief; `run-domains`, before the send (the email names the lock-down ticket); `run-assess`, before the send, when `ASSESS_TICKETS=1` | Files one Jira ticket per confirmed KEV, Sev5, CVSS 9.0+ or QDS 91+ CVE, with the QIDs detected on our hosts and every host, and tracks it by a label on the ticket so the same CVE is never ticketed twice. Each CVE ticket has a How to fix section, one block per detected QID, from Qualys's KnowledgeBase and the scanner's results (the update each host is missing, the vendor's references, Qualys's solution text), and a host CSV of `hostname,cve,qid,qid_title,missing_kb,evidence`. `--post-fix-steps` posts those steps once on each open CVE ticket filed before them. `--domains-actions` files the domains lane's DNS changes as one lock-down ticket, commenting on the open one only when the list changed. Writes nothing — no ticket, comment or attachment — without `--for-real` and a project in `JIRA_ALLOW_CREATE`. `--vmscan-fixes` does the same for the VM scan lane's spreadsheet corrections (one help-desk ticket for the network team). `--defender-paths` files one ticket per Defender for Cloud attack path, URGENT when a CVE on it is on KEV, and comments (never closes) when the path changes or closes. `--from-enriched --follow-up` re-checks every open ticket against the scanner each morning and writes the FLEET TICKETS map the digest lists. `--appscan-tickets` files one ticket per web application, only when `WAS_TICKETS=1`, and `--appscan-test <id>` files one unassigned, untracked `[TEST]` ticket to rehearse it. Optional `JIRA_CLOUD_ID` routes API calls through the Atlassian gateway for a scoped service-account token; `--check` also reports each Jira permission the fleet uses, and whether each project offers the `JIRA_PRIORITY_*` names. Every ticket's priority follows its finding (four tiers: KEV/CVSS/QDS for CVEs, the worst WAS finding, the Defender risk); the fleet raises a priority it set when the finding gets worse, and never lowers one or changes one a person set |
| `cti-triage` | `run-digest`, daily, when `TRIAGE_ENABLED=1` (`--batch`); by hand | Advisory triage. A no-tools reader model lists each advisory's vendors, products, versions and ATT&CK techniques (`cti-subjects/3`), and quotes word for word what the advisory says to do and to look for (up to three passages each); code removes what the advisory does not support; the rest is looked up in Falcon (installed apps and how many hosts are below the fixed version, hosts that saw each indicator, alerts naming each technique in 30 days). A no-tools judge rates each subject likely, possible, unlikely or unknown from those facts alone, citing them, with up to five checks of 300 characters each that use the advisory's own workaround and detection advice; code drops invented facts, corrects unsupported verdicts and prints sightings first. Writes the FLEET ADVISORIES section and the day's model cost; a failure costs the section, never the digest. `--facts-file`, `--judgement-file` and `--show-judge-input` replay a run without paying |
| `cti-falcon` | by hand; `--recheck` from `run-iocrecheck`, every 4 hours | The CrowdStrike Falcon API client's own command. `--recheck` looks the indicators of the last 30 days of triage reports up again and reports each now seen on more hosts. `--check` makes one `limit=1` read per scope (Hosts, Assets, IOC Management, Alerts), prints counts and revokes its token. `--find-app NAME` and `--new-apps DAYS` read Falcon Discover: installed applications with host, version and platform counts, and applications first seen in the window (with host type, exposure, criticality and Falcon's suspicious flag). Never prints a host name or ID. Follows no redirects, and only to a published Falcon API host. `cti-triage` uses the same client (`internal/falcon`) |
| `fleet-health` | `run-checkin`, before and after each beat; by hand (`show`) | Reads the lanes' health reports (`reports/health/<lane>.json`, `internal/health`) and hands the beat only what changed since its last beat: a new gap nobody declared, one that cleared, a report gone missing or stale. Saves what was told after a beat that finished. `show` prints every lane's report, one line each |
| `cti-checkin-verdict` | `run-checkin`, after each beat | Checks the `cti-checkin/1` verdict the beat ends with: strict parsing, then against the counts `checkin-bash-guard` kept (alerts, board and memory writes), which the model cannot change. Saves it in `state/verdicts/`; a missing, invalid or contradicted verdict is one INFO board line a day for each kind |
| `cti-checkin-check` | `run-checkin`, around each beat | The runner's file checks: the beat's settings run checkin-bash-guard as the Bash hook with hooks on (else no beat), no Claude Code config file sets a risky key (steering audit), and which limits the guard enforced (trips). Replaced three python3 heredocs |
| `checkin-bash-guard` | Claude Code, before every Bash call a beat makes (PreToolUse hook) | Refuses shell syntax, holds each granted command to its argument table, and counts the beat's calls against its limits (PrimeSec 39260, Scenarios 223 and 224). Exit 2 blocks the call; any failure blocks it too. Replaced the Python script of the same name |
| `fleet-trace` | `run-checkin` (tee), `run-supplier` (unwrap), by hand (show, list) | Keeps each beat's trace (allowlisted, untrusted content replaced by size and hash), prints its timeline to the journal, writes the plain text cti-budget reads, records model cost. Replaced the Python script of the same name, writing byte-identical traces |
| `cti-enrich` | `run-digest`, between ingest and brief; by hand | The @enrich lane: NVD CVSS and CPE products, FIRST EPSS and the CISA KEV catalog (cached in `state/`), then the Sev5-Sev1 bands with a rationale, the KEV deadline rollup and novelty. Writes the enriched file and `products.json`; reads and writes `memory.db` only through `fleet-db`. Replaced the Python `enrich.py` |
| `cti-scout` | `cti-agent-scout.timer`, every four hours; by hand | The @scout lane: polls the advisory feeds (RSS, RDF and Atom, https only) for CVE IDs, sets aside those `fleet-db scout known` already has, writes the new ones and records every mention through `fleet-db scout record`. Holds no SQL. Replaced the Python `scout.py`, flag for flag |
| `cti-proton` | `cti-agent-proton.timer`, daily 05:45; `run-credcheck` (`--check`); by hand | The proton lane: reads a Proton Mail mailbox through Proton Mail Bridge on the box, read-only (EXAMINE and BODY.PEEK: nothing is marked read, moved or sent), over loopback only and only when Bridge presents the pinned certificate. Writes the mail as text to `state/proton-latest.json`, which `cti-agent` reads beside the Graph mailbox (`--proton-in`) through the same sender and triage checks; a sender counts as authenticated only by the Authentication-Results headers Proton itself added. One of the three lanes holding the Bridge login (with mailbrief and mailclean) |
| `cti-mailbrief` | `run-mailbrief` (`cti-agent-mailbrief.timer`, daily 07:00); `run-credcheck` (`--check`); by hand | The personal mail rollup: sorts the new Proton mail (read by `cti-proton`) into Needs you, Needs a reply, Worth a look, Routine and Junk with a model that has no tools (Claude with the owner's login, or a local Ollama), code checking every answer, and mails the owner one rollup through Bridge's SMTP (loopback, pinned certificate, `MAILBRIEF_ALLOW_TO`). Never opens a mailbox. Records what it listed in `state/mailbrief-seen.json` |
| `cti-mailclean` | `cti-agent-mailclean.timer`, daily 06:30; `run-credcheck` (`--check`); by hand | The personal mail cleanup: moves what a rollup listed as Junk at least a day earlier into one Proton folder with IMAP UID MOVE, one at a time; never deletes, never touches the owner's listed senders or flagged or answered mail. Records each move in `state/mailclean-moves.json` and the audit trail |
| `cti-brief` | `run-digest`, after cti-jira and triage; by hand | The @brief lane: renders the enriched file as the daily or weekly digest (HTML, text and subject), with the ticket map, held CVEs, product names and advisory report from beside it. `--ioc-recheck` reads `run-iocrecheck`'s result, and its new sightings head FLEET ADVISORIES as SEEN SINCE TRIAGE. Sends nothing. Replaced the Python `brief.py`, byte for byte |
| `cti-sanitize` | `fleet-board`, `fleet-journal` and `fleet-db`, inside a beat only | Cleans what the heartbeat reads (Scenario-222): strips control, bidi and zero-width characters, cuts over-long lines and output over 64 KB, logs each change to the journal as `cti-sanitize`. A filter over `internal/sanitize`; a wrapper prints nothing if it is missing |
| `cti-lock` | every runner, through `fleet_lock` in `share/fleet-mode.sh` | Takes the lane lock: flock(2) on the descriptor the runner holds open, so the kernel releases it however the run ends; writes who holds it. Waits up to the runner's limit (75 when still busy). Replaced a python3 snippet |
| `cti-audit` | `run-mailbox-cleanup`, daily (`--prune`); `fleet-owners` and scripts (`--action`); by hand (`--check`) | The audit trail's command. The Graph and Jira clients write their own events; this writes one for a script, prunes `audit-DATE.log` files past `AUDIT_RETAIN_DAYS` (120), and checks that the trail is writable and the optional syslog collector (`AUDIT_SYSLOG_ADDR`) reachable |
| `cti-podprobe` | by hand | Reads one window of Proofpoint on Demand's Log API and prints aggregate counts: events per direction, routes, DMARC and SPF results, the From domains and DKIM of outbound mail. Built to learn the log before the domains lane relied on it; the domains lane reads the gateway through `internal/domains/podgw` |

`run-credcheck` (bash, `cti-agent-credcheck.timer`, daily 05:30) runs the
`--check` of every lane the box runs, with those lanes' secrets, and writes
`reports/credcheck.txt` for the heartbeat. `cti-mailer --check`, `cti-jira
--check` and each lane's own check run there, not in the beat.

`run-appaudit` (bash, `cti-agent-appaudit.timer`, daily 08:30) runs
`cti-appscan --audit` as the appscan lane, with its secrets, and writes
`reports/appscan-audit.txt` and the appscan lane's health report,
`reports/health/appscan.json`: every web application in the scanner, whether
a scan covered it in the last 8 days and whether its owner got a report.

`run-iocrecheck` (bash, `cti-agent-iocrecheck.timer`, every 4 hours at :45)
runs `cti-falcon --recheck` as the digest lane, with only the Falcon
credentials and cti-alert's Graph ones: every indicator advisory triage
looked up in the last `TRIAGE_RECHECK_DAYS` (default 30), asked again. One
that was on no host and is on one now is mailed to the operator at once
(`cti-alert`, ESCALATION, defanged), recorded in `state/ioc-recheck.json` so
it is reported once, and listed by the next daily brief under FLEET
ADVISORIES as SEEN SINCE TRIAGE. A larger count of one already on our hosts
is listed there too, and not mailed; so are private addresses and very busy
sites. `TRIAGE_CANARY`, a domain our hosts certainly contact, is looked up
first, here and in triage: nobody seen fails the lookups, so an API that
answers zero to everything cannot read as a clean estate.

**Every lane reports its health** (`internal/health`): what it should have
covered, what it did, and each gap, in `reports/health/<lane>.json`. A gap
the organization declared in its org pack's `expected-gaps.txt` is by
design; any other is an accident. Before each beat, `fleet-health` hands the
heartbeat only what changed in those reports, so each accident reaches the
model once and a quiet day costs one line. The lane manifest requires a
`[health]` table or a stated `health_exempt`, so no lane ships without
saying what it covers. Only appscan has a report so far; the rest follow in a
later 2.x release.

Two root tools in `fleet-kit/bin/` (Python, installed in `/usr/local/sbin`)
set up and check a box: `cti-agent-onboard` asks which lanes the box runs
(default none), writes them to `FLEET_LANES`, copies each chosen lane's file
from `/opt/cti-agent/share/fleet.d.example`, uncomments the `00-core.env`
settings they need, fills them in and stores their secrets through
`cti-agent-secrets set`; `cti-agent-doctor` is read-only and prints one line
per check (version, `fleet-config check`, failed units, timers, today's
credential report, the org pack, `run-checkin --audit`), and is all OK on a
box with no lanes picked. `cti-agent-update` runs it at the end of every
update.

`fleet-owners` (Python, beside `fleet-db`) keeps the application owners in
`/etc/cti-agent/owners.db` and writes the `owners.json` snapshot `cti-appscan`
and `cti-mailer --lane owner` read: Go never opens a SQLite file.

All thirty-two are stdlib-only. `go.mod` has no dependencies, and adding one would make
a C toolchain or a large generated tree a build-time requirement on the
deployment host. `task sbom` proves it: every `task ship` writes a CycloneDX
SBOM and fails if a dependency has crept in, and every GitHub Release carries
one.

```bash
task build              # all thirty-two into bin/
task test               # Go tests + Python lane tests
task ship               # fmt, build, test, lint, scan, gosec, govulncheck, gitleaks, ruff, bandit, shellcheck, then push
task --list             # everything else
```

Go throughout, with Python only where a standard-library SQL driver is needed -
[why that split is a security
decision](SECURITY.md#why-two-languages-and-why-that-is-the-security-decision).

Go is gated by `gofmt`, `go vet`, `staticcheck`, `golangci-lint`, `gosec` and
`govulncheck`, and every file and commit by `gitleaks` (`task secrets`). The Python lanes are gated by their own unit tests, a syntax
check, `ruff` and `bandit`, and the bash runners by `shellcheck` (settings in
`pyproject.toml`; `task lint:py`, `task bandit`, `task lint:shell`). There is
no type checker or formatter.

---

## Project layout

```text
README.md                      the front page and the documentation map
ARCHITECTURE.md                this page: how it works, the decisions, the layout
INTERFACES.md                  the Go interfaces a new tool plugs into
HARNESS.md                     the agent harness: traces, evals, the checked verdict, shared model-lane rules
LANES.md                       every lane on one page: what, when, AI or not, who gets it
INSTALL.md                     a new box, to a passing cti-agent-doctor
FORKING.md                     making the fleet your organization's
CONTRIBUTING.md                ship gates, manifest rules, the no-dependency rule
docs/lanes.md                  generated per-lane reference: units, schedules, settings, checks
docs/                          lane-manifest.md, org-pack.md, layout.md: the manifest, the
                               org pack, the install layout
docs/guides/                   the RUNBOOK's sections by topic: setup, configuration,
                               development and releases, operations
docs/lanes/                    an operating guide for each lane that needs one
BACKLOG.md                     what is planned, and what is only an idea

cmd/cti-agent/                 the agent: mailbox -> CVEs -> scanner -> markdown
cmd/cti-alert/                 failure alerter, invoked by systemd OnFailure=
cmd/cti-appscan/               weekly application-security report from DAST email
cmd/cti-vmscan/                weekly Qualys VM scan report: every scheduled scan, and coverage by address
cmd/cti-defender/              Defender for Cloud attack paths and security alerts from Azure, read-only; email when one changes
cmd/cti-assess/                the monthly compromise-assessment deck from SharePoint, read-only; one email per final deck
cmd/cti-supplier/              supplier-request lane: find, judge, file Kanban items, digest
cmd/cti-appreport/             the scanner's own per-application report, for the owner emails
cmd/cti-triage/                advisory triage: reader, Falcon lookups, judge, FLEET ADVISORIES
cmd/cti-falcon/                the CrowdStrike Falcon client's check, app inventory from Discover, the indicator re-check
cmd/cti-checkin-verdict/       checks each heartbeat's cti-checkin/1 verdict against the guard's counts
cmd/fleet-health/              the lanes' health reports for the heartbeat: only what changed
cmd/cti-checkin-check/         run-checkin's file checks: guard wired, steering audit, trips
cmd/checkin-bash-guard/        the heartbeat's Bash hook: syntax, argument table, per-beat limits
cmd/fleet-trace/               beat traces, the journal timeline, model cost
cmd/cti-brief/                 the @brief lane: the digest email, from the enriched file
cmd/cti-scout/                 the @scout lane: advisory feeds to new CVE IDs
cmd/cti-proton/                the proton lane: a Proton mailbox, read-only through Bridge, for the digest
cmd/cti-mailbrief/             the personal mail rollup: sort new Proton mail, mail the owner through Bridge
cmd/cti-mailclean/             the personal mail cleanup: move yesterday's Junk into one folder, never delete
cmd/cti-enrich/                the @enrich lane: NVD, EPSS and KEV, then the Sev5-Sev1 bands
cmd/cti-sanitize/              the heartbeat wrappers' output cleaner, a filter over internal/sanitize
cmd/cti-lock/                  the runners' lane lock (flock on the descriptor fleet-mode.sh opens)
cmd/cti-audit/                 the audit trail: write an event, prune, check
cmd/cti-podprobe/              read-only probe of the Proofpoint on Demand log
cmd/cti-domains/               weekly domains check: registrar, DNS, web, mail records
cmd/cti-budget/                model-quota ledger for the orchestrator heartbeat
cmd/cti-jira/                  files and updates one ticket per KEV, Sev5, CVSS 9.0+ or QDS 91+ CVE
cmd/cti-kev/                   CISA KEV remediation deadline report
cmd/cti-mailbox/               daily mailbox cleanup (the only writer)
cmd/cti-mailer/                the single outbound channel, and the recipient gate
cmd/cti-patchtuesday/          monthly Microsoft Patch Tuesday synopsis

internal/config/               environment/config loading, per-command requirements
internal/fleetenv/             loads the FLEET_ENV_FILES settings files; every command uses it
internal/health/               the lane health contract: the report, the org's declared gaps, the delta
internal/version/              the build stamp every command reports
internal/safelog/              makes attacker-influenced text safe for a log record
internal/cli/                  the --dry-run / --for-real rule every command that changes something follows
internal/httpx/                the one way to build an HTTP client: TLS 1.2 floor, https only, no downgrade redirects; capped body reads
internal/statefile/            validated, atomic writes of the fleet's own state files
internal/imapread/             IMAP client for Proton Mail Bridge: loopback, pinned certificate; reads with EXAMINE and BODY.PEEK, and move.go is the one change (UID MOVE)
internal/mailbrief/            the personal mail lanes: sorting rules, the model judges, the rollup, the seen and moves logs
internal/modelcall/            one claude -p run with no tools, for every Go lane that asks a model
internal/smtpsend/             sends one email through Bridge's SMTP: loopback, pinned certificate, owner-only
internal/protonintake/         the proton lane's state file, and a Proton message as the digest's graph.Message
internal/audit/                the audit trail: RFC 5424 syslog lines, retention, optional forwarding
internal/useragent/            the User-Agent the fleet sends, naming its contact mailbox
internal/renderguard/          a test: no Go file formats an unescaped value into HTML
internal/sanitize/             cleans command output before the orchestrator reads it
internal/checkin/              parses and checks the heartbeat's cti-checkin/1 verdict;
                               lanes_gen.go (generated): the lanes it must account for
internal/redact/               removes tax ids, bank and card numbers from text bound for a model
internal/falcon/               read-only CrowdStrike Falcon client (Hosts, Discover, IOCs, Alerts, cloud rules, SaaS checks, vulnerability totals)
internal/cti/                  CTI parsing and CVE extraction
internal/graph/                Microsoft Graph mailbox reader, sendMail, move
internal/mailer/               per-lane recipient resolution and allowlist references
internal/budget/               rolling-window and daily ceilings, backoff
internal/enrich/               NVD, EPSS and KEV clients and caches, the Sev5-Sev1 scoring, product names
internal/pyfmt/                values written as the Python lanes wrote them (10.0, None, repr), so the Go ports match
internal/pyjson/               JSON with its key order kept, written as Python's json.dumps did (fleet-trace)
internal/product/              what a CVE is about: CISA KEV, NVD CPE, or the scanner's titles
internal/kev/                  deadline bands, present-only filtering
internal/layout/               where the fleet is installed (code, config, state, log dirs, account), stamped at build
internal/jira/                 Jira client, the one-ticket-per-CVE policy, and priority tiers
internal/patchtuesday/         release dates, source parsing, exposure, QQL, manifest
internal/mailbox/              processed-message log and the cleanup decision table
internal/msgref/               a short hash of a mailbox message id, so a report can name a message without carrying the id
internal/brief/                the digest email: subject, HTML and text, read from the enriched JSON
internal/emailkit/             the fleet email look (tokens.json is the palette, shared with the digest): header band, lead, tiles, cards, footer
internal/attribution/          the FLEET_ATTRIBUTION / FLEET_REPO_URL credit line
internal/report/               markdown report writer, hostname redaction
internal/triage/               advisory triage: extractor, reader and judge checks, Falcon lookups, the brief section
internal/iocrecheck/           looks recent advisories' indicators up in Falcon again (cti-falcon --recheck); no model
internal/defender/             Defender for Cloud: attack paths and alerts from Resource Graph (join, state, email) and notification parsing
internal/azure/                read-only Azure client: app-only token and Resource Graph queries
internal/assess/source/        the assessment deck's folder on SharePoint: newest final deck by content tag, the record of decks mailed
internal/assess/deck/          the assessment .pptx parser: trend tables, lettered findings, tags, counts (slide XML, no extraction)
internal/assess/decktest/      invented assessment decks for tests
internal/assess/validate/      the deck checked against itself: printed changes, "Five (7)", totals
internal/assess/live/          the deck's numbers beside CrowdStrike's now: rules matched by wording, "not measured" never "fixed"
internal/assess/rank/          the deck's findings scored (severity, exposure, compromise leads) and the top N
internal/assess/judge/         the top list chosen by a no-tools model from the best-scored actions, its answer checked by code
internal/assess/airead/        the model fallback for slides the parser could not read, checked against the slide's text
internal/assess/ticket/        the file the top list goes to cti-jira in, and what happened to each ticket
internal/assess/render/        the assessment email: executive summary body and the full brief attachment (HTML and PDF)
internal/pdftext/              reads the text of a PDF a threat-intel sender attached, standard library only, bounded and fuzzed
internal/pdf/                  writes a report (headings, text, tables) as a PDF with the standard library only
internal/ticketref/            what a Jira step tells a report: ticket key, action, link (validated)
internal/safelink/             Proofpoint/redirector unwrapping with a host allowlist
internal/shellgate/            shell lint: the patterns that make a runner exit quietly
internal/appscan/              DAST boundary: scan results, auth state, the report, and the
                               optional scanner capabilities (scanner.go) the lane asks for
internal/appscan/qualys/       Qualys WAS: notification parser, Findings API, report download
internal/ssllabs/              Qualys SSL Labs API v4: register, limits, grade hosts (the AppSec TLS grades)
internal/qualysrl/             header-driven Qualys API rate limiter (WAS client)
internal/qualysxml/            Qualys list responses: refusals, truncation, retirement notices
internal/domains/              inventory, probes, findings by role, week-over-week diff
internal/vmscan/               Qualys VM scans, schedules and result notices; the weekly report
internal/netmap/               network spreadsheet (.xlsx) against Qualys Asset Groups, by address; operator rules
internal/xlsx/                 reads an .xlsx workbook with the standard library only
internal/xlsx/xlsxtest/        builds small .xlsx workbooks for tests
internal/supplier/             supplier request form reader, attachment policy, judgement checks, Jira item, digest
internal/domains/godaddy/      GoDaddy domain list (read-only PAT, never auth codes)
internal/domains/podgw/        Proofpoint on Demand as the domains lane's mail gateway
internal/podlog/               reads the Proofpoint on Demand Log API and reduces it to counts
internal/vulnlookup/           provider-neutral lookup interface and result types
internal/vulnlookup/qualys/    Qualys implementation
internal/vulnlookup/providers/ turns LOOKUP_PROVIDER into a lookup client
internal/vulnlookup/crowdstrike/ placeholder for a future presence lookup (triage uses internal/falcon)
internal/vulnlookup/noop/      no scanner: exercises extraction only

man/man1/                      a man page for every operator command

fleet-kit/                     the always-on fleet (see fleet-kit/README.md)
fleet-kit/lanes/               one manifest per lane (<lane>.toml): units, settings prefixes,
                               credential checks, beat grants (docs/lane-manifest.md)
fleet-kit/layout.sh            reads and checks a fork's layout.env (docs/layout.md)
fleet-kit/bin/dev-run          local pipeline runner: doctor/ingest/enrich/brief/send
fleet-kit/bin/cti-agent-onboard  root tool: a box's lanes, their settings and secrets
fleet-kit/bin/cti-agent-doctor root tool, read-only: is this box healthy?
fleet-kit/bin/cti-agent-secrets  root tool: store or rotate a secret (systemd credentials)
fleet-kit/bin/cti-agent-settings root tool: convert a 1.x settings file into fleet.d/
fleet-kit/bin/org-pack         checks an org pack, and composes it onto the core prompts
fleet-kit/update-fedora.sh     cti-agent-update: snapshot, install, roll back on failure;
                               --rollback by hand (snapshots in /var/lib/cti-agent-update)
fleet-kit/fleet/lanes/         feeds.txt, the feed list cti-scout polls (no code)
fleet-kit/fleet/bin/           run-digest, run-checkin, run-patchtuesday, run-appscan,
                               run-appowners, run-vmscan, run-defender, run-assess, run-supplier, run-domains, run-mailbrief,
                               run-mailbox-cleanup, run-credcheck, run-appaudit, run-iocrecheck, fleet-board, fleet-db, fleet-owners,
                               fleet-journal, fleet-timers, fleet-config
fleet-kit/fleet/share/         model-lane.sh (the controls every model lane shares),
                               fleet-mode.sh, the CLI's usage and tab completion
fleet-kit/fleet/CLAUDE.md      the orchestrator's standing instructions, its lane table
                               generated (installed to /opt/cti-agent/orchestrator)
fleet-kit/fleet/lanes.list     generated: each lane, its units, checks and programs
                               (in /opt/cti-agent/share; FLEET_LANES names lanes from it)
fleet-kit/fleet/fleet.d.example/  every setting with its comment: 00-core.env + one file per lane
fleet-kit/fleet/lane-settings.list  generated: each lane's settings and secrets, for onboard
fleet-kit/fleet/checkin-settings.json  root-owned settings for the beat
fleet-kit/fleet/agents/        triage-reader, triage-judge (advisory triage), supplier, mailbrief: no-tools agents' instructions
fleet-kit/fleet/skills/        /checkin, /cti-digest, /scout-sweep, /patch-tuesday
fleet-kit/fleet/systemd-fedora/ service + timer pairs, FHS layout for Fedora/RHEL;
                               each .service generated from its manifest, each .timer
                               hand-written (cti-agent-credcheck.timer: daily 05:30)
fleet-kit/install-fedora.sh    the installer: code in /opt (root-owned), config
                               in /etc, state in /var/lib (or where layout.env says);
                               adds the org pack to the core prompts
fleet-kit/tests/               lane tests (stdlib unittest, no network)
fleet-kit/tests/evals/         the heartbeat's eval scenarios (task eval:checkin)
scripts/lanes                  the lane generator: --write, --check (task lane:check), --list
scripts/settings-manifest      each unit's settings and credentials blocks, settings.manifest
scripts/                       sbom.py (task sbom), release-notes.sh, healthcheck.sh,
                               history scrub, cheatsheet-header.tex (task cheatsheet:pdf)
examples/org-pack/             a sanitized example of every org pack file
org/                           a fork's org pack; never in upstream (/etc/cti-agent/org on a box)
layout.env                     a fork's install layout; never in upstream
.claude/skills/                Claude Code skills for a fork: /onboard, /add-lane,
                               /add-provider, /update-fleet
.github/workflows/release.yml  a GitHub Release, with its SBOM, for every release tag
```

---

## Where to go next

| You want to | Read |
|---|---|
| The full design argument | [AGENT-FLEET-PATTERN.md](AGENT-FLEET-PATTERN.md) |
| Run it, or fix it at 06:30 | [RUNBOOK.md](RUNBOOK.md) |
| Swap in a different scanner, registrar or ticketing tool | [INTERFACES.md](INTERFACES.md) |
| How the model-driven check-in is run, recorded and tested | [HARNESS.md](HARNESS.md) |
| See what is planned | [BACKLOG.md](BACKLOG.md) |
| The threat model and accepted risks | [SECURITY.md](SECURITY.md) |
| What changed, and what upgrading requires of you | [CHANGELOG.md](CHANGELOG.md) |
