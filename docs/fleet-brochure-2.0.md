# Agent Fleet 2.0

*Version 2.0, December 2026*

## Your team's recurring chores, done on time, with an AI analyst watching that they really ran.

Every team has work with a fixed rhythm that nobody has time for: checks to run every morning, reports to send every week, something to reconcile every month. Agent Fleet turns each of those chores into a **lane**, a small program on a timer, and puts one AI analyst on duty to notice what didn't happen. It has no sick days, no vacation and no Friday afternoon, and it never says "all clear" about something it didn't check.

**Agent Fleet does the legwork. Your people make the calls.**

---

## The problem

Recurring chores are never hard and never finished. Somebody has to:

- pull the facts out of three systems every morning and turn them into one page someone will read;
- chase every open ticket to see whether it was really done;
- send each audience its own slice, and only its slice;
- notice when one of these jobs quietly stopped running, or ran and skipped half of what it should cover.

The cost of skipping a day is invisible until it isn't. And the usual automation, a cron job and a script, fails silently: it can't tell "we looked and found nothing" from "we never looked".

## The answer: lanes on a timer, one analyst on duty

- **A lane per chore.** Each lane gathers facts from the system that owns them, decides what matters in plain, deterministic code, and sends each audience only what it needs to act on.
- **One AI analyst on duty.** Every two hours a Claude session reads what every lane did, chases what nobody resolved, and tells a person when a decision is needed.
- **AI supervises and judges; it never delivers.** If the model is slow, rate-limited or out of credit, every report still goes out on time.

The same shape fits any team: an IT team's certificate and backup checks, a finance team's month-end reconciliations, a compliance team's evidence collection, a web team's site and link checks.

---

## NEW in 2.0: every lane says what it didn't cover

A report that quietly skips half its targets looks exactly like a good day. In 2.0 every lane writes a **health report**: what it was meant to cover, what it covered, and every gap.

- **By design, or by accident?** The organization lists the gaps it means to have, each with a reason and an end date. Everything else is an accident.
- **Told once, not every beat.** The analyst is handed only what changed since it last looked, plus one status line of what is open now. A gap it has already raised doesn't cost tokens again.
- **Escalated when it matters.** A new accidental gap reaches a person the same day. A declared gap past its end date becomes an accident again.

- **Recorded only once it was dealt with.** A gap counts as told only when the analyst escalated it or marked the lane held or failed. An analyst that said nothing about it is told again next beat.

The first lane to report is the web-application lane, after scans had quietly stopped reaching some applications with nothing to show for it. `cti-appscan --audit` lists every application in the scanner, when it was last scanned and whether its owner got a report. The other lanes follow in 2.1.

**The rest of the fleet says what it missed, too.**

- The Daily Brief opens **NOT TICKETED** with every finding Jira refused, so a failed ticket can't hide behind a sent email.
- Advisory triage says how many of its CrowdStrike lookups failed, instead of reading a refused query as "looked, not seen".
- A report the owners lane couldn't send reaches the operator's hold alert, instead of failing quietly every day.
- A brief that hit its lookup limit lists the rest as UNKNOWN, with the reason, and still goes out on time.

---

## NEW in 2.0: briefs you can find your way around

- **A contents line** under the severity tiles of the Daily and Weekly Brief: one link per section the brief has, from the asked-about CVEs to the emails read.
- **The ADV mark** in the emails-read table shows which messages advisory triage judged, each linking to FLEET ADVISORIES, beside the CVE mark that was already there.
- **FLEET ADVISORIES in the Weekly Brief**, rolled up from the week's dailies, so someone who reads only the Monday brief still sees a Wednesday sighting.
- **The Weekly Brief names each CVE's product**, as the daily does.
- **Resend one application's report:** `run-appowners --resend id:N` sends an owner the scan they missed because nobody was on file yet.

---

## Built to be forked

Adding a lane for the next tedious chore is the point, not an afterthought.

- **A lane is one manifest file plus its program.** The systemd units, the health list and the settings each lane may read are generated from the manifest, so they can't drift.
- **Lanes are opt-in.** A new box runs nothing and needs no settings until `FLEET_LANES` names its lanes; then it asks only for what those lanes need. A fleet without the registrar, mail gateway or endpoint tool runs every other lane cleanly. Updating an existing box keeps every lane it already ran.
- **The org pack.** An organization's own notes for the analyst, its prompts and its extra skills live in one folder, outside the core. Every upstream release still merges cleanly, and a pack can only add, never replace.
- **Vendors behind interfaces.** The scanner, registrar and ticketing system sit behind small Go interfaces, so another vendor plugs in without touching a lane.
- **Set up a box in one sitting.** `cti-agent-onboard` asks only for what each chosen lane can't run without. `cti-agent-doctor` checks the box. Every update takes a snapshot first, puts it back by itself if the install fails, and `cti-agent-update --rollback` undoes it by hand.

---

## The lanes it ships with: a security team's

The fleet started as one security team's junior analyst, and those lanes are the worked example it ships with, running in production.

| Lane | When | What it does |
|--|--|----------|
| **Daily Brief** | 06:00 daily | Reads overnight advisories and vendor feeds (from the shared mailbox, and optionally a Proton Mail mailbox through Bridge), asks the vulnerability scanner which CVEs are **on your machines**, ranks them Sev5 to Sev1 with NVD, EPSS and CISA KEV deadlines, files and chases Jira tickets |
| **Feed scout** | Every 4 hours | Polls government and vendor feeds for advisories that never reached the mailbox |
| **Advisory triage** | With the brief | Reads advisories that name no CVE and checks their products, versions and indicators against CrowdStrike Falcon; code checks every verdict. Indicators are re-checked every 4 hours for 30 days |
| **Weekly Brief** | Weekly | The week rolled up, including the low-priority items and every day triage didn't report |
| **Patch Tuesday** | Monthly | What Microsoft's release actually landed on your estate, from Microsoft's own data |
| **Application owner reports** | Daily | Each web application's owner gets the scanner's own report by email, no Jira login needed |
| **AppSec report** | Friday | Open findings per application for the developers, what's new, whether each scan logged in, which applications weren't scanned, and a TLS grade for every website |
| **VM scan report** | Monday | Every scheduled scan ran, what it covered, and which of the network team's subnets no scan reaches |
| **Domains check** | Tuesday | Registration, websites, certificates and mail security; the exact DNS changes IT must make, as one ticket |
| **Supplier requests** | Daily | Will this supplier touch our data or systems? Unsure is treated as critical until a person decides |
| **Defender for Cloud** | Every 4 hours | Attack paths to your Azure VMs, read-only: the open port, the VM and its vulnerable software, mailed when a path is new, reopened, worse or closed, and one Jira ticket per path. High security alerts every 15 minutes, with one urgent ticket per resource per day |
| **Compromise assessment** | Monthly | The outside assessor's 60-slide deck on one page: what changed, each number checked against CrowdStrike, and the ten things to do first, chosen by AI, checked by code and ticketed |
| **Mailbox cleanup** | Daily | Archives what's handled; leaves everything a person should see |

**NEW in 2.0: a second job, personal mail.** The same fleet runs as a personal mail assistant, to show the shape fits more than security. `run-mailbrief` reads a personal Proton Mail mailbox through Bridge every morning, sorts each new message into Needs you, Needs a reply, Worth a look, Routine or Junk, and mails its owner one rollup. The model reads one message at a time with no tools, through Claude or a local Ollama model so mail never leaves the box; code checks every answer and can only make it more careful. `cti-mailclean` moves what a rollup called Junk into one folder, and never deletes. Both lanes are off until named.

**Loud when it breaks.** Any lane that fails emails the operator immediately. A quiet inbox means a quiet day, not a broken pipeline.

---

## AI, done responsibly

Most "AI tools" put a model in the path and hope. Agent Fleet puts the model where being wrong is recoverable, and keeps it out of the path where being absent is not.

**The analyst on duty** reads every lane's results and health, and chases a critical finding still open after a week, a check the scanner can't make, a schedule that was switched off. It **cannot send a report, run a lane, or choose who it emails.** It has no mailbox, no shell and no send; its only route to a person is a fixed alert. Those limits are enforced in code, not merely asked for in its instructions.

**New in 2.0: the analyst's guard fails closed.** It sees every tool call, not only commands, and if the guard can't start, crashes or times out, the call is refused. The analyst starts with exactly five read-only tools, and its file tools can't reach the credentials, the settings or `/proc`. Text inside a message can no longer address it on the message board.

**The supplier judge can be fooled into asking a person, never into saying No.** A "No" needs a form that was actually read and a thread a member of staff started; anything else goes to a person as Unsure. And anyone can mail the request address, so one run takes at most 20 new requests, 3 from any one sender, with a time budget for the model.

**The agent harness** makes it trustworthy enough to run unattended:

| | Capability | The question it answers |
|--|------|-----|
| **Traces** | Every run recorded: each tool call, each denial, turns, tokens, cost | *What did the analyst actually do?* |
| **Evals** | The real analyst runs against invented fleets: quiet days, failed checks, **prompt-injection attacks**, overdue deadlines, new and unchanged lane-health gaps | *Does it make the right call?* |
| **Verdicts** | Every run ends with a structured report, checked against counts the AI cannot touch | *Is what it reports true?* |
| **Shared rules** | One library of model-call controls for every AI lane | *Does every AI lane follow the same rules?* |

**Baseline: 36 of 36 must-pass checks, no critical failures, at about $0.15 a run** (7 December, taken for 2.0.1: 12 invented fleets, 3 runs each). Every change to the analyst's instructions, permissions or model is measured against it. The supplier judge has its own suite of 53 invented requests.

**Every AI call is contained:** no tools for the judging models, no access to the fleet's secrets, an empty home directory, a vetted binary, and a budget gate that tells a rate limit from an empty account.

---

## Security you can audit

**Least privilege, by design.**
- Every report has its own recipient allowlist, enforced in code, with no default and no fallback.
- Tickets go only to allowlisted projects.
- Every command that changes something must be told `--dry-run` or `--for-real`. There is no default.
- The fleet never patches or changes a system. It reports; people remediate.

**Every secret locked to the machine, and to the lane that needs it.**
- Secrets are **systemd credentials**, encrypted to the machine (TPM-bound where present), never in a settings file and never printed. A secret left in a settings file by mistake is neither used nor handed to a child process; the installer names it.
- Each scheduled lane is granted only the secrets it reads, generated from the code so the grants can't drift. A hand run gets the same grants, in a short-lived unit the journal records.
- Settings are split per lane too, so a lane doesn't see another lane's recipients or switches. The 1.x `fleet.env` is no longer read at all.

**Hardened end to end.**
- **TLS 1.2 minimum, https only** for every outbound call, through one audited helper; a build test fails if new code bypasses it.
- **A full audit trail:** every email sent, ticket filed, owner changed and analyst escalation, as an RFC 5424 line ready for any SIEM. When the trail can't be written, the event goes to the system journal instead of being lost.
- **Data minimisation:** models see less, and what they see has tax IDs, bank and card numbers redacted.
- **Sender authentication:** forged mail from a "trusted" scanner or feed is not believed.
- **One language for the runtime:** every lane, runner and analyst step is Go or shell, with **zero third-party dependencies**, enforced on every build, and a **CycloneDX SBOM** with every release.
- **The box builds exactly what it installs.** The Go source is fetched at the installer's own commit and built offline, so nothing can be downloaded mid-build. A release is built and tested before it is published, and a tag that moves fails.
- **Bounded against floods.** One outside email listing thousands of CVEs, or a burst of supplier requests, can't push a lane past its time limit.
- **Independently reviewed:** every release is scanned by PrimeSec AI, and findings are fixed or dispositioned in the changelog. 2.0 also had its own pre-release review, and its final candidate's 17 PrimeSec findings were all fixed before release.

---

## Built for the operator

- **One command updates the box,** `cti-agent-update --for-real`, and **one undoes it.** A rollback puts the database back as the lanes need it.
- **Coming from 1.x is guarded.** The first update stops before it installs anything of 2.0, prints the two conversion steps, and waits for them.
- **Standard \*IX locations:** code in `/opt`, settings in `/etc`, secrets in the systemd credential store, state in `/var/lib`, logs in `/var/log` and the journal. The installer prints the full list on every run.
- **`fleet-config check`** reports missing settings, typos, duplicates and any secret still in a settings file, without printing a value.
- **Ask the CLI, don't memorise it:** `sudo cti-agent` lists every command, `--help` works everywhere, and tab completion shows what each flag does and how risky it is.
- **The manual.** One PDF, built from the repository's own documents so it can't drift, sized for a tablet: what the fleet is, diagrams of the architecture, guardrails, secrets and trust boundaries, security, installing, every lane, running it, and forking it. Plus 59 man pages and a one-page cheat sheet.
- **Test sends to the operator only** (`--to-dev`), so a new report is rehearsed before its real audience sees it.
- **Releases on rails:** every push passes the `task ship` gate (tests, static analysis, security and secret scans, SBOM). The test gate runs in parallel, about a minute where it took five. A pushed tag never moves.

---

## Integrations in the security lanes

| Platform | What the lanes use it for |
|----|----------|
| **Qualys VMDR and WAS** | Vulnerability presence, scan schedules and history; web application findings and reports |
| **Qualys SSL Labs** | A TLS grade for each website |
| **CrowdStrike Falcon** | Installed software, indicator sightings, alerts; cloud, SaaS and vulnerability counts to check an outside assessment |
| **Microsoft 365** | The shared mailbox, sending reports, the network team's spreadsheet, the assessor's monthly deck |
| **Proton Mail Bridge** | A second mailbox for the brief; the personal mail lanes, read-only except one move-to-folder path |
| **Microsoft Azure** | Defender for Cloud attack paths and security alerts, read-only, through Resource Graph |
| **Jira Cloud** | Vulnerability, DNS, network, attack-path, security-alert and assessment tickets; the supplier Kanban |
| **GoDaddy, Proofpoint** | Domain registrations; which domains really send mail |
| **CISA KEV, NVD, FIRST EPSS, MSRC** | Exploitation status, severity, exploit likelihood, Patch Tuesday data |
| **Anthropic Claude, Ollama** | The analyst on duty, the supplier judge, advisory triage, the assessment's top 10; the mail rollup, on Claude or a local model |
| **systemd, any SIEM** | Scheduling, sandboxing, encrypted credentials; the audit trail over syslog |

**Bring your own tools.** Each vendor sits behind an interface; each is optional where a lane can run without it.

---

## By the numbers

| | |
|---|---|
| **15** lane manifests, plus advisory triage | **32** purpose-built Go commands |
| **43** releases in **13 weeks** (1.0 on 2 October 2026) | **~2,750** automated tests |
| **0** third-party dependencies | **59** man pages |
| **13** analyst eval scenarios, **53** supplier eval cases | **6** architecture diagrams |
| **1** manual, built from the docs | **1** box to run it all |

---

## The road to 2.0

| Version | Date | Headline |
|--|--|----------|
| **1.0** | 2 Oct 2026 | Daily and weekly threat-intel briefs, Patch Tuesday, KEV deadlines, Jira ticketing, mailbox cleanup, failure alerting, and the AI analyst on duty |
| **1.1--1.3** | 6--17 Oct | Application security and domains lanes; per-report allowlists that fail closed; Patch Tuesday from Microsoft's data; man pages; the cheat sheet |
| **1.4--1.5** | 25 Oct--3 Nov | Application owners on every finding; results to each owner by email; pluggable interfaces; operator health check |
| **1.6** | 8 Nov | Supplier request triage; VM scan coverage; run traces for the analyst; the guided CLI; one-command updates |
| **1.7** | 20 Nov | Advisory triage with CrowdStrike Falcon; the complete agent harness; an audit trail; TLS everywhere; SBOMs |
| **2.0-rc1** | 23 Nov | Secrets in systemd credentials, granted per lane; settings per lane; the runtime entirely Go and shell; standard \*IX locations |
| **2.0-rc2--rc4** | 23--24 Nov | Installer, cheat-sheet and release-tag fixes |
| **2.0-rc5** | 25 Nov | **Built to be forked:** the org pack, lanes generated from manifests, `FLEET_LANES`, onboarding, doctor and rollback, vendor setup as settings |
| **2.0-rc6** | 29 Nov | **Every lane says what it didn't cover:** lane health, told to the analyst once; the AppSec audit; the audit trail falls back to the journal; the manual and its diagrams; renamed Agent Fleet |
| **2.0-rc7** | 30 Nov | Settings only from `fleet.d`; `fleet.env` no longer read; product names in the Weekly Brief |
| **2.0-rc8** | 30 Nov | **The pre-release review's fixes:** the guard fails closed; secrets never read from a settings file; the box builds the exact commit, offline; releases tested before publishing; the guarded 1.x update; report resends |
| **2.0-rc9** | 1 Dec | PrimeSec fixes: flood limits for the brief and supplier lanes; a supplier "No" needs a staff thread; safer rollback |
| **2.0-rc10** | 3 Dec | Contents line and ADV mark in the briefs; shared attribution code; the parallel test gate |
| **2.0** | 6 Dec | **Lanes are opt-in**, and a new box's core settings hold only what every box needs; 17 PrimeSec fixes from the last candidate; Proton Mail for the brief and the personal mail lanes; a new analyst baseline; tested by a clean-box and a fork install |
| **2.0.1** | 7 Dec | The documents brought up to 2.0 as released; the analyst told which lanes a box does not run, and briefed on the three new ones; the eval fixed for opt-in lanes and a new baseline |
| **2.0.2** | 7 Dec | `fleet-config check` asks only for the settings the box's own lanes read: a Proton-only box no longer gets Graph and scanner settings called missing |
| **2.1.0** | 15 Dec | **Hosts counted only where you say:** `QUALYS_TAG_IDS` limits every lookup, and open tickets are recounted once; no host names in the daily or weekly email; `run-digest --no-ai` rehearsals; the VM scan SLA probe; Semantic Versioning from here on |
| **2.2.0** | 22 Dec | **Cloud attack paths and fix steps:** the Defender for Cloud lane; indicators re-checked every 4 hours; CVE tickets name only detected QIDs and say how to fix them; Jira priority follows the finding; four PrimeSec fixes |
| **2.3.0** | 30 Dec | **The assessment on one page, and cloud alerts:** the compromise-assessment lane, checked against CrowdStrike, with a top 10 chosen by AI and checked by code; Defender for Cloud security alerts every 15 minutes; a secret scan on every push |
| **2.3.1** | 31 Dec | The VM scan report moved to Qualys's current scan APIs after the old versions were retired; a Qualys refusal now says why |
| **2.4.0** | 1 Jan 2027 | **The assessment becomes tickets:** one Jira ticket per action on its top 10, and the brief as a PDF; remediation tickets go straight to the help desk's own queue; a TLS grade for every website; indicator sightings that say what they are; fixes from a security review of everything since 2.0 |

---

## Built on a proven pattern

Agent Fleet follows the **agent fleet pattern**: an always-on orchestrator, executor lanes, a heartbeat, a message board and persistent memory, composed so the system does a *job*, not just a task. The name of the repository and its `cti-*` commands come from the counter-threat-intelligence digest it started as.

> **Every claim from the system that owns it. Every limit enforced in code. Every gap declared or escalated. Every report on time, with or without the AI.**
>
> **Agent Fleet 2.0. The legwork, handled.**
