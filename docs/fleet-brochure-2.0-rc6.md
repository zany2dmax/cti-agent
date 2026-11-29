# Agent Fleet 2.0

*Release candidate 6, November 2026*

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

The first lane to report is the web-application lane, after scans had quietly stopped reaching some applications with nothing to show for it. `cti-appscan --audit` lists every application in the scanner, when it was last scanned and whether its owner got a report. The other lanes follow in 2.1.

---

## Built to be forked

Adding a lane for the next tedious chore is the point, not an afterthought.

- **A lane is one manifest file plus its program.** The systemd units, the health list and the settings each lane may read are generated from the manifest, so they can't drift.
- **Run only the lanes you want** with `FLEET_LANES`. A fleet without the registrar, mail gateway or endpoint tool runs every other lane cleanly.
- **The org pack.** An organization's own notes for the analyst, its prompts and its extra skills live in one folder, outside the core. Every upstream release still merges cleanly, and a pack can only add, never replace.
- **Vendors behind interfaces.** The scanner, registrar and ticketing system sit behind small Go interfaces, so another vendor plugs in without touching a lane.
- **Set up a box in one sitting.** `cti-agent-onboard` asks only for what each chosen lane can't run without. `cti-agent-doctor` checks the box. Every update takes a snapshot first, puts it back by itself if the install fails, and `cti-agent-update --rollback` undoes it by hand.

---

## The lanes it ships with: a security team's

The fleet started as one security team's junior analyst, and those lanes are the worked example it ships with, running in production.

| Lane | When | What it does |
|--|--|----------|
| **Daily Brief** | 06:00 daily | Reads overnight advisories and vendor feeds, asks the vulnerability scanner which CVEs are **on your machines**, ranks them Sev5 to Sev1 with NVD, EPSS and CISA KEV deadlines, files and chases Jira tickets |
| **Feed scout** | Every 4 hours | Polls government and vendor feeds for advisories that never reached the mailbox |
| **Advisory triage** | With the brief | Reads advisories that name no CVE and checks their products, versions and indicators against CrowdStrike Falcon; code checks every verdict |
| **Weekly Brief** | Weekly | The week rolled up, including the low-priority items and every day triage didn't report |
| **Patch Tuesday** | Monthly | What Microsoft's release actually landed on your estate, from Microsoft's own data |
| **Application owner reports** | Daily | Each web application's owner gets the scanner's own report by email, no Jira login needed |
| **AppSec report** | Friday | Open findings per application for the developers, what's new, whether each scan logged in, and which applications weren't scanned |
| **VM scan report** | Monday | Every scheduled scan ran, what it covered, and which of the network team's subnets no scan reaches |
| **Domains check** | Tuesday | Registration, websites, certificates and mail security; the exact DNS changes IT must make, as one ticket |
| **Supplier requests** | Daily | Will this supplier touch our data or systems? Unsure is treated as critical until a person decides |
| **Mailbox cleanup** | Daily | Archives what's handled; leaves everything a person should see |

**Loud when it breaks.** Any lane that fails emails the operator immediately. A quiet inbox means a quiet day, not a broken pipeline.

---

## AI, done responsibly

Most "AI tools" put a model in the path and hope. Agent Fleet puts the model where being wrong is recoverable, and keeps it out of the path where being absent is not.

**The analyst on duty** reads every lane's results and health, and chases a critical finding still open after a week, a check the scanner can't make, a schedule that was switched off. It **cannot send a report, run a lane, or choose who it emails.** It has no mailbox, no shell and no send; its only route to a person is a fixed alert. Those limits are enforced in code, not merely asked for in its instructions.

**The agent harness** makes it trustworthy enough to run unattended:

| | Capability | The question it answers |
|--|------|-----|
| **Traces** | Every run recorded: each tool call, each denial, turns, tokens, cost | *What did the analyst actually do?* |
| **Evals** | The real analyst runs against invented fleets: quiet days, failed checks, **prompt-injection attacks**, overdue deadlines, new and unchanged lane-health gaps | *Does it make the right call?* |
| **Verdicts** | Every run ends with a structured report, checked against counts the AI cannot touch | *Is what it reports true?* |
| **Shared rules** | One library of model-call controls for every AI lane | *Does every AI lane follow the same rules?* |

**Baseline: 30 of 30 must-pass checks, no critical failures, at about $0.13 a run.** Every change to the analyst's instructions, permissions or model is measured against it. The supplier judge has its own suite of 53 invented requests.

**Every AI call is contained:** no tools for the judging models, no access to the fleet's secrets, an empty home directory, a vetted binary, and a budget gate that tells a rate limit from an empty account.

---

## Security you can audit

**Least privilege, by design.**
- Every report has its own recipient allowlist, enforced in code, with no default and no fallback.
- Tickets go only to allowlisted projects.
- Every command that changes something must be told `--dry-run` or `--for-real`. There is no default.
- The fleet never patches or changes a system. It reports; people remediate.

**Every secret locked to the machine, and to the lane that needs it.**
- Secrets are **systemd credentials**, encrypted to the machine (TPM-bound where present), never in a settings file and never printed.
- Each scheduled lane is granted only the secrets it reads, generated from the code so the grants can't drift. A hand run gets the same grants, in a short-lived unit the journal records.
- Settings are split per lane too, so a lane doesn't see another lane's recipients or switches.

**Hardened end to end.**
- **TLS 1.2 minimum, https only** for every outbound call, through one audited helper; a build test fails if new code bypasses it.
- **A full audit trail:** every email sent, ticket filed and owner changed, as an RFC 5424 line ready for any SIEM. *New in rc6:* when the trail can't be written, the event goes to the system journal instead of being lost.
- **Data minimisation:** models see less, and what they see has tax IDs, bank and card numbers redacted.
- **Sender authentication:** forged mail from a "trusted" scanner or feed is not believed.
- **One language for the runtime:** every lane, runner and analyst step is Go or shell, with **zero third-party dependencies**, enforced on every build, and a **CycloneDX SBOM** with every release.
- **Independently reviewed:** every release is scanned by PrimeSec AI, and findings are fixed or dispositioned in the changelog.

---

## Built for the operator

- **One command updates the box,** `cti-agent-update --for-real`, and **one undoes it.**
- **Standard \*IX locations:** code in `/opt`, settings in `/etc`, secrets in the systemd credential store, state in `/var/lib`, logs in `/var/log` and the journal. The installer prints the full list on every run.
- **`fleet-config check`** reports missing settings, typos, duplicates and any secret still in a settings file, without printing a value.
- **Ask the CLI, don't memorise it:** `sudo cti-agent` lists every command, `--help` works everywhere, and tab completion shows what each flag does and how risky it is.
- **NEW in rc6: the manual.** One PDF, built from the repository's own documents so it can't drift, sized for a tablet: what the fleet is, diagrams of the architecture, guardrails, secrets and trust boundaries, security, installing, every lane, running it, and forking it. Plus 50 man pages and a one-page cheat sheet.
- **Test sends to the operator only** (`--to-dev`), so a new report is rehearsed before its real audience sees it.
- **Releases on rails:** every push passes the `task ship` gate (tests, static analysis, security scans, SBOM). A pushed tag never moves.

---

## Integrations in the security lanes

| Platform | What the lanes use it for |
|----|----------|
| **Qualys VMDR and WAS** | Vulnerability presence, scan schedules and history; web application findings and reports |
| **CrowdStrike Falcon** | Installed software, indicator sightings, alerts |
| **Microsoft 365** | The shared mailbox, sending reports, the network team's spreadsheet |
| **Jira Cloud** | Vulnerability, DNS and network tickets; the supplier Kanban |
| **GoDaddy, Proofpoint** | Domain registrations; which domains really send mail |
| **CISA KEV, NVD, FIRST EPSS, MSRC** | Exploitation status, severity, exploit likelihood, Patch Tuesday data |
| **Anthropic Claude** | The analyst on duty, the supplier judge, advisory triage |
| **systemd, any SIEM** | Scheduling, sandboxing, encrypted credentials; the audit trail over syslog |

**Bring your own tools.** Each vendor sits behind an interface; each is optional where a lane can run without it.

---

## By the numbers

| | |
|---|---|
| **10** lane manifests, plus advisory triage | **27** purpose-built Go commands |
| **31** releases in under **9 weeks** (1.0 on 2 October 2026) | **~2,100** automated tests |
| **0** third-party dependencies | **50** man pages |
| **12** analyst eval scenarios, **53** supplier eval cases | **6** architecture diagrams |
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

---

## Built on a proven pattern

Agent Fleet follows the **agent fleet pattern**: an always-on orchestrator, executor lanes, a heartbeat, a message board and persistent memory, composed so the system does a *job*, not just a task. The name of the repository and its `cti-*` commands come from the counter-threat-intelligence digest it started as.

> **Every claim from the system that owns it. Every limit enforced in code. Every gap declared or escalated. Every report on time, with or without the AI.**
>
> **Agent Fleet 2.0. The legwork, handled.**
