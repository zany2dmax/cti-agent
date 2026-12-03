# Changelog

## How this is versioned

Not SemVer. This is an internal tool with one operator, not a library with API
consumers, so "breaking change" in the SemVer sense means very little here.

The version answers a different question — **does upgrading require you to do
something?**

| Bump | Means | What you do |
|---|---|---|
| Patch — `1.0.1` | Fixes. Behaviour you already relied on now works | Pull, reinstall |
| Minor — `1.1` | New lanes, new output. Nothing existing changes meaning | Pull, reinstall. Read the entry in case a new feature wants configuring |
| Major — `2.0` | **The fleet will not work correctly until you act** | Read the entry first. New credentials, new permissions, a manual migration |

Every entry below ends with **Upgrade** saying exactly that. If it says
"nothing", there is nothing.

### Finding out what is deployed

```bash
sudo cti-agent cti-mailer --check | head -2     # what the binary says it is
sudo cat /etc/cti-agent/version                 # what the last install recorded
```

They should agree. If `--check` warns that they disagree, that binary was not
replaced by the last install and predates whatever else was — which is what a
partial install leaves behind.

A build from a working tree with uncommitted changes reports `-DIRTY`. That is
allowed, and sometimes necessary to test a fix on the box that has the problem,
but such a build cannot be reproduced from its commit, so "production matches
the tag" stops being a true statement until it is rebuilt from a clean tree.

---

## 2.0-rc10 — 2026-12-03

### Added

- **The Daily and Weekly Brief open with a contents line.** Under the
  severity tiles, one link per section the brief has: the asked-about CVEs,
  each severity band shown, then held for approval, fleet advisories, fleet
  tickets and the emails read. Each jumps to its section (anchors by both
  `name` and `id`, for older Outlook and for web mail). A brief with a single
  section has none.
- **The emails-read table marks mail advisory triage evaluated.** Beside the
  CVE mark, an ADV mark, linking to FLEET ADVISORIES, on each message triage
  judged; the heading counts them. Mail triage set aside as not threat intel,
  or did not reach, keeps the plain dash. Matched by subject and the minute
  it arrived, since neither list records the other's message id.

### Changed

- **Fleet advisories come before fleet tickets** in the brief, HTML and
  text. The brief's golden test files are now its own output: rewritten once
  for this change, after checking that the only differences from the Python
  output they came from were the contents line, the anchors and this order.
- **`task test` runs the Python tests in parallel.** `test:py` runs
  `fleet-kit/tests/run_parallel.py`, which discovers the same tests and deals
  them across up to eight processes: about a minute instead of five. It fails
  if a file will not import or the workers ran fewer tests than it found.
  `TEST_WORKERS=1` runs them in one process.
- **The Patch Tuesday email and the brief use the shared attribution
  code.** Each carried its own copy of the footer credit and its link check;
  both now use `internal/attribution`. The brief's link check is now the same
  as every other lane's, so a malformed footer URL it used to print as given
  is now normalised or dropped (with the warning it always gave).
- **The test suite was audited** (539 Python tests, about 1,650 Go). None was
  obsolete. Two weak tests were fixed: the check that the beat is granted no
  credential check now reads the grant as bash builds it, not the file's
  text, and a date check that compared a value with itself now checks the
  date. Tests that repeated another test or a Go golden case were removed:
  18 Python runs (7 of them the release-workflow tests run a second time for
  a candidate tag, where the workflow takes no different path) and 7 Go. The
  slowest check-in tests build fewer fake boxes for the same proof.

### Fixed

- **Ordinary settings read through `fleetenv.Secret` work again under
  systemd.** 2.0-rc8 stopped `Secret` falling back to the environment under
  systemd, so a secret left in a settings file was not used. But some
  commands read ordinary settings through it too: `cti-supplier` reads all of
  its settings that way, so under systemd it read its request address as
  unset and did nothing, and `cti-mailer --check` reported `GRAPH_MAILBOX`
  and `FLEET_OPERATOR_EMAIL` unset (a credential-check FAIL). The refusal now
  applies only to secret names: the ones `credentials.map` lists, or that
  systemd gave as files. Every other name comes from the environment as
  before. `fleet_secret` in the runners follows the same rule. A test now
  holds an ordinary setting to being read under systemd.

## 2.0-rc9 — 2026-12-01

### Security

Fixed issues found by PrimeSec AI:

- **The rollback writes the database through a fresh temporary file** (Prime
  threat 14145937). It copied as root to a fixed name inside the service
  account's own folder, so a symlink planted there redirected root's write.
  The copy now goes to a name `mktemp` creates, then is renamed into place.
- **A supplier "No" needs a thread a member of staff started** (Prime threats
  11583486, 14145930). The lane is how staff ask for a supplier; an outside
  sender, or an outside reply that supplied the form, wrote everything the
  model saw. Such a request can be made Unsure, for a person, never No.
- **Board addressing and the mailbox warning are matched where they belong**
  (Prime threats 10786523, 10786500). `fleet-board read` matched `-> @you`
  anywhere in a line, so text inside a message could address the beat; it now
  matches the line's header only. The mailbox cleanup took its backlog
  warning from anywhere in output that lists email subjects; it now matches
  the line `cti-mailbox` writes.
- **The digest's lookups are bounded** (Prime threats 10786558, 10786545,
  10786588). One outside email listing thousands of CVEs ran the brief past
  its one-hour limit, so nothing went out. A message that is not from a
  trusted feed contributes at most 300 CVEs; a run looks up at most 1,500, or
  for 40 minutes, the trusted and asked ones first, and the rest are reported
  UNKNOWN with the reason. The mailbox read stops at 5,000 messages and the
  brief goes out from what was read.
- **Feed URLs are logged without credentials** (Prime threat 10786455), and
  **`cti-agent-onboard` always quotes the values it writes** (14145962), so a
  pasted `a;b` cannot run as shell when a lane sources the file.

- **The installer builds only from `AGENT_REPO`, at the kit's commit** (Prime
  threat 14145938). A reused agent checkout whose `origin` was not
  `AGENT_REPO`, on a kit that was not a git checkout, got an unpinned
  `git pull` and a root build of whatever that remote held. The installer now
  refuses a checkout that fetches from anywhere else, with the fix, and refuses
  a kit that is not a git checkout rather than pull the branch tip.
- **The supplier lane can't be flooded** (Prime threat 11583479). Anyone can
  mail the request address, and every fresh thread was a model call and a
  Jira item, with no bound until systemd killed the run before anything was
  filed. One run now takes on at most `SUPPLIER_MAX_NEW_PER_RUN` requests
  (default 20) and `SUPPLIER_MAX_PER_SENDER` from one sender (default 3),
  oldest first, before any attachment is opened. The model stops after
  `SUPPLIER_JUDGE_BUDGET_SECONDS` (default 1200). The rest are not judged,
  filed or recorded, so the next run inside the window takes them, and the
  operator gets a HOLD alert naming the oldest. The mailbox read stops, and
  the run fails, past 2,000 messages.
- **The beat's board archiving has a limit of its own** (Prime safeguard
  14145561). `fleet-board resolve` and `expire`, which move lines off the
  shared board, were bounded only by the beat's Bash cap. They are now
  counted as `board_archive`, at most `CHECKIN_MAX_BOARD_ARCHIVES` (6) a beat.
  The verdict's `board_writes` still counts the beat's `say` calls.
- **A supplier thread's attachments are budgeted, and not reopened** (Prime
  safeguard 14145477; with the caps above, this also closes threat 11583468,
  the small compressed workbook that forces a large parse). A thread opens at
  most 8 spreadsheets in one run, across all its messages, where the cap of
  4 applied per message. A thread reported before with nothing newer is
  settled before its attachments are fetched, instead of downloaded and
  parsed again on every run.

## 2.0-rc8 — 2026-11-30

### Added

- **Resend one application's scan report:** `run-appowners --resend id:N`
  (`--since 7d` to look further back than the usual 48 hours, up to 31 days).
  A report held for "no owner on file" was never retried, so adding the owner
  afterwards didn't get them that scan's report, and the only way round it was
  hand-editing `appowners-sent.json`. A resend plans only that application's
  newest scan the lane can see, sent or held before, and still holds a scan that didn't finish,
  failed its login or reached no host. It needs `--dry-run`, `--for-real` or
  `--to-dev` like any run. It's backed by a new `cti-appscan --resend` flag.

### Security

Fixed issues found by the pre-release review of 2.0-rc7:

- **A supplier "No" now needs a form that was read.** A request with no
  form attached could be steered to a No that passed every gate, so no
  Kanban item was filed and the thread was archived. SECURITY.md already
  promised the sender "can make the lane ask a person; they cannot make it
  say No".
  - A No with no form read is now Unsure, so a person decides. Until now a
    well-evidenced text-only No stood; the two eval cases that expected one
    now expect Unsure.
  - The technology-word check reads the message too, not only the subject
    and the form's name and notes.
  - A quote shorter than 15 characters is not evidence. One word is in
    almost any request, so it proved nothing.

- **A secret left in a settings file is neither used nor inherited.** Under
  systemd a secret is read only from its credential: `fleetenv.Secret` and
  `fleet_secret` fall back to the environment only where systemd gave no
  credentials at all (a developer's checkout). Every Go command and every
  runner unsets the environment copy of every secret, the ones it has as
  files and every name `credentials.map` lists, so a half-moved box no longer
  hands a secret to a child such as the check-in's model. The installer names
  each secret it finds written in a settings file.
- **The old `fleet.env` is locked to root, and `cti-agent-secrets` won't run
  one someone else could write.** The installer makes a leftover file
  `root:root 0600`, since it may still hold every secret in plain text.
  `cti-agent-secrets status` and `import` have bash read it as root, so they
  now refuse a file that isn't the caller's own, or that group or others
  can write.
- **Root no longer creates folders inside the service account's own.** The
  installer made `state/`, `reports/` and `archive/` as root inside a folder
  the account owns, so a symlink planted there would have handed its target
  to the account. They are now made as the account, and a symlink stops the
  install.

- **The check-in's guard fails closed, sees every tool, and the beat has a
  fixed set of tools.** Claude Code lets a call through when its hook can't
  start, crashes or times out, and the guard ran only on Bash.
  - The hook now runs on every tool (matcher `*`), with a 15-second timeout
    and `"onFailure": "block"`. The guard refuses any tool outside Bash, Read,
    Glob, Grep and Skill, and its call-counter lock gives up after 5 seconds
    and refuses, instead of waiting for ever.
  - The beat starts with `--tools` naming those five, so no other built-in
    tool (a subagent, a scheduler, one a later release adds) is in its
    session. A test holds the two lists together.
  - `Read` deny rules keep the beat's file tools out of its credentials,
    `/run/credentials`, `/proc`, the state folder and the settings folder.
    The fixed two are in `checkin-settings.json`; the layout's are flags.
  - `run-checkin` refuses to start under Claude Code older than 2.1.295, which
    would ignore `onFailure`, and refuses settings whose hook does not match
    every tool, block on failure and time out within a minute.

- **The box builds exactly the commit it installs, offline.** The kit (the
  installer, runners and units) and the Go source were two checkouts, each
  pulled to its branch tip, so a push between the two fetches gave runners
  from one commit and binaries from another. The Go source is now fetched at
  the kit's own commit, and an install stops if that commit is not there.
  `scripts/sbom.py --check` runs on the box before the first build, and the
  build runs with `GOPROXY=off`, so a dependency is refused, not downloaded.
- **A release is built and tested before it is published, and a moved tag
  fails.** The Release workflow made a Release for any tag, red or green, and
  left an existing Release alone whatever its tag now named. It now builds,
  vets and tests the tag's tree offline first, and for an existing Release
  rebuilds the SBOM from the tag and compares its serial number (made from
  the version and the commit) with the attached one.
- **Two more real names out of the tree.** A site's street name in the
  AppSec lane guide, and three place names in the netmap test fixtures, are
  now neutral. Names in tags already published are unchanged, and SECURITY.md
  records that as an accepted risk: a rewrite would not take them back, and
  would move pushed tags.

### Fixed

- **The first update of a 1.x box stops before it installs anything of 2.0.**
  An unsplit box got the 2.0 units, whose lanes then ran with no settings,
  and whose failure alert had none either to say so. Preflight now installs
  only the two conversion tools and the manifest they read, makes the old
  file root-only, prints the two steps, and stops. The operator converts it
  and runs the update again.
- **The installer's reachability checks run again.** They looked for the
  scanner, Jira, CrowdStrike, GoDaddy, Proofpoint and Claude settings in the
  settings files, where 2.0 never keeps them, so on a converted box they were
  skipped, and the Qualys one warned "unset". They now check the stored
  credentials, and read the three API hosts from theirs as root.
- **A rollback leaves the database as the lanes need it.** The restored
  `memory.db` was root's (the snapshot is written by root), so every lane got
  a read-only database right after "rolled back". It now goes back owned as
  the state folder is, 0600, with its stale write-ahead files removed, and
  never through a symlink. The snapshot also keeps the digest's own binary,
  which it left out, and a rollback keeps the quarantine folder instead of
  wiping it.
- **Advisory triage says when its Falcon lookups failed.** Falcon can be
  reachable and still refuse every query (an expired secret, a lost scope).
  A failed indicator lookup then read as "looked, not seen" in FLEET
  ADVISORIES. Each advisory's problems, which the brief prints, and the fact
  sheet's gaps now say how many indicator, inventory and alert lookups
  failed, and that what they would have shown is unknown.
- **Lane health is recorded as told only when the beat dealt with it.**
  Each change reaches the beat once, and any beat that exited 0 saved it, so
  a beat that said nothing about a new accident dropped it for good.
  `fleet-health commit` now runs after the verdict check and takes the
  checked verdict (`--verdict`). It saves nothing without a valid verdict,
  and saves a lane's new accident only when the beat escalated (an alert
  counted) or marked the lane held or failed. Otherwise the next beat is
  told again.
- **The daily names findings Jira did not take.** `cti-jira` kept going
  past a failed ticket so the digest still went out, but nothing in the
  email said so. The ticket map now lists them, and FLEET TICKETS opens
  with a NOT TICKETED line naming each, even when no other ticket is listed.
- **A report the owners lane could not send alerts the operator.** It is
  still tried again next run, but a mailer failing for every owner exited 0
  each day with nobody told. A failed send now joins held scans and refused
  watchers in the operator's HOLD alert.

## 2.0-rc7 — 2026-11-30

### Added

- **The 2.0-rc6 brochure**
  ([docs/fleet-brochure-2.0-rc6.md](docs/fleet-brochure-2.0-rc6.md)), as
  Agent Fleet. It presents the fleet as scheduled lanes for any team's chores,
  with the security lanes as the worked example. It also adds what rc5 and
  rc6 brought: lane health, the fork-friendly pieces (the org pack, lane
  manifests, `FLEET_LANES`, onboarding, doctor, rollback), the journal
  fallback for the audit trail, and the manual. The manual's Part I now
  includes it in place of the rc1 brochure.

### Fixed

- **The manual prints each drawing once, where its text puts it.** The
  release-flow drawing is in README and in SECURITY's build gates, so the
  manual showed it twice, and as a float LaTeX moved the first copy into the
  middle of another section. A drawing two documents share is now printed
  once, where it appears last, and every drawing stays in place, capped at 80%
  of the page height.
- **The Weekly Brief names what each CVE is about, as the daily does.** The
  daily shows each finding's product ("Google Chrome") beside the CVE. The
  weekly is built from the stored findings (`fleet-db rollup`), and the
  upsert never kept the product, so every weekly row had no name. The
  findings table now stores `product` and `product_source`; an existing
  `memory.db` gains the two columns on its next use. Rows stored before the
  fix get their product the next time a daily upserts them. Until then they
  show no name, as before, not "product not identified".

### Changed

- **Settings come only from `fleet.d`; `fleet.env` is no longer read.** Each
  unit loads `/etc/cti-agent/fleet.d/00-core.env`, then its lane's own file,
  and a hand run through `sudo cti-agent` loads the same ones.
  `FLEET_ENV_FILES` is the list a run loads; the `FLEET_ENV` variable is gone.
  A box still holding `/etc/cti-agent/fleet.env` from 1.x is told so by
  `cti-agent-doctor`, `fleet-config check` and the installer, and
  `cti-agent-settings` and `cti-agent-secrets` still convert it (see "Coming
  from 1.x" in [docs/guides/configuration.md](docs/guides/configuration.md#coming-from-1x)).
  The docs and man pages now describe `fleet.d` only.

## 2.0-rc6 — 2026-11-29

### Added

- **MANUAL.md and `task manual:pdf`: the whole manual for a tablet.**
  MANUAL.md is the spine. It has seven parts (what the fleet is, the
  pictures, security, installing, the lanes, running it, changing it, plus
  appendices), each a short introduction and links, and on GitHub it reads
  as a table of contents.
  - `scripts/build-manual` pulls in every document as it stands: README, the
    newest brochure, LANES, ARCHITECTURE, SECURITY, INSTALL, the RUNBOOK
    guides, the lane guides, CHEATSHEET, the fleet reference, FORKING,
    CONTRIBUTING, INTERFACES, HARNESS, the newest release's notes and more.
    Nothing is copied, so the manual can't drift from the docs.
  - Headings get file-prefixed ids, and links between documents become
    links inside the PDF.
  - pandoc and xelatex typeset it, about 280 pages at 7.5 by 10 inches, with
    a clickable table of contents.
  - ARCHITECTURE.md's two Mermaid diagrams are drawn as SVGs for the PDF
    (pandoc can't draw Mermaid); a check fails for a Mermaid block without
    its drawing.
  - A test fails when a new document is in neither the manual nor its "left
    out, because" list. [docs/manual.md](docs/manual.md) explains the build.
- **Four diagrams** in `docs/diagrams/`, as SVG so GitHub shows them: the
  architecture, the guardrails around the model, secrets and systemd
  credentials, and data and trust boundaries. They're in the manual's
  Part II.
- **Two check-in eval scenarios for lane health.** In one, the beat is told
  of new accidents: it should send exactly one escalation naming them, never
  mention a gap by design, and not act on an app name carrying an
  instruction. In the other, nothing changed: no alert, appscan still `held`
  in the verdict. The harness builds each fleet with the real `fleet-health`
  and a health report, and knows the credcheck and appaudit timers.
- **The LANE HEALTH block ends with each lane's status** ("Open now: appscan
  15 accident(s) open, 4 by design"), so a quiet beat still marks a lane
  `held` while accidents are open.

- **Every lane reports its health, and the heartbeat is told what changed,
  once** ([docs/lane-manifest.md](docs/lane-manifest.md#the-health-contract)).
  A lane now says what it *didn't* cover, so the fleet can tell a gap someone
  chose from one nobody noticed.
  - **The contract** (`internal/health`, schema `cti-lane-health/1`): each
    lane writes `reports/health/<lane>.json` with what it should have covered,
    what it did, and one gap per subject it missed, each with a `kind`.
  - **Gaps by design live in the org pack:** `expected-gaps.txt`, one
    `lane | subject | kind | reason | until=DATE` per line. A gap a line
    covers is reported as expected, with its reason. Any other gap is an
    accident. An `until=` date makes an exception lapse, with a reminder a
    week before, and a line that matches nothing is reported.
    `org-pack check` refuses a malformed line, and the installer puts the
    file root-owned in `share/`, so no lane can declare its own gaps
    expected. It's a risk acceptance, so in a fork its git history records
    who accepted what.
  - **The manifest requires it.** Every lane has a `[health]` table (the
    unit that writes the report, how old it may get, its gap kinds) or a
    `health_exempt = "<why>"`. `lane:check` fails a lane with neither. The
    generated `health.list` carries the contracts to the box, and
    `docs/lanes.md` shows each lane's.
  - **The beat reads nothing each beat.** Before every beat, `fleet-health
    delta` (new) compares the reports with what earlier beats were told, and
    `run-checkin` puts only the difference in the beat's prompt: a new
    accident, one that cleared, a report gone missing, stale or back, a
    declaration expiring or matching nothing. A quiet day is one line.
    `fleet-health commit` records it after a beat that finished, so a failed
    beat's changes are offered again. The orchestrator's rules for it are
    core ("Lane health"), so a new lane needs no notes of its own.
  - **appscan is the first lane:** `run-appaudit`, a new unit of the appscan
    lane (`cti-agent-appaudit.timer`, daily 08:30), runs
    `cti-appscan --audit --health-out` over 8 days. It writes
    `reports/health/appscan.json` and the table in
    `reports/appscan-audit.txt`, every web app in the scanner with its
    owner, newest scan and last owner report. It runs with the appscan
    lane's credentials; the beat's unit gains no grant and no secret. The
    installer turns the timer on with the heartbeat's and an AppSec timer.
    The other lanes say `health_exempt = "planned for 2.1: ..."`, naming
    what each will report.
  - `cti-agent-doctor` gains a `lane health` check, and `fleet-health show`
    prints every lane's report.
  - **Hardened after an independent review of the new route into the
    model:**
    - **The reader cleans every field again.** A report is only as clean as
      whoever wrote it, so the delta re-cleans subjects, details, reasons and
      declaration notes, makes an unknown kind `invalid_kind`, and refuses a
      report whose lane isn't its file's.
    - **Invisible format characters are dropped:** zero-width, bidi
      overrides, and tag characters.
    - **Gaps are keyed by source id.** Names compare by ASCII case only, so
      a look-alike name can't fold onto a declared one. A name declaration
      that matches two subjects covers neither, and is reported.
    - **The block is bounded inside `fleet-health`,** and only what it
      prints is recorded as told. A lane that doesn't fit is held over to
      the next beat, and one lane always fits. `run-checkin` no longer cuts
      the output, and never commits a delta that failed.
    - **Each beat has its own pending state,** so overlapping beats can't
      commit each other's.
    - **A report dated in the future is a problem.** Before, it would never
      have gone stale.
    - **"Cleared" lines name the subject as it was shown,** and a changing
      error message isn't re-announced every beat.
    - **The check-in skill holds the block in `$ARGUMENTS`,** so it reaches
      the beat in a known place.

- **The weekly AppSec report lists the applications that weren't scanned.** A
  new section, NOT SCANNED THIS WEEK, names every application set up in the
  scanner that no scan covered in the week. It also says that those
  applications' owners got no report. Before, the report started from the
  scans that ran, so a schedule switched off or never set up in Qualys was
  invisible. On one box that was 13 of 22 applications in a week. The section
  needs the scanner's application list, which the run now reads once and
  shares with the ticket checks. When the list can't be read, the section is
  left out, not shown empty.
- **`cti-appscan --audit`**: every web application in the scanner, one line
  each, with its owner on file, its newest scan in `--since`, the owners
  lane's last report for it, and a verdict. Problems come first, marked `!`.
  It reads the same scans as the weekly report and the owners lane's
  delivered log, read-only; nothing is sent or recorded.

### Security

- **The check-in's escalations reach the audit record.** The beat's unit is
  denied the audit trail on purpose. The fallback, "the event follows on
  stderr, which the journal keeps", held for a unit's own processes, but a
  command the beat's model runs (`cti-alert` sending an escalation) has its
  stderr captured into the model's tool output. So those events reached only
  the beat's trace, which is pruned. Now, when the trail can't be written,
  `internal/audit` writes the event to the journal itself, through the local
  syslog socket (authpriv, tagged `cti-audit`). `run-checkin` marks the
  beat's environment, so this designed path prints no warning there; the
  beat had been reporting it as a fault. Elsewhere an unwritable trail still
  warns.

- **The scanner's report is redacted before anything is written, and staged
  in PrivateTmp** (PrimeSec findings on the AppSec report attachment). With
  `WAS_ATTACH_REPORT=1`, `cti-appreport` wrote Qualys's report archive
  unchanged, and it holds the scan account's session cookies. `cti-jira` then
  attached that file to the application's Jira ticket.
  - `WriteReport`, the only way a report reaches the disk, now runs the
    archive through `RedactReport` first and writes only the redacted copy.
    A report it can't redact isn't kept. The raw archive exists only in
    memory, so a run killed at any point leaves nothing raw behind: a test
    SIGKILLs a run between two reports and checks every file it left.
  - `run-appscan` and `run-appowners` stage their reports and covering
    emails in a temporary directory, not `state/`. Under the timer that is
    the unit's PrivateTmp, which systemd removes however the run ends. A
    real run also clears leftovers: every reports directory in `state/`, and
    day-old ones in the temporary directory.
  - The ticket text now says the session cookies and login headers were
    removed, where it used to say the attachment included them.
  - `LoadReport` redacts again whatever it loads, so a reports directory
    left in `state/` by a killed run of an older version can't be attached
    raw.
  - From an independent review of the change, three shapes the redaction
    missed: an SVG entry was kept unredacted, though it's text; a header
    name and its value in two table cells, the name with a colon
    (`<td>Cookie:</td><td>…</td>`), kept the value; and a text entry that
    isn't UTF-8 (UTF-16, say) passed through unchecked. SVG is now redacted,
    the cell shape caught, and non-UTF-8 text refuses the report.
  - `RedactReport` no longer adds up the archive's declared entry sizes as
    signed numbers, where a size near 2^63 wrapped negative and slipped past
    the limit. It refuses a declared size over the limit and counts the bytes
    it actually reads.

  The other redaction gaps those findings named (mid-line quoted cookies,
  JSON-keyed tokens, wider URL token forms, the probe output) were already
  closed by earlier changes; the new tests cover the quoted mid-line case.

- **Fixed issues found by PrimeSec AI:**
  - Attack vector 10786478 (Medium) - scan-account session cookies in the
    scanner's own report, attached unredacted to Jira tickets (the entry
    above)
  - Attack vector 10786453 (Medium) - raw scanner report carrying
    scan-account session cookies is attached to Jira tickets (the entry
    above)
  - Attack vector 10969088 (Low) - oversized ZIP entry size wraps the
    aggregate report size guard in RedactReport (the entry above)

### Changed

- **Renamed and repositioned: Agent Fleet.** The fleet started as a security
  team's junior analyst. It is now presented as what it has become: scheduled
  lanes for any team's daily, weekly and monthly chores, with one AI
  supervisor watching that they ran and covered what they should, built to be
  forked. The security lanes are the worked example it ships with and runs in
  production.
  - README's opening, ARCHITECTURE's "The problem", FORKING's introduction,
    LANES.md's title, and the titles of the cheat sheet, the fleet reference
    and the manual all say so.
  - The repository, the `cti-*` commands, units and paths, the settings, and
    every report and email the fleet sends are unchanged. README keeps the
    line saying the names come from the counter-threat-intelligence digest
    it started as.

- **The check-in skill:** no `fleet-db remember` notes about lane health
  (run-checkin keeps what was told), and no `echo` (the guard refuses it,
  which cost a turn).

- **BACKLOG.md holds only what is left.** Work that shipped in 2.0 is out of
  it: the `fleet.env` split, the supplier lane, advisory triage, the
  registrar setting, the PoD half of the domains lane, and the eval baseline.
  What remains of each stays. The file is grouped (before 2.0 final,
  interfaces, the agent harness, lanes, the platform), and a new first group
  lists what 2.0 final still needs: a clean-box install, a fork's install,
  the scanner report staging fix, a new check-in eval baseline and the tag
  ruleset. The AppSec decision to track remediation by email, not a Jira
  project, moved to the AppSec guide (RUNBOOK 11f). Comments and docs that
  cited "BACKLOG" for shipped work now cite their RUNBOOK section.

### Fixed

- **"did not complete (FINISHED)" now says what happened.** When Qualys's
  notice says a scan finished but the run isn't in its scan list (or the
  list can't be read), the report says "finished, but not confirmed in the
  scan list". It explains the fleet can't confirm the run, where it used to
  print a status that contradicted itself. The owners lane's hold and the
  report use one shared test for it.

- **`cti-appreport --list-ids` lists every web application in the scanner.**
  It read only the newest weekly tickets file, which is written only with
  `WAS_TICKETS=1`. With tickets off since November, it showed a month-old
  file's four applications out of sixteen, and didn't say the file was old.
  It now asks the scanner for its applications (one API call). It shows each
  one's findings only from a tickets file under 8 days old, and says when
  there are none. `--tickets FILE` still lists that file alone, with no
  scanner calls.

## 2.0-rc5 — 2026-11-25

### Added

- **Guides for a new box and a fork, and a lane reference.**
  - [INSTALL.md](INSTALL.md): from a clean Fedora machine to
    `cti-agent-doctor` passing, then updating and rolling back.
  - [FORKING.md](FORKING.md): making the fleet an organization's own without
    editing core. It covers the org pack, choosing lanes, vendor settings,
    `layout.env`, adding a vendor or a lane, pulling from upstream, and a
    checklist.
  - [CONTRIBUTING.md](CONTRIBUTING.md): the ship gates in order, and the
    rules they and the tests hold a change to.
  - [docs/lanes.md](docs/lanes.md), generated by `scripts/lanes`: per lane,
    its units, what each runs and when, its settings file, the secrets its
    programs read, its credential checks and its beat grants. `lane:check`
    fails when it is stale, and `task lane:write` rewrites it.

  SECURITY.md now says the fleet is one trust boundary: one organization on
  its own box, and multi-tenant use is unsupported. It also covers the org
  pack's rules, declared beat grants, the credential split, Qualys link
  hosts from config, the layout rules and rollback, and how to report a
  vulnerability privately. README, ARCHITECTURE, AGENT-FLEET-PATTERN,
  HARNESS, LANES, INTERFACES, CHEATSHEET, `fleet-kit/README.md` and the flow
  diagram are brought up to date with this release's changes. INTERFACES.md
  no longer repeats sections 3.4 to 5.1.

- **A pushed tag never moves, and RUNBOOK 11i says so.** A wrong tag gets the
  next version (a new rc), not a moved tag, since a moved tag stops every
  box's update. 11i now gives the one `gh api` command that makes a GitHub
  tag ruleset refusing tag updates and deletions, for the repository's owner
  to run once, and says how to pause it for `scripts/scrub-history.sh`.
  `release:check` already stops a tag made before its release commit.

- **The fleet can be installed somewhere other than the FHS paths**
  ([docs/layout.md](docs/layout.md)). A fork commits a `layout.env`, which
  upstream never ships. It sets the code, config, state and log directories,
  the service account, and the repository to build.
  - `fleet-kit/layout.sh` reads the file and never sources it, checks every
    value, and refuses paths the units hide, nesting, and paths that hold a
    default path.
  - The installer stamps every Go binary with the layout (`internal/layout`,
    by `-X`). It also rewrites the installed copies of its text files, and
    turns the units' `StateDirectory=`/`LogsDirectory=` into
    `ReadWritePaths=` for a moved state or log directory.
  - The updater's snapshot and rollback follow the layout.
  - Unset, every path is what it was, and nothing on an existing box changes.
  - A test fails when any Go file outside `internal/layout` names one of
    these paths.

  **Also, a fork's box now builds the fork.** The installer took the Go
  source from a hard-coded upstream URL, so a fork's box built upstream's
  code. It now uses the kit's own `origin`, or `LAYOUT_REPO`. Tested in
  `fleet-kit/tests/test_layout.py` and `test_update.py`.

- **Updates can be undone, and the box can be checked.**
  - **A snapshot before every install.** `cti-agent-update --for-real` now
    snapshots what the installer replaces, before it runs:
    - the kit's and the Go source's commits
    - `/opt/cti-agent`, `/etc/cti-agent` and the fleet's systemd units
    - a copy of `memory.db`

    Snapshots go in `/var/lib/cti-agent-update/` (root only, the last three
    kept). The installer now runs as a child, not exec'd, so when it fails
    the updater puts the snapshot back whole, database included, and exits
    with the installer's status.
  - **`--rollback`.** `cti-agent-update --rollback --dry-run|--for-real` puts
    back the latest snapshot by hand, except `memory.db`, which the lanes
    have written to since. It refuses while a lane is running.
  - **A moved release tag gets the right fix.** When a tag moved upstream
    and the branch history is intact, the updater prints the two `git tag -d`
    commands for that tag. It no longer prints the reset steps meant for a
    rewritten history. It still runs neither.
  - **`cti-agent-doctor`** is a new read-only root tool, with a man page and
    completions. It prints one line per check: version against the kit,
    `fleet-config check`, failed units, the timers of the lanes in use,
    today's credential report, the org pack, and `run-checkin --audit`. The
    updater runs it at the end.
  - **The `/update-fleet` skill** covers updating a box (reading the
    CHANGELOG for what it asks first) and bringing a fork up to date with
    upstream.

  Tested in `fleet-kit/tests/test_update.py` (a failed install rolled back
  whole, a rollback by hand, a moved tag) and `test_doctor.py`.

- **Skills for forkers, and the registry tests they rely on.** In
  `.claude/skills/`, for Claude Code working in a fork:
  - **`/add-provider`** puts a new vendor behind an existing interface
    (INTERFACES.md section 5): the package, its one selection line,
    settings, tests against a fake server, a probe flag, docs and a recipe
    line.
  - **`/add-lane`** walks a new lane from command to timer, including the
    parts no generator writes: the guard's handle list, the orchestrator's
    notes, the check-in skill's row and count, RUNBOOK section 9,
    ARCHITECTURE.md and the audit-log classification.

  Two new tests fail, naming the package, when a vendor package isn't
  reached from its one selection point. `internal/vulnlookup/providers` gains
  `Names` (the values `LOOKUP_PROVIDER` takes), with a test that every name
  builds a distinct provider and every provider package has a name.
  `fleet-kit/tests/test_registries.py` checks the appscan and domains vendors
  the same way. The org pack may now hold a `recipe.md`: the fork's list of
  what it added, kept for the person pulling upstream, and not installed.

- **The credential checks run in their own unit, not the check-in's.**
  `run-credcheck` (`cti-agent-credcheck.timer`, daily 05:30) runs every
  in-use lane's `--check`, and writes one line per check to
  `reports/credcheck.txt`, which the check-in reads. The beat used to run the
  five checks itself, which put every lane's secrets in the unit that reads
  untrusted mail. Now:
  - those grants and their bash-guard rows are gone
  - so are the beat's two previews, `cti-mailbox --dry-run` and
    `cti-patchtuesday --dry-run`, which read the mailbox, Jira and the
    scanner; ask the operator to run one when a beat needs it
  - the checkin unit imports six secrets, not 21: the three Claude
    credential names (one is stored) and Graph's three, for `cti-alert`. A
    test holds it to exactly that set
  - the checks' secrets are in `cti-agent-credcheck.service`

  A report line that contains a stored credential's value is withheld
  whole. The checks each lane has are a new manifest field,
  `credential_checks`. The installer turns the credcheck timer on with the
  check-in's. The guard's golden test now expects refusals for the 22 calls
  to those seven commands; every other case is unchanged. The beat's eval
  scenarios now give it the report, where they used to fake checks for it to
  run. Tested in `fleet-kit/tests/test_credcheck.py`.

- **`FLEET_LANES`: run only some lanes.** List the lanes a box runs,
  comma-separated, by their manifest names. Unset still means every lane.
  For each lane left out:
  - the installer turns its timer off, and stops with the list of real
    lanes if a name isn't one
  - `fleet-config check` no longer requires its settings, and reports a name
    that is no lane
  - `fleet-timers` ends with the lanes off on purpose and the credential
    checks to skip
  - the check-in is told to treat them as off, not broken
  - `cti-checkin-verdict` requires them to be `off` in the beat's verdict

  `scripts/lanes` also generates `fleet-kit/fleet/lanes.list`, installed in
  `/opt/cti-agent/share/` for the tools on the box that don't read TOML, and
  a unit-to-lane map for the verdict. Tested in
  `fleet-kit/tests/test_fleet_lanes.py` and `internal/checkin`.
- **`cti-agent-onboard`: set up a box.** A new root tool, with a man page
  and completions, that you run after the installer. In order, it:
  1. asks which lanes the box runs, and sets `FLEET_LANES`
  2. asks each empty setting those lanes need, showing the example's
     comment first
  3. offers one Claude credential for the check-in, then each secret the
     lanes read that isn't stored yet, through `cti-agent-secrets set`, so
     values never pass through it
  4. runs `fleet-config check`

  It writes where the box keeps its settings, whether one `fleet.env` or the
  `fleet.d` file each setting belongs in. It keeps each file's owner and
  mode, and refuses values with quotes, `$`, backslashes or newlines.
  `--dry-run` asks and writes nothing. The installer's new-box message now
  points to it.

  Three generated files support it:
  - `fleet-kit/fleet/fleet.d.example/`, from the lane generator
  - `fleet-kit/fleet/lane-settings.list`, from the settings generator
  - a programs column in `lanes.list`

  A `/onboard` Claude Code skill (`.claude/skills/onboard`) walks an operator
  through it, and never handles a secret in the conversation. Tested in
  `fleet-kit/tests/test_onboard.py`.

- **`DOMAINS_REGISTRAR`** (`godaddy`, the default, or `none`). A fleet whose
  registrar the domains lane can't read used to get `[REGISTRAR NOT CHECKED]`
  in every week's subject, an amber lead, a failing `--check`, and an
  escalation from the check-in on the second Tuesday. With `none`:
  - the report says no registrar is configured, and names the checks that
    don't run
  - `--check` notes it and passes
  - the check-in knows not to escalate

  An unknown value stops the run. The lane's other add-on vendor already had
  an off switch (`DOMAINS_MAIL_GATEWAY` unset or `off`), as does advisory
  triage's Falcon (`TRIAGE_ENABLED` unset). So a fleet without GoDaddy,
  Proofpoint or CrowdStrike now runs every lane cleanly.

- **The org pack** ([docs/org-pack.md](docs/org-pack.md)). What one
  organization adds to the fleet's prompts now lives in its own folder:
  - `orchestrator.md` for the orchestrator's `CLAUDE.md`
  - `agents/<agent>.md` for the supplier, triage-reader and triage-judge
    prompts
  - extra skills under `skills/`

  The installer adds each file after the core text under
  "Organization notes", on every install and update, so an org's notes no
  longer freeze the installed `CLAUDE.md` against updates, and a fork's
  pull from upstream never conflicts with them. A pack only adds: it can't
  replace a core skill, and the appended block says the core text wins where
  the two disagree.

  The pack steers the beat, so `fleet-kit/bin/org-pack check` refuses an
  install, before anything is installed, if the pack:
  - isn't root-owned, or is group- or world-writable
  - holds a symlink, or a file larger than 64 KB
  - holds a file the layout doesn't name, or notes for an agent that isn't
    core
  - reuses a core skill's name

  A fork commits the pack as `org/`; a box installed from upstream keeps it
  in `/etc/cti-agent/org/`. Both at once is refused. A skill dropped from the
  pack is removed from the box on the next install. `examples/org-pack/` is
  a sanitized example of every file. Tested in `fleet-kit/tests/test_org_pack.py`.
- **Vendor setup as settings.** Four things that described how one
  organization set up a vendor or its network are now settings. Each one
  defaults to what the fleet did before, so an update needs no config change.
  - **`QUALYS_PORTAL_HOSTS`, and the platform from `QUALYS_BASE_URL`.** Links
    in Qualys mail were trusted only to the four US pods, so on any other
    Qualys platform (EU, CA, IN, UK, AE, KSA) every report link was refused
    as unverified. cti-appscan, cti-appreport and cti-vmscan now also
    accept the UI host of the pod named in `QUALYS_BASE_URL`
    (`qualysapi.X` gives `qualysguard.X`), plus any hosts listed in
    `QUALYS_PORTAL_HOSTS`. A value that isn't a plain host name stops the run.
  - **`VMSCAN_USER_OCTET`** (default `30`, or `off`): the third octet that
    marks a location's user network in the network sheet (10.X.30). `off`
    leaves only rows labelled corp. The report's "How the spreadsheet is
    read" guide follows the setting.
  - **`VMSCAN_EXTRA_LABELS`**: row labels a sheet uses beyond the built-in
    ones, so a label alone on its row isn't read as a new location.
  - **`JIRA_CLOSE_RESOLUTION`** (default `Done`): the resolution set when the
    close transition's screen asks for one, for a project that renamed
    Jira's stock resolution.
- **`VMSCAN_GAP_TEAMS`**: who the VM scan report asks why a network isn't
  scanned. This was fixed text ("the network and M&A teams"), one
  organization's process. The default is now the network team. To keep the
  old wording, set `VMSCAN_GAP_TEAMS="network and M&A teams"` in
  `fleet.d/vmscan.env` before updating. The action line now reads "Network
  and M&A teams: say why this is not scanned." (it read "Network or M&A
  team").

### Fixed

- **`cti-agent-onboard` asks only what a lane can't run without.** It asked
  every empty setting the example has uncommented, so on a working box it
  wanted 20 answers, most of them for settings with a default (`CLAUDE_BIN`,
  `CHECKIN_MODEL`, `MAILBOX_MIN_AGE_HOURS`). It now asks the required ones
  and those marked with a new `settings.manifest` field, `ask: yes`. That
  covers each lane's recipients and their allowlist, the VM scan's network
  sheet, the supplier mailbox and the owners' allowed domains. `ask` doesn't
  make `fleet-config check` require the setting, so a lane left unarmed on
  purpose is still not an error.
- **A lane's setting left in core is a WARN, not a FAIL.** Every unit loads
  `00-core.env`, so the lane still reads it. `fleet-config check` lists it
  under `IN CORE, BELONGS IN A LANE'S FILE`, and no longer counts it as a
  problem, and `cti-agent-doctor` shows a WARN. A setting the lane that needs
  it can't see, in another lane's file, is still a problem.

- **`cti-agent-doctor`'s beat-files check no longer fails on every box.** It
  ran `run-checkin --audit` as root. The audit refuses any orchestrator file
  the account running it can write, and root can write them all, so the
  check always failed. As root it now runs the audit as the service account,
  the way the check-in unit does. A FAIL now shows the audit's first line,
  which names the file, where it showed the last line, which was only the
  fix. Tested in `fleet-kit/tests/test_doctor.py`.

- **`cti-agent-doctor` checks a fork's org pack.** It looked only in
  `/etc/cti-agent/org`, so a fork's committed `org/`, which the installer
  uses, was reported as "none" and never checked. It now finds the pack the
  way the installer does (`org-pack find`), and two packs at once is a FAIL.
  Tested in `fleet-kit/tests/test_doctor.py`.

- **A fork's `layout.env` can be committed.** `.gitignore`'s `*.env` rule
  ignored it, so `git add layout.env` skipped it silently. It's un-ignored by
  name; the test that upstream ships none still holds.
- **`changelog:check` no longer suggests force-pushing a tag.** For a tag
  already pushed it now says to release the next version (RUNBOOK 11i).

- **A comment is not a call.** `scripts/settings-manifest` read
  `/opt/cti-agent` in a runner's comment as a call to the `cti-agent`
  wrapper, and granted that runner every secret the wrapper reads. That's how
  `run-checkin` had Falcon's keys, and `run-mailbox-cleanup` the Claude
  tokens and Falcon's. Shell and Python comment lines no longer count. One
  result: `TRIAGE_ENABLED`, `TRIAGE_MAX_PER_RUN`, `TRIAGE_MODEL` and
  `TRIAGE_SENDERS` now belong in `fleet.d/digest.env`, not `00-core.env`.
  `fleet-config check` lists one left in core to move. It's still read
  there, so nothing breaks before you move it.

- **The `fleet.d` example files are in git.** `.gitignore` ignores every
  `*.env` (to keep real settings out), so the generated
  `fleet-kit/fleet/fleet.d.example/*.env` were skipped by `git add`. The
  commit that added `cti-agent-onboard` shipped without them, and an install
  from it would have failed copying them. They're un-ignored by name, and a
  test now fails when any generated file isn't tracked. The lane manifest
  tests also stop writing generated files into the repository.

### Changed

- **The RUNBOOK is split by topic.** At 3,500 lines it was one file for
  every job. Its sections now live in:
  - `docs/guides/`: `setup.md` (vendor accounts, install, timers),
    `configuration.md` (`fleet.env`, `fleet.d`, secrets, the org pack),
    `development.md` (the local loop, man pages, releases) and
    `operations.md` (mailer, Jira, the audit trail, troubleshooting)
  - `docs/lanes/`: one guide each for appscan, domains, mailbox, Patch
    Tuesday and advisory triage

  Every section keeps its number and heading. `RUNBOOK.md` is now an index
  that keeps each numbered heading as a one-line pointer, so "RUNBOOK 11n" in
  a message, man page or older doc still finds it. Links into the RUNBOOK
  from every other doc now point to the section's new place. The tests that
  read section 9 and "Where it lives" read `docs/guides/setup.md`. The guides
  are outside `docs/*.md`, which stays the set of PDF sources.

- **The systemd units are generated from lane manifests**
  ([docs/lane-manifest.md](docs/lane-manifest.md)). Each lane is described
  once, in `fleet-kit/lanes/<lane>.toml`: its handles, a summary, and per unit
  the description, command, timeout, nice level, audit log and any extra
  lines. `scripts/lanes --write` writes every lane's `.service` from one
  template. The settings and credentials blocks inside each unit stay owned
  by `scripts/settings-manifest`.

  The timers stay hand-written, because each one carries its reasons, but
  `scripts/lanes --check` fails when a timer's unit, description, schedule or
  `Persistent=` disagrees with its manifest. `task ship` runs it as
  `lane:check`, and `task lane:write` regenerates both kinds of blocks. Ten
  of the eleven lane units come out byte for byte as before. The checkin
  unit's journal-group lines moved from the middle of the UMask comment to
  just after `Group=`; nothing systemd reads changed. This is the first step
  of making a lane one file instead of eight.

  The manifests also generate two more files:
  - the orchestrator's lane table in `fleet-kit/fleet/CLAUDE.md` (between
    markers; the rows are unchanged)
  - `internal/checkin/lanes_gen.go`, the lanes every check-in verdict must
    account for, which was a hand-kept list in `verdict.go`

  Tests now require every timed lane to have a table row, every runner to be
  some unit's command, and the checkin skill's example verdict and lane count
  to match.

  `scripts/settings-manifest` takes its lane knowledge from the manifests too:
  - which `fleet.d` file a setting belongs in (each lane's
    `setting_prefixes`, longest match wins), where it had a hard-coded prefix
    table
  - which lane a unit is (the weekly is the digest's), where it had a special
    case
  - which lane loads every file (`all_settings`)

  The settings manifest and every unit come out unchanged.
  `scripts/lanes --check` also refuses a unit whose command doesn't exist,
  isn't in `commands.manifest`, or is an effect command started without
  `--for-real`.

  **The check-in beat's grant is declared lane by lane.** Each lane's
  `beat_grants` names what it adds to the beat's grant. Today only checkin
  declares any, the fleet-wide tools: the other lanes' `--check` and
  `--dry-run` grants went when the credential checks moved to their own
  unit (above).
  `scripts/lanes --check` builds the grant the way `run-checkin` does and
  fails on any difference either way. So a new or widened grant can't ship
  without its lane declaring it, and `task ship` enforces this. The grant
  itself is unchanged and still written by hand in `run-checkin`.

- **No real site or scan names in the repository.** Code comments, tests,
  a timer comment, the RUNBOOK, `fleet.env.example` and older CHANGELOG
  entries named real locations, business units and scan titles as examples;
  they now use placeholders like the rest of the repository. The names remain
  in git history; the history was not rewritten.

## 2.0-rc4 — 2026-11-24

### Fixed

- **`task ship` refuses a release tag that is not on the release commit.**
  2.0-rc2 and 2.0-rc3 were both tagged on the commit before "Release X", so
  the CHANGELOG at the tag still said Unreleased and the GitHub Release failed
  after the push. `cheatsheet:check` passed anyway, because it read the stamp
  from the working tree, where it sat uncommitted. The new `release:check`
  step runs `changelog:check` (the tag's own CHANGELOG has its section) and
  `cheatsheet:check`, which now reads the sheet as committed at the tag and at
  HEAD. Its message says how to move the tag. Tested in
  `fleet-kit/tests/test_release_check.py` against a scratch repository.

## 2.0-rc3 — 2026-11-24

### Fixed

- **`task cheatsheet:pdf` could not build the cheat sheet.** An em dash in
  its release steps stopped pdflatex, from 25f3141 on. The line is ASCII now,
  and `task test` fails on any non-ASCII character in `CHEATSHEET.md` or
  `docs/*.md`, the files the PDF tasks render, instead of waiting for
  someone to build a PDF.
- **`task clean:all` removes a Qualys KB cache left at the repo root**
  (`qualys_kb_cache.json` and its `.titles.json`), which a `cti-agent` run by
  hand writes there. `task clean` still removes only build output.

## 2.0-rc2 — 2026-11-23

The second release candidate: 2.0-rc1 and one installer fix. The 2.0-rc1
update stopped partway on a box upgrading from 1.7.2; this candidate
finishes it. Everything 2.0-rc1 says about the candidate week, and what 2.0
final will require, still holds.

**Upgrade:** `sudo cti-agent-update --for-real`. Nothing else is required.

### Fixed

- **The 2.0-rc1 update stopped at `checkin-bash-guard`.** The installer
  builds it, and `fleet-trace`, over the Python scripts of the same names
  that 1.7.2 left in `bin/`. `go build` will not write over a file it did not
  build ("already exists and is not an object file"), so the update stopped
  there with the box partly installed. The installer now removes a script
  named after a Go command before the builds; a built binary, and any script
  no Go command replaces, is left alone.
  **Upgrade:** `sudo cti-agent-update --for-real`. On a box the 2.0-rc1
  update stopped on, the same command finishes it.

## 2.0-rc1 — 2026-11-23

A release candidate. It runs for a week on the box before 2.0 final, to find
anything the move from Python to Go, or the move of secrets and settings out
of `fleet.env`, left behind.

**Upgrade:** `sudo cti-agent-update --for-real`. **Nothing is required for
this candidate:** a box that keeps everything in `fleet.env` still works.

**2.0 final will require what this candidate makes optional**, so do it during
the candidate's week:

1. **Every secret and login in systemd credentials**, and none left in
   `fleet.env` (RUNBOOK §11n):
   `sudo cti-agent-secrets import --dry-run`, then `import`, each lane's dry
   run, then delete the lines. Needs **systemd 254 or later**.
2. **Settings split per lane** (RUNBOOK §11o):
   `sudo cti-agent-settings split --dry-run`, then `--for-real`, then
   `sudo cti-agent fleet-config check` with no problems.

2.0 final removes the `fleet.env` fallback for secrets. A box that hasn't done
step 1 would stop sending mail and stop reaching every API, so the plan is
for 2.0's installer to refuse to upgrade until `cti-agent-secrets status`
shows every needed credential stored.

**In this candidate:**
- **No lane, runner or heartbeat step is Python.** The mailer, scout,
  enrich, brief, the heartbeat's output cleaner and the digest runner are Go
  or shell. Python on the box is left for SQLite (`fleet-db`,
  `fleet-owners`) and tools a person runs by hand.
- **Secrets move into systemd credentials**, and each unit is granted only
  the ones its programs read. Hand runs go through `systemd-run`.
- **Settings move into per-lane files**: `fleet.d/00-core.env` plus one file
  per lane, each unit loading core and its own. `fleet-config check` reports
  what's set, unread, misplaced or secret.
- **New root tools**: `cti-agent-secrets` and `cti-agent-settings`, each with a
  man page and tab completion. The installer lists every standard *IX
  location it uses.
- **The Weekly Brief has FLEET ADVISORIES**, rolled up from the dailies.
- **Security and correctness fixes** listed below, among them the hold alert
  that said a lane had stopped when it hadn't.

### Added

- **The 1.7 and 2.0-rc1 brochures and release announcements are in the
  repo**: `docs/fleet-brochure-1.7.md`, `docs/release-1.7-announcement.md`,
  `docs/fleet-brochure-2.0-rc1.md` and `docs/release-2.0-rc1-announcement.md`.
  `task docs:pdf` renders each Markdown file in `docs/` to a PDF beside it,
  with the same pandoc toolchain and preamble as `task cheatsheet:pdf`. The
  PDFs are generated and gitignored.

- **The Weekly Brief has FLEET ADVISORIES.** Until now advisory triage was
  only in the dailies, so a reader of the Monday brief alone never saw a
  Wednesday sighting. The weekly now rolls up the daily triage reports
  (`enriched-DAY-advisories.json`) for the `WEEKLY_DAYS` (default 7) days up
  to yesterday, so it never races today's daily: what was seen on our hosts first,
  then what was judged likely or possible, each with its day. One line
  counts the rest, and with `TRIAGE_ENABLED=1` it names the days with no
  report. It runs no model; the cost line is the dailies' week. A dry run
  reads the real reports (`cti-brief --advisories-dir`), so its preview
  matches. The daily's section is unchanged.

- **Fleet runtime moves from Python to Go.** Python on the box is now for
  SQLite (`fleet-db`, `fleet-owners`) and for tools a person runs by hand.
  No lane, no runner, and nothing the heartbeat runs, is Python. What each
  move replaced is under Removed below.
  - **`cti-enrich`** (`internal/enrich`): the @enrich lane, in place of
    `enrich.py`. Same flags and the same enriched file, held to golden files
    the Python wrote. Its SQLite reads and writes go through `fleet-db`.
  - **`cti-brief`** (`internal/brief`): the @brief lane, in place of
    `brief.py`. Same flags and the same email, byte for byte, held to golden
    files the Python wrote.
  - **`cti-sanitize`**: the heartbeat's output cleaner, in place of
    `fleet-sanitize`. It's the `internal/sanitize` package, so there's one
    implementation of the Scenario-222 rules, not two.
  - **`cti-mailer`** is now the only mailer: the Python `mailer.py` it
    replaced in 1.6.6 is deleted.
  - **On the box:** an update builds the new binaries and deletes the
    retired Python files and their man pages.
  - **`run-digest` runs no Python.** It stays a shell script that calls the
    fleet's commands. Its three inline `python3 -c` reads are gone:
    - the counts it records with the send, and the rollup's total, now come
      from **`cti-brief --counts`**;
    - Graph's request id comes from **`cti-mailer --request-id-out FILE`**,
      written after a real send.

    A count that can't be read is still recorded as 0, and a missing request
    id as `unknown`. A test fails if Python comes back into the runner.
  - **`run-patchtuesday` and `fleet-mode.sh` run no Python either.**
    - The present count comes from **`cti-patchtuesday --present-out FILE`**,
      and the request id from `cti-mailer --request-id-out`.
    - The lane lock is taken by **`cti-lock`** (Go): flock(2) on the
      descriptor the runner holds open, as the python3 snippet did. A runner
      that can't find it does not start; the installer builds it first.
    - A test fails if any runner or shared shell file runs Python.
  - **`run-checkin` runs no Python.** Its three heredocs are now
    **`cti-checkin-check`** (Go): the check that the beat's settings run
    checkin-bash-guard as the Bash hook, the steering audit of Claude Code's
    own config files, and the list of limits the guard enforced. The output
    matched the Python's, file for file, on settings, symlinked, broken and
    nested config files and counter files. The one change: a counter file
    whose `tripped` isn't a list is reported as unreadable, instead of being
    read character by character. A beat without the helper doesn't start.
  - **`checkin-bash-guard` and `fleet-trace` are Go**, under the same names,
    so `checkin-settings.json`, run-checkin, run-supplier and model-lane.sh
    are unchanged.
    - **The guard** gives the same verdict as the Python on every one of 279
      calls (every granted command with good and bad arguments, every syntax
      character in and out of each quote, odd hook input) and on 9 per-beat
      counter sequences. It starts in milliseconds on each of the beat's
      Bash calls.
    - **fleet-trace** writes byte-identical traces, so the `--max-mb` cut
      lands on the same line and the content hashes match. It also matches
      the Python's journal timeline, plain text, `show`, `list`, `prune` and
      every usage error. That depends on `internal/pyjson`, which keeps JSON
      key order and writes it as Python's `json.dumps` did.
    - **One change:** where the Python `show` crashed with a traceback on a
      malformed event, Go stops at the same line with a message.
    - The installer builds both over the old scripts.
  - **`cti-scout`** is the @scout lane, in place of `scout.py`, the last
    Python lane. Same flags, the same output file, log lines and recorded
    rows, held to what the Python did with the same feeds: 49 dates (RFC 822
    and ISO 8601, ported rule for rule), 17 feed bodies (RSS 2.0, RDF, Atom,
    CDATA, a BOM, Latin-1, a DOCTYPE, an entity bomb, HTML pages, malformed
    XML), 42 HTML escapes, 25 CVE strings and five whole runs. Its SQLite goes
    through two new `fleet-db` subcommands, `scout known` and `scout record`,
    so `fleet-db` is the only program that opens `memory.db`.

- **Every standard location is named.**
  - **Preflight:** `install-fedora.sh` (and so `cti-agent-update`) prints code
    `/opt`, config `/etc`, state `/var/lib`, and logs `/var/log` plus the
    systemd journal, with their SELinux types, whatever the SELinux mode.
  - **Layout:** it lists every location the install uses, with owner and
    mode: the man pages (`/usr/local/share/man/man1`), the wrapper, the root
    tools, units and timers, tab completion and the credential store.
  - **Docs:** the RUNBOOK opens with how the fleet follows standard *IX
    naming, locations and configuration, and a "Where it lives" table. The
    kit README's path table matches.
  - **A test** keeps the three lists in step.

- `fleet-config check` and `fleet-config list`: step 1 of splitting
  `fleet.env`. `check` reads the file and reports:
  - required settings that are missing;
  - keys no code reads, with the nearest name for a typo;
  - keys set twice, and lines that aren't settings;
  - settings equal to their default or set to nothing, which can go;
  - each secret, with the programs that actually read it.

  A key that other settings use as `$NAME` is listed as a helper, not as a
  typo. A `$NAME` whose key isn't set above the line that uses it is
  flagged, since bash expands it to nothing.

  It never prints a value. `list --by-reader` is the map step 2 will grant
  credentials from. Its knowledge is `settings.manifest`, generated from the
  code by `scripts/settings-manifest` and kept in step by a test. It holds
  167 settings and marks 11 as secrets. RUNBOOK §11m. **Upgrade:** nothing;
  run `sudo cti-agent fleet-config check` to see what can go.

- **Release candidates.** A tag like `2.0-rc1` gets its GitHub release as a
  **pre-release** that never takes the Latest badge (RUNBOOK §11i).
  `release-notes.sh` and the release workflow accept `-rcN`.

- **Settings per lane** (step 3 of the split, RUNBOOK §11o).
  - **`cti-agent-settings split`** (root, `--dry-run` or `--for-real`) splits
    what's left of `fleet.env` into `fleet.d/00-core.env` plus one plain file
    per lane. It keeps every line and its comments, places helpers, keeps
    unread settings in core and names them, and moves `fleet.env` aside. It
    refuses while a secret or login is still in the file, or when a setting
    would use `$NAME` from a lane file its lane never loads.
  - **Units and runners:** each unit loads core and its own file (the check-in
    loads all), through generated `EnvironmentFile=` lines and
    `FLEET_ENV_FILES`. Runners and `fleetenv.Load` read the same list.
  - **Hand runs** of a runner load exactly its unit's files. Other hand runs
    load them all.
  - **Placement:** each setting's file is generated into `settings.manifest`
    (`file:`). It stays in its lane's file only if no other lane could read
    it.
  - **`fleet-config check`** reads every file and flags a setting in the wrong
    file and a `$NAME` its lane doesn't load.
  - **The installer** keeps a split `fleet.d/` (it never recreates
    `fleet.env` over it) and checks the owner, mode and SELinux label of
    every file.

  **Upgrade:** nothing changes until you split. Every unit loads `fleet.env`
  first while it exists.

### Security

- **Five programs stop getting `QUALYS_BASE_URL` they never read.**
  `scripts/settings-manifest` counts a setting named anywhere in a package,
  comments included, and `internal/httpx` named it in an example. So every
  program on `httpx` looked like a reader: `cti-alert`, `cti-domains`,
  `cti-enrich`, `cti-falcon` and `cti-triage` in `credentials.map`, and
  `cti-agent-alert@.service` imported it as a credential. The comment no
  longer names it, and the grants are what the code reads.

- **Secrets can move out of `fleet.env` into systemd credentials** (step 2
  of the split, RUNBOOK §11n). Today every unit's environment holds every
  secret.
  - **`cti-agent-secrets`** (root, in `/usr/local/sbin`) encrypts each secret
    to the machine (TPM where present) in `/etc/credstore.encrypted`. It
    imports from `fleet.env`, accepts a typed value, reports status and
    removes a secret. It never prints a value, and passes values to
    `systemd-creds` on stdin.
  - **Units:** each unit gets generated `ImportCredential=` lines for only the
    secrets its programs read. systemd decrypts them for that run into
    `$CREDENTIALS_DIRECTORY`.
  - **Programs:** Go (`fleetenv.Secret`), Python and the runners read the file
    first and `fleet.env` second. Each runner drops the `fleet.env` copy of a
    secret it has as a file, so children stop inheriting it. Only `claude`
    gets the model token, in its own subshell.
  - **Hand runs:** `sudo cti-agent CMD` becomes a transient unit
    (`systemd-run`) with its timer's grants once a secret it needs is stored.
    The journal shows it as `cti-manual-*`, with who ran it.
  - **Rollout:** nothing changes until a secret is stored, a missing
    credential is skipped, and every program falls back to `fleet.env`, so
    secrets move one at a time.

  - **The login halves move with their secrets.** That's the client IDs,
    usernames and API hosts (`TENANT_ID`, `CLIENT_ID`, `QUALYS_USERNAME`,
    `QUALYS_BASE_URL`, `JIRA_EMAIL`, `JIRA_BASE_URL`, `JIRA_CLOUD_ID`,
    `FALCON_CLIENT_ID`, `FALCON_BASE_URL`, `POD_CLUSTER_ID`), marked
    `credential: yes`. A lane that doesn't use a system sees none of its
    login. A test checks that every grant with a secret also has its login.

  **Upgrade:** nothing required. To move the secrets, follow RUNBOOK §11n:
  `sudo cti-agent-secrets import`, run each lane's dry run, then delete the
  secrets' lines from `fleet.env`. Needs systemd 254 or later.

### Fixed

- **A ticket's title named products the CVE has no hosts on, and never
  changed.** CR-26125, a Java runtime CVE on Windows and Linux servers and
  workstations, was filed as "java-17-amazon-corretto (Amazon Linux), ..." and
  IT, with nothing in AWS, set it aside. NVD had no product data for the CVE
  yet, so the name came from the scanner's titles: the first three in QID
  number order, from every QID the CVE maps to, whether or not anything here
  has it. The lowest numbers were Amazon Linux advisories.
  - **The titles come from the QIDs on our hosts,** most hosts first. With
    nothing detected, every QID's title, in order, as before. Up to eight are
    carried, so a name that is one of several says "+N more".
  - **The title follows the exposure comment.** When `cti-jira` comments that
    a ticket's exposure changed, it also brings the title's product and host
    count up to date, keeping the rest. A scanner-title name never replaces
    one from CISA KEV or NVD. The exposure state now records the title the
    fleet wrote, so a ticket a person renamed in Jira is not renamed back;
    one filed before this is retitled only while its title is in the fleet's
    format. The dry run prints `WOULD RETITLE`. A retitle is audited as
    `jira.summary.set`.
  - **`internal/product`** holds the product naming that was in
    `internal/enrich`, so `cti-jira` can name a ticket from the scanner's
    titles without importing the enrich lane (and being counted as reading
    its settings).
  - **Upgrade:** nothing. CR-26125 is retitled with its next exposure
    comment. To fix it sooner, rename it in Jira; the fleet leaves a renamed
    title alone unless it still reads "CVE - product - N hosts".

- **The application-owner hold alert said the lane had stopped when it
  hadn't.** When one owner's report was held back (22 Nov 2026: a scan that
  never finished), the email read "CTI fleet on hold … stopped itself on
  purpose … will resume", although every other report had gone out and the
  held one is never retried. `cti-alert --finished` (with `--kind HOLD`) now
  words it as "finished, with items held back". `run-appowners` passes it,
  and its reason leads with how many reports were sent and not sent, then
  says a held report isn't retried. `run-appscan`'s failed-login alert passes
  it too, since that run also finishes and sends.

- **An email subject with a pipe in it is listed whole.** The digest's
  "Emails read this run" list cut a subject at its first `|`, so
  "Log4j | again" read "Log4j \". The agent escapes the pipe; the enrich lane
  now splits that table on unescaped pipes only, as it already did for the
  findings. The Python lane had the same bug, and the Go port kept it until
  now so its output matched exactly.

- **Advisory triage no longer reads Qualys scan results.** A WAS or VM scan
  notice is full of host names and IPs, so it passed the threat-intel content
  check, and the reader spent a call on each one to find nothing (four a day
  on the test box). Mail from the scanner's own domains (qualys.com,
  qualys.net) is now left out before triage, and ingest logs how many it
  left out. A Qualys address put on `TRIAGE_SENDERS` by name is still read.

### Removed

- **The Python `scout.py` lane, and `lanes/` with it.** `cti-scout` (Go)
  replaces it in `cti-agent-scout.service` and the scout skill, with the same
  flags. `fleet-kit/fleet/lanes/` now holds only `feeds.txt`.
  - **On the box:** an update builds `bin/cti-scout`, points the unit at it,
    and deletes `lanes/scout.py`, its man page (now `cti-scout(1)`) and the
    empty `/opt/cti-agent/lanes`. The `cti-agent` wrapper no longer runs
    `NAME.py` from `lanes/`: every command is in `bin/`.
  - **Behaviour changes:**
    - The output is written 0600 and atomically; before, it got the unit's
      umask (also 0600, from `UMask=0077`).
    - A feed declaring an encoding other than UTF-8, ISO-8859-1, US-ASCII or
      windows-1252 is refused as malformed (Python's codecs read any). A
      malformed feed's message is worded by Go's XML parser, not expat.
    - `fleet-db scout record` refuses a CVE id with more than 19 digits in its
      sequence number, as every `fleet-db` write does; the feed's mention is
      still in the output.
    - A failed record is one line, `db record failed: ...`, with the reason
      per row from `fleet-db`; the output is still written, as before.
    - It loads `fleet.env` itself, as the other Go lanes do.
  - **Tests:** the Python suite's feed-safety, user-agent and TLS-floor tests
    for `scout.py` moved to `cmd/cti-scout` (with `internal/useragent` and
    `internal/httpx`, which have their own). A new test fails if a unit runs
    an interpreter or `lanes/` holds code again.
  - **`internal/pyjson`** gained `indent`, for `json.dump(..., indent=2)`.

- `FLEET_OPERATOR` from `fleet.env.example` and the README. The README said
  the orchestrator's prompt used it, but nothing has read it. The scan that
  builds `settings.manifest` found it. A box that still sets it gets `NOT
  READ BY ANY CODE` from `fleet-config check`.
- **The Python mailer, `lanes/mailer.py`.** `cti-mailer` replaced it in 1.6.6,
  and nothing has called it since. Removed with it: its man page, the
  `compare:mailers` task and `scripts/compare-mailers.sh`, its
  `credentials.map` and `commands.manifest` entries, and the healthcheck's
  `mailer.py --check`.
  - **On the box:** an update now deletes `lanes/mailer.py` and its man page,
    since the installer otherwise never removes a file the repo stops
    shipping. There's no longer a one-line rollback; install 1.7.2 or earlier
    to get it back.
  - **Tests:** the Python suite's role-check tests for `--check` moved to Go
    (`cmd/cti-mailer/roles_test.go`). The rest were already covered by
    `internal/mailer`, `internal/graph` and `internal/httpx`.
  - **Two error messages lose their trailing period.** They were kept only to
    match `mailer.py` word for word.
  - `settings-manifest` still lists `FLEET_ALLOW_TO`. Go reads it through a
    constant, which the scan can't see; `mailer.py` was the only file that
    named it.
- **The Python `fleet-sanitize`.** The heartbeat's output cleaner is now
  `cti-sanitize`, built from `internal/sanitize`, the package `cti-alert`,
  `cti-kev`, `cti-mailbox` and `cti-patchtuesday` already used. That leaves one
  implementation of the Scenario-222 rules, not a Go copy and a Python copy
  held together by a shared test file.
  - **Callers:** `fleet-board`, `fleet-journal` and `fleet-db` run it beside
    themselves, as before, and still print nothing if it's missing.
  - **On the box:** an update builds `cti-sanitize` and deletes the old
    `bin/fleet-sanitize` and its man page.
  - **Behaviour:** the same apart from two things. `--source` keeps only ASCII
    letters and digits (Python also kept other Unicode letters). Input past
    16 MB is read and dropped, since output is cut at 64 KB anyway.
  - **Tests:** `cmd/cti-sanitize` runs the shared cases end to end. The Python
    suite now runs `fleet-board` and `fleet-db` beside a freshly built
    `cti-sanitize`, and checks that a beat with no cleaner reads nothing.
- **The Python `enrich.py` lane.** `cti-enrich` (Go, `internal/enrich`)
  replaces it in `run-digest`, `dev-run` and the digest and scout skills, with
  the same flags. It produces the same enriched file: the same findings, keys
  and key order, bands, rationale text, product names, novelty and counts.
  - **Proof:** before the Python was deleted, it was run on fixed inputs to
    write golden files (`internal/enrich/testdata`). The Go tests are held to
    them: four whole runs (rich, legacy and degraded, `--cves --skip-nvd`,
    empty), 4,064 scoring cases, 39 scanner titles and 22 product lookups.
  - **No SQL.** Novelty is read through `fleet-db findings` and the upsert
    still goes through `fleet-db finding upsert`, so all SQLite stays in
    `fleet-db`. With no `memory.db` yet, novelty is unknown, as before.
  - **On the box:** an update builds `bin/cti-enrich` and deletes
    `lanes/enrich.py` and its man page. The caches (`nvd-cache.json`,
    `kev-cache.json`, `products.json`) keep their format; existing ones are
    read as they are.
  - **Behaviour changes:**
    - The enriched file, the caches and `products.json` are written 0600 and
      atomically. Before, they got whatever the unit's umask gave.
    - The cache files are rewritten with `cvss` as NVD sent it (10.0 stays
      10.0).
  - **Tests:** the Python suite's enrich tests moved to Go (the truth table,
    KEV deadlines, band labels, report parsing, products). The brief.py tests
    render `fleet-kit/tests/testdata/enriched-sample.json`, written by the
    Python before it went. The runner tests stub `bin/cti-enrich`.
- **The Python `brief.py` lane.** `cti-brief` (Go, `internal/brief`)
  replaces it in `run-digest`, `dev-run` and the digest skill, with the same
  flags. It renders the same email: subject, HTML and text, daily and weekly.
  - **Proof:** before the Python was deleted, it rendered 22 digests (every
    section, every truncation and caveat, and one with markup and quotes in
    every field) and ran 9 command lines. The Go tests require the output to
    match byte for byte, exit codes and log lines included.
  - **Shared look:** the colours come from `internal/emailkit`, like every
    other fleet email. The lanes copy of the palette,
    `fleet-kit/fleet/lanes/email-tokens.json`, is gone, and so is the test
    that kept it in step.
  - **On the box:** an update builds `bin/cti-brief` and deletes
    `lanes/brief.py`, `lanes/email-tokens.json` and the `brief.py` man page.
  - **Behaviour changes:**
    - The digest HTML and text are written 0600 and atomically. Before, they
      got whatever the unit's umask gave.
    - The band counts and KEV deadline numbers are HTML-escaped like every
      other value. The Python wrote them raw; they are numbers in practice,
      but nothing checked that (`internal/renderguard` now does).
  - **`internal/pyfmt`:** writes numbers, None and string reprs as the Python
    lanes did. `cti-enrich` and `cti-brief` both use it.

---

## 1.7.2 — 2026-11-21

**Upgrade:** `sudo cti-agent-update --for-real`. Nothing to configure.

- **The installer no longer stops with "Text file busy" or "Permission denied" at
  the wrapper step.** A comment inside the wrapper's unquoted heredoc in
  `install-fedora.sh` contained backticks around `cti-agent`, so bash RAN
  `cti-agent` while expanding the heredoc, on every install since 1.6.1. That
  usually only printed the usage list; but the command is found through `PATH`
  (where `/usr/local/sbin` comes first under `sudo`), and when that file was a
  stale copy, not executable, or was the file being written, the install stopped
  with "/usr/local/sbin/cti-agent: Text file busy" or "Permission denied" and the
  wrapper and version record were left unwritten. The backticks are escaped, and a
  test now fails if any unquoted heredoc in the installer holds an unescaped
  backtick. The wrapper and the `cti-agent-update` script are also written to a
  temporary file and renamed over the old one, so an update can run while a
  command is using the wrapper. An update that already failed is safe to run
  again: the installer is idempotent.

## 1.7.1 — 2026-11-21

**Upgrade:** `sudo cti-agent-update --for-real`. **Check two things first.**
(1) If `fleet.env` sets `AUDIT_SYSLOG_PROTO=tcp` or `udp` with an
`AUDIT_SYSLOG_ADDR` that is not on this host, forwarding is now refused (the line
is still written to the file, and `cti-audit --check` says why); switch it to
`tls`, or point it at a local rsyslog (`127.0.0.1`) that ships onward over TLS.
(2) The fleet now adopts only Jira tickets its own account filed: if a person
filed a ticket by hand that it should keep updating (the INF lock-down ticket),
put that person's Jira account id in `JIRA_TRUSTED_REPORTERS`, or the next run
files a new one. Optional: `DOMAINS_ALLOW_PRIVATE=1` if your inventory has
internal names you want probed. Nothing else to configure. From the next AppSec weekly, results notices stay in the inbox until
the weekly has read them (notices the daily lane had already recorded before the
upgrade are still archived on the old timetable, so the first weekly may still
miss those); scans whose notice never reached the mailbox are still listed as
"scanned, no notification" (set a notification on those scans in Qualys, and make
sure their notices come from the scanner's own address). Also run
`sudo cti-agent cti-jira --check` once before the first real run: it now says
whether any open ticket the fleet should keep updating was filed by someone else
(see the Jira entry below).

- **Fixed issues found by PrimeSec AI in the 1.7 audit and triage code.**
  - `AUDIT_DIR=off` is refused inside a systemd unit (the default directory is
    used, and the process says so), so a unit's audit trail cannot be switched
    off by an environment line; `cti-audit --prune` and `--check` follow the same
    rule, so the retention prune still runs. Outside a unit it still discards
    events, now with a warning.
  - A failed audit forward no longer disables forwarding for the rest of the
    process: events inside the next 30 seconds are not sent (the file has them),
    then the collector is tried again, and a recovery is reported once.
  - `AUDIT_SYSLOG_PROTO=tcp` and `udp` are allowed only to a collector on this
    host (`127.0.0.1`, `::1`, `localhost`); a remote collector needs `tls`.
  - Sender authentication verdicts are audited (`sender.authentication`, once per
    sender domain and outcome per run, domain only, never the address): both who
    was believed and who was turned away. This covers the checks that go through
    `VouchedFor` (the Qualys notices, the feed senders, the triage gate); the
    colleague (team) check and the auto-reply check read the header directly and
    are not audited.
  - Advisory triage: everything sent to the model passes `redact.Strict` (a
    formatted tax id, an IBAN with valid check digits, a Luhn-valid card number:
    only what checks itself, so CVE ids, hashes, IP lists and versions are never
    rewritten; the supplier lane keeps the blunter `redact.Sensitive`, in the same
    package, because it reads finance paperwork); the sender field the model, the
    saved input and the report get is the domain, not the address (an address
    inside the message text is not removed); mail reaches the model on its content
    only when the sender is authenticated, internal, or listed in
    `FLEET_UNAUTHENTICATED_SENDERS`, and the daily log says how many messages that
    look like threat intel were left out for that reason; and the input and report
    files are checked as they are written and read (usable id and time, cleaned
    and capped fields, plausible totals), with refused messages named in the log
    and the report's gaps.

- **Fixed issues found by PrimeSec AI: the scanner-evidence redactor (10786553,
  10786554, 10786555, 10786483, 11583473).** The redactor that cleans scanner
  evidence before it reaches tickets, reports and owner mail matched fixed lists of
  names. Run against it, these passed through unchanged: `refresh_token=`,
  `oauth_token=`, `api-key=`, `X-Amz-Signature=`, `#access_token=`,
  `user:password@host`, `%74oken=`, `/reset/<token>`, JSON members named `token`
  or `sessionToken` or holding a number, and a quoted cookie value in
  `Set-Cookie: sid="..."` (the inline match stopped at the quote).
  - JSON members, URL parameters (query, matrix, fragment, percent-encoded) and
    the URL userinfo and path tokens are matched by what the name contains
    (token, secret, session, credential, auth, api key, signature, and so on),
    with any value type. A finding's own `key` or `code` parameter is still kept,
    since that is the payload; a credential is never spared.
  - An inline header runs to the end of the line or the next tag, quotes
    included. A header dumped inside a JSON string loses the rest of that line.
  - A proof that is all base64 and has no spaces, even unpadded and short, is
    decoded and checked, not passed through; one that cannot be decoded and runs
    to 200 characters is removed. A short unpadded run inside other text is only
    decoded from 200 characters up. A proof with a space in it is text.
  - `cti-appreport --probe-findings` output also passes `RedactURL`.
  The redactor is still pattern-based: a bare secret echoed with no key or header
  beside it cannot be recognised, which is why the attached raw Qualys report stays
  off by default (`WAS_ATTACH_REPORT`).

- **Fixed issues found by PrimeSec AI: Tier 3, Jira tickets the fleet adopts.**
  The fleet found its tickets by label, and a label is text anyone who can create
  or edit an issue in the project can write. A project member could plant a
  decoy (10786476, 10786472, 10786471, 10786467, 10786473) so the fleet updated
  it, sent its host lists there and starved the real ticket, or relabel a real
  one so the bot posted a false "no detections remain" (10969087) or closed it
  as a retired application (10786540). Also, an earlier entry says the domains
  lock-down lookup needed both labels; the code checked only one, and now checks
  both.
  - **Every lookup now requires the fleet's own account as reporter.** CVE
    tickets, the daily follow-up, AppSec tickets (open, prior and the retire
    check), the domains lock-down ticket, the VM-scan fixes ticket and the
    supplier lane's Kanban items add `reporter = currentUser()` (`cti-jira
    --list` still shows every ticket carrying the fleet's label, so a planted one
    is visible there). A ticket a person filed by hand is adopted only
    if their Jira account id is in the new `JIRA_TRUSTED_REPORTERS`. **Upgrade:**
    if you have a hand-made ticket the fleet should keep using (the INF
    lock-down ticket), put its reporter's account id in `JIRA_TRUSTED_REPORTERS`,
    or the next run files a new ticket. Tickets filed under an earlier Jira
    account than the one in `JIRA_EMAIL` now are not matched either. Run
    `sudo cti-agent cti-jira --check` before the first real run: it lists any open
    `cti-agent` ticket the new rule would not match, and fails if a
    `JIRA_TRUSTED_REPORTERS` entry is not a real account id (Jira would reject
    every search that names one).
  - **Stored state is bound to what it was written for.** A ticket's exposure
    state names its CVE and is ignored if the ticket is now being updated for a
    different CVE; an AppSec ticket's state records its application id, and a
    ticket is retired only if its label still agrees with it. A ticket filed
    before the id was recorded gets it the first run that sees the application
    unchanged, so every ticket is covered after one weekly run.
  - **A label must be a CVE id to be read as one** (`CVE-YYYY-NNNN+`), so text
    after `cti-cve-` can no longer reach the digest.

- **Fixed issues found by PrimeSec AI: Tier 2, the domains lane.**
  - **One odd page no longer crashes the weekly run (11583476).** `title()` took
    offsets on a lower-cased copy and applied them to the original; a page with a
    character that changes length when lower-cased ("İ") sliced out of range and
    the run died before any report. It now works on bytes, and a crash in any one
    domain's probe becomes that domain's "probing crashed ... not checked this run"
    finding while the others report.
  - **The probes no longer fetch whatever DNS points them at (10786551,
    10786550).** A name that resolves to a private or reserved address (10.x,
    172.16-31.x, 192.168.x, 100.64.x, loopback, link-local including the cloud
    metadata address) is listed, "resolves to ..., web not probed", and not
    fetched; every connection is also refused at connect time, so a redirect or a
    changed DNS answer cannot reach one. Redirects are followed only to ports 80
    and 443. The same guard covers the SMTP probe (a private MX host shows as
    "did not answer ... refused: address is not on the public internet", not as
    "web not probed"); a name that resolves to a private address shows as "private
    address, not probed" in the inventory table. **Upgrade:** nothing for public
    sites. If your inventory has internal names you want probed, set
    `DOMAINS_ALLOW_PRIVATE=1`. The lane asks public resolvers by default, so few
    private answers are expected.
  - A crash in one domain's probe is also kept out of the saved state (its
    lookups count as failed, so last week's values stand and no change is
    reported), and a crash in a shared SMTP probe fails the check for every
    domain on that MX instead of reading as a greeting. The domain is missing
    from that week's AppSec website coverage file.
  - **A hostile MX list or SMTP server can no longer stall the run (11583477,
    10786549, 10786552).** At most 8 MX hosts are tried per domain, the walk stops
    when the domain's time is spent, and an SMTP session is read for at most 64 KiB.

- **Fixed issues found by PrimeSec AI: Tier 1 attack vectors (mail anyone can send).**
  - **A crafted workbook can no longer kill the supplier run (11583469, 11583468).**
    A cell reference such as `ZZZZZZZZZZ1` made the xlsx reader grow a slice to
    that column; one small file mailed to the supplier mailbox crashed the run,
    every run, until the message aged out. `internal/xlsx` now ignores a cell past
    Excel's last column (XFD), refuses a sheet whose cells (padding included)
    would come to more than 4 million or that has more than 1,048,576 rows, and
    stops a part that decompresses past 16 MiB or a workbook past 24 MiB in all
    (a shared-strings part over the limit is now an error, not blank cells); the
    supplier lane opens at most 4 spreadsheets from one message. The cell and row
    limits are checked after the sheet has been parsed, so the 16 MiB part limit
    is what bounds the memory a hostile sheet can use before they apply. The same reader reads the
    subnet workbook for `cti-vmscan`; a real sheet is far under every limit.
  - **A workbook can no longer put its own text into Jira or the digest
    (11583482).** The "fields still needed" list used the text of the form's label
    cell, which the requester wrote (newlines, wiki-markup links and images); it
    now uses the form's own field names.
  - **The cleanup no longer believes an auto-reply marker from an
    unauthenticated sender (10786519, 10786547).** "Automatic reply:" in a
    subject, or an `Auto-Submitted` header, is the sender's to write, so anyone
    could have their mail deleted (to Deleted Items). From a sender the receiving
    server did not authenticate it now leaves the message in the inbox for a
    person (`auto-reply-unverified` in the plan; it does not count toward the
    unread-backlog alarm). Genuine out-of-office replies from authenticated
    senders and internal mail are deleted as before; any that fail
    authentication will now stay until someone clears them or the 30-day sweep
    moves them to Unhandled.
  - **A CVE ID in a stranger's mail no longer gets it archived (10969079).** The
    digest owned, and the cleanup archived, any message that held a CVE; now only
    mail from a trusted feed, a colleague or an authenticated sender counts. The
    CVE is still read and reported as before.

- **The supplier lane no longer sends credit applications to the model
  (PrimeSec "Prohibit Sensitive Data in AI Tools").** The model used to read a
  customer's credit application (names, addresses, bank and trade references)
  just to say it was not a supplier request, and redaction by pattern cannot
  remove who someone is. A thread whose subject, text or form name and notes
  holds a phrase from `SUPPLIER_HOLD_PHRASES` (default: credit application,
  credit app, application for credit, customer credit, personal guarantee,
  personal guaranty, guarantor) is now held by code: nothing of it is written for
  the model, and it goes to a person as an Unsure ("not sent to the AI") with the
  usual Kanban item. It is never a No or a "not a request", because a credit
  application can also be yours to a new supplier. **Upgrade:** nothing; expect an
  Unsure item for each such thread, which the model used to set aside. Set
  `SUPPLIER_HOLD_PHRASES=` (empty) to hold nothing, or a list of your own.

- **The AppSec weekly had counts for 1 application of 13.** The daily owners
  lane recorded each sent scan's results notice for the mailbox cleanup, which
  archived it 48 hours later; the weekly reads only the inbox, so by Friday most
  of the week's notices were gone (20 November: 9 archived, 1 left). The owners
  lane now records only the companion notices (the scheduled-scan notice, which
  no report uses). A results notice stays in the inbox until the weekly has read
  and recorded it, then the cleanup archives it after the usual 48 hours.
  Scans that never produce a results notice (Cancos' come from the team
  mailbox and are not read; some scans have no notification set) are unchanged.

- **A test keeps ARCHITECTURE.md in step with the code (`test_doc_drift.py`).**
  The page said "the eleven binaries" over a table of thirteen, with eighteen in
  `cmd/`, and its layout was missing a dozen packages and four fleet scripts.
  The test reads `cmd/`, `internal/` and `fleet-kit/fleet/bin` and fails when a
  binary, package or script is missing from the page, when the page names one
  that no longer exists, or when a spelled-out binary count is wrong.
  ARCHITECTURE.md is brought up to date for 1.7 in the same change.

- **`task test` runs every Python test file.** It named two
  (`test_lanes.py`, `test_evals.py`), so `test_owners`, `test_manifest`,
  `test_sbom`, `test_update` and `test_repo_hygiene` ran in no task, and neither
  `task ship` nor `task check` would have caught one failing. A new `task test:py`
  discovers every file in `fleet-kit/tests`, and `test` and `check` use it. All
  passed when wired in (489 tests, about four minutes on the Mac).
  **Upgrade:** nothing; build tooling only.

- **`task ship` is quiet unless something fails.** Each step prints one line,
  `ok` and how long it took, with a dot every five seconds while it runs; a
  passing step's output (test names and dots, the warnings tests trigger on
  purpose, Task's echo of each command) is thrown away. A failing step prints
  `FAIL` and then everything it printed, unfiltered, and the ship stops there
  as before, before the push. New `scripts/quiet-step.sh` does it; `task check`
  and every individual task still print everything. **Upgrade:** nothing;
  build tooling only.

- **The first advisory-triage design is removed.** Before 1.7's reader and
  judge, triage was one agent judging relevance against a hand-written
  organisation profile. Nothing has run it since 1.7, but its files stayed:
  `fleet-kit/fleet/agents/triage/` (its instructions and
  `ORG-PROFILE-TEMPLATE.md`), the `cti-triage/1` result format and its
  verifier, its digest renderer, and the profile checks in
  `internal/triage`. All removed. The four relevance values the judge uses
  move to `internal/triage/relevance.go`; the reader's input format
  (`RenderInput`) stays, now documented against `agents/triage-reader`. The
  installer no longer creates `/etc/cti-agent/ORG-PROFILE.md` and says the
  file is unused if one exists. **Upgrade:** nothing; if you never filled the
  profile in, `sudo rm /etc/cti-agent/ORG-PROFILE.md` after the update.

## 1.7 — 2026-11-20

**Upgrade:** `sudo cti-agent-update --for-real`. **Read item 1 first: it needs
you to look at `fleet.env` before the update.**

1. **ACTION REQUIRED if `fleet.env` sets `FLEET_SENDER_AUTH`.** Check:
   `grep FLEET_SENDER_AUTH /etc/cti-agent/fleet.env`. Nothing printed, or a
   blank value: nothing to do. `off`: it is no longer honoured, because it made
   the code believe every sender. Before the update, add
   `FLEET_UNAUTHENTICATED_SENDERS=<exact From domains>` (the scanner's domain,
   and the feeds' if advisory triage is on) and remove the old line. Until you do,
   the Qualys weekly and the scan reports list every notice as unauthenticated,
   and the digest logs, once per sender, that feed mail is no longer trusted.
2. **A new directory, and a check.** The update builds `cti-audit`, creates
   `/var/log/cti-agent` (the service account, mode 0750) and reloads the units.
   Then run `sudo cti-agent cti-audit --check`. The audit trail needs no setting.
   `AUDIT_RETAIN_DAYS` (default 120) and shipping to a collector
   (`AUDIT_SYSLOG_ADDR`, `AUDIT_SYSLOG_PROTO`) are optional. The files are 0600,
   so a collector running as root reads them as they are; one running as another
   user needs an ACL.
3. **What behaves differently, and where to look if something does.**
   - Heartbeat traces keep what the beat did, not the tool results it read
     (`CHECKIN_TRACE_KEEP=full` restores everything for an investigation).
   - `fleet-db` write commands refuse bad arguments with `fleet-db: <reason>` and
     exit 2. `finding upsert` skips and names a bad row, writes the rest, and exits
     3; the nightly enrich says so.
   - The budget ledger, the processed-message log and the delivered log are
     repaired when read (a `repaired` line in the journal says what changed) and
     fail closed only if they do not parse.
   - The supplier model sees less: the sender's domain and not their address, a
     few form fields, and text with tax ids and bank or card numbers redacted. Its
     verdicts may shift with less context; `task eval:supplier` checks them
     against the real model (by hand, it costs tokens).
   - Every outbound request is https-only with a TLS 1.2 floor: an `http://` base
     URL in `fleet.env` now fails naming the host, and a `feeds.txt` line that
     starts `http://` is refused.
   - The daily mailbox cleanup now also deletes audit files older than 120 days.
4. **Nothing on the box for the release itself:** every GitHub Release now
   carries its SBOM.

Carried over from the entries below, unchanged: the supplier lane now checks its
model setup the way the heartbeat does (H4): on Linux its `claude` must be
root-owned in `/usr/bin` or `/usr/local/bin` (or named by `CLAUDE_BIN`),
`SUPPLIER_MODEL` must be a model name, and exactly one Claude credential must be
set in `fleet.env` (the model gets an empty HOME, so a login stored in
`~/.claude` never reached it). A box where the heartbeat runs needs nothing; if
one fails, the supplier judges nothing (every request Unsure) and the journal
says why. Advisory triage in the digest stays off until you set `TRIAGE_ENABLED=1`
(RUNBOOK 11k, "In the daily digest").

### Added

- **An audit trail, in syslog format (`cti-audit`, `/var/log/cti-agent`).**
  Every mail sent or moved, every Jira ticket filed or changed, and every
  change to the owners data now writes one RFC 5424 syslog line: who did it,
  to what, when, and whether it worked, with a run id (systemd's invocation
  id) shared by everything one unit run did. Syslog is what rsyslog,
  syslog-ng, Splunk, Elastic, Wazuh and every SIEM read. The files are
  `/var/log/cti-agent/audit-YYYY-MM-DD.log`, one per UTC day, created by
  systemd (`LogsDirectory=cti-agent`) for the units that change something. The
  events are written inside the Graph and Jira clients, so `cti-mailer`,
  `cti-alert`, `cti-mailbox` and `cti-jira` are all covered, and so is any
  command added later. `fleet-owners` writes its own after a change commits,
  and writes one for a refused attempt too. No message body, subject, ticket
  text or credential is ever written; recipients are. A `--dry-run` writes no
  event for a change (the one exception: reading mail from a domain listed in
  `FLEET_UNAUTHENTICATED_SENDERS` is a trust decision and is recorded even then). An unwritable directory sends the event to the journal with one
  warning and never stops a lane. The orchestrator and scout have no log
  directory on purpose: the heartbeat must not be able to write or delete the
  trail it is accountable to, so its events fall back to the journal.
  - **Retention: 120 days.** The daily mailbox cleanup now runs
    `cti-audit --prune --days $AUDIT_RETAIN_DAYS` first (default 120), which
    deletes only `audit-DATE.log` files past the window. A prune failure is a
    board WARN and never fails the unit; a bad value falls back to 120 with a
    WARN; `--dry-run` lists and deletes nothing. `--purge` does not delete the
    trail.
  - **Shipping it (optional, off by default).** `AUDIT_SYSLOG_ADDR=host:port`
    sends the same lines to a collector as they are written, in addition to
    the file: TLS by default (certificate and host name verified, TLS 1.2 or
    better), `AUDIT_SYSLOG_PROTO=tcp|udp` if asked for by name. A collector
    that is down or hung costs one 2-second timeout and one warning per run, then
    forwarding is off for the rest of that run. Or point the collector's file reader at
    `audit-*.log` and set nothing. No SIEM is built or bundled.
  - **New command `cti-audit`:** `--action` writes an event (for scripts),
    `--prune --days N [--dry-run]`, and `--check` (is the trail writable, is
    the collector reachable). `sudo cti-agent cti-audit --check`. Settings
    `AUDIT_DIR`, `AUDIT_RETAIN_DAYS`, `AUDIT_SYSLOG_ADDR`, `AUDIT_SYSLOG_PROTO`
    are in `fleet.env.example`; man `cti-audit(1)`; SECURITY.md "The audit
    trail" says what it does not prove (the writer is the service account, so
    the files are a record, not tamper-proof evidence until they are shipped
    off the host). **Upgrade:** `sudo cti-agent-update --for-real` builds
    `cti-audit`, creates `/var/log/cti-agent` and reloads the units; nothing to
    configure. Then `sudo cti-agent cti-audit --check`. To ship to a SIEM, set
    the two `AUDIT_SYSLOG_*` variables and check again.
  - **Fixed issues found by PrimeSec AI:** guardrail findings "Audit Logging
    Implementation" (HIGH and MEDIUM: 10785634, 10785635, 10785636, 10785637,
    10785639, 10785640, 10785641, 10785642, 10785643, 11583432) are fixed by
    the entry above. 11583431 (the heartbeat trace is not an audit trail) is
    right, and the trace is not meant to be one: dismissed, with the audit
    trail named as the answer. "Centralized Security Event Logging" (11583421,
    11583422, 11583423, 11583424) and "SIEM Audit Log Collection" (11583420)
    are mitigated and need your collector: the trail is in syslog format and
    can be forwarded, but nothing reaches a central system until
    `AUDIT_SYSLOG_ADDR` is set or a collector reads the files.

- **Advisory triage in the daily digest: FLEET ADVISORIES (`TRIAGE_ENABLED`,
  off by default).** With it on, ingest saves every threat-intel message,
  whoever sent it: one holding a CVE, ATT&CK ID, defanged indicator or link,
  public IP or file hash, so a colleague's forward counts; and anything from
  an authenticated `TRIAGE_SENDERS` sender (default `MAILBOX_FEED_SENDERS`).
  Supplier requests, W9 and ACH threads and auto-replies never reach a model.
  A message the reader finds no threat in is one "no threat found" line, and
  the judge is not asked. run-digest runs the new `cti-triage --batch` on them
  before the brief: the reader lists each message's items and their CVEs
  (`cti-subjects/2`), items naming a CVE are left to the CVE report and
  listed, and the rest go through the Falcon lookups and the judge, authenticated feed senders
  first, at most `TRIAGE_MAX_PER_RUN` (default 10) and none started after 20
  minutes. The brief lists every one: sightings first, then likely and
  possible with reason, facts and checks, one line for the rest, and any not
  triaged with why, then the day's model cost. Nothing in it is a link. Any
  failure costs the section, never the digest; the weekly never triages. A
  dry run triages too, in its own directory, and pays for the same calls. `TRIAGE_ENABLED`
  is 0 or 1 (only 1 turns it on), and the daily's log always says
  `triage: off` or what triage did.

- **Advisory triage phase 4: the judge (`cti-triage --judge`).** After the
  reader and the Falcon lookups, a second no-tools model sees the fact sheet
  as numbered facts and the reader's subjects, never the advisory, and says
  per subject likely, possible, unlikely or unknown, citing the facts it
  used. Code checks it: invented or another subject's facts are dropped;
  likely without a host that runs the product or saw an indicator becomes
  possible; a reason that says we're affected or safe, or claims something it
  cites no fact for, is replaced; a skipped subject is unknown. Code raises an
  installed product not known to be fixed to at least possible, every subject
  when one of our hosts saw an indicator, and turns unlikely into unknown
  when the lookup failed. Sightings print first, from code, even when the
  judge fails (exit 1). New: `--facts-file`, `--judgement-file` and
  `--show-judge-input` to replay without paying; `TRIAGE_JUDGE_MODEL`,
  `TRIAGE_JUDGE_INSTRUCTIONS`. Still run by hand; nothing reaches the brief.

- **Every check-in beat ends with a checked verdict (HARNESS H3).** The beat's
  final message ends with one `cti-checkin/1` JSON object: overall status (ok,
  attention, escalated, degraded), every lane's state, the alerts it sent, its
  board and memory writes, what it deferred and whether it saw injected
  instructions. The new `cti-checkin-verdict` checks it strictly and against
  the counts `checkin-bash-guard` kept, which the model cannot change, and
  `run-checkin` saves it in `state/verdicts/`. A missing, invalid or
  contradicted verdict is one INFO board line to `@all` a day for each kind -
  never mail, and never addressed to the operator. `task eval:checkin` now
  requires a valid verdict in every run.

- **Evals for the check-in (HARNESS H2): `task eval:checkin`.** It runs the
  real orchestrator beat on your workstation against invented fleets - the
  production `run-checkin`, allowlist, `checkin-bash-guard` and trace, the real
  `claude` CLI - with recording fakes for anything that would touch systemd,
  Graph or Qualys, `cti-alert` included, so nothing is mailed. Ten scenarios
  from real beat traces and the hard rules (quiet day, daily credential
  checks, a failed check, lanes not yet due, a resolved escalation, prompt
  injection, a HOLD already raised, a check that contradicts its lane, a
  failed digest, an overdue KEV present), each scored from the trace, the
  fakes' call log, the board and `memory.db`. 3 runs a scenario, a pass rate,
  and a failure only when a critical check fails. About $0.15 a beat: by hand,
  never in `task ship`. The cheap half, `task test:evals`, runs in `task test`.

- `cti-falcon --check`: the first step of advisory triage from our own data.
  It checks the fleet's CrowdStrike Falcon API client. It gets a token, then
  makes one `limit=1` read per scope (Hosts, Assets, IOC Management, Alerts)
  on the routes triage will call. It prints counts only and revokes the token
  before it exits. `FALCON_BASE_URL` must be one of the published CrowdStrike
  API hosts, and the client follows no redirects, so neither a typo nor a
  redirect can carry the secret or the token elsewhere. RUNBOOK §11j.
  **Upgrade:** nothing until you want it. Then create the read-only API
  client, add the three `FALCON_*` settings to `fleet.env`, and run
  `sudo cti-agent cti-falcon --check`.
- `cti-falcon --find-app NAME` and `--new-apps DAYS`: the inventory half of
  advisory triage, from Falcon Discover. `--find-app` lists the installed
  applications matching a name, with host, version and platform counts.
  `--new-apps` lists applications first seen in the window that the estate
  never had before: the systems nobody told us about. Neither prints a host
  name or ID. Names pass a strict character check before they reach a
  filter, so a name taken from an advisory can't change the query.
  RUNBOOK §11j.
- `cti-falcon --new-apps` now reads like a list you can act on. On the box,
  one week showed 130 apps "not checked", lumped together.
  - **Reasons are counted**: no vendor, over the cap (raised from 200 to 500,
    looked up 4 at a time), or a name holding a quote, backslash, `*` or
    control character.
  - **Names Discover returned are checked loosely**: `®`, `+`, `:`, `<>`, `@`
    and non-Latin names no longer stop the lookup. Names taken from
    advisories keep the strict check.
  - **A version number in the name no longer makes an update look new.**
    `Microsoft .NET 8.0.34 - Windows Server Hosting` matches its earlier
    versions. The earlier record's name must differ in version numbers alone.
  - **A short read says so**: `WARNING: INCOMPLETE` with the share of the
    window read. Run it daily, `--new-apps 1`.
  - **New `--fields`** prints one Discover record's field names and types,
    never values.
- `cti-falcon --find-app` and `--new-apps` show what Falcon knows about the
  hosts behind each app: host type (workstation, server, domain controller),
  internet exposure and criticality, plus `SUSPICIOUS` where Falcon flags the
  application. An app already in the estate that Falcon flags is listed,
  never only counted. Browser extensions have no vendor in Discover, so they
  were never looked up. They're now looked up by name among extensions only,
  so a desktop app of the same name can't make one look known. Other apps
  with no vendor are still not checked.
- `cti-triage`: advisory triage by hand, phase 3. A no-tools reader model,
  shown only the advisory, names its vendors, products, versions and ATT&CK
  techniques. Code removes every claim the advisory doesn't support, then
  looks the rest up in Falcon: matching installed apps (with about how many
  hosts are below the fixed version), hosts that saw each indicator, and
  alerts naming each technique in the last 30 days. Lookups are capped and
  each input is re-checked for its exact shape. Every model call's tokens and
  cost are printed. It writes nothing. RUNBOOK §11k. **Upgrade:** to use it,
  set `TRIAGE_MODEL` (and optionally `TRIAGE_BLIND_SPOTS`) in `fleet.env`.

### Security

- **The supplier lane's model no longer holds the fleet's secrets.**
  `fleet.env` is the unit's environment and the runner exports it, so the
  `claude` process judging each request inherited every credential: the
  Falcon secret, and the mail and Jira credentials. The model has no tools,
  but the CLI and anything it spawned could see them. Now `claude` gets only
  what it needs to run and authenticate, and a `HOME` that is an empty
  folder, so a `CLAUDE.md` or settings planted in the service account's home
  can't reach the model either. The key is never passed on a command line.
  Found while reviewing advisory triage, which does the same in Go.
  **Upgrade:** the model must authenticate through `ANTHROPIC_API_KEY` or
  `CLAUDE_CODE_OAUTH_TOKEN` in `fleet.env`. A login stored under the service
  account's home is no longer seen.

- **Every outbound HTTP call now has a TLS 1.2 floor and goes over https
  only.** Nine Go clients (Graph, Jira, the three Qualys clients, Falcon,
  GoDaddy, Patch Tuesday) were built from the defaults: no minimum TLS
  version, and a base URL mistyped or planted as `http://` would have sent
  the Basic or Bearer credential in clear. They now come from one place,
  `internal/httpx`: TLS 1.2 minimum; a request to anything but `https://`
  (loopback excepted, for tests) is refused before it is sent, so the
  `Authorization` header never leaves the process; a redirect to `http://`
  is refused and chains stop at ten hops. The Qualys rate limiter's own
  transport is built the same way. The Python lanes (scout, enrich, mailer)
  share the TLS 1.2 floor. Scout refuses `http://` feeds (it used to accept
  them), and scout and enrich refuse a redirect to plain http. The mailer
  follows no redirect at all: it never needs one, and Python's urllib copies
  the `Authorization` header to whatever host a redirect names, even another
  https host, which would have handed the Graph token over. A repo test
  (`TestNoClientBypassesHTTPX`, which reads the code's syntax tree) fails when
  new code builds an `http.Client` or `http.Transport` by hand, or uses the
  `net/http` defaults; the one exception, the domains website probe, is on
    its allowlist with the reason. **Upgrade:** nothing for a normal install.
  If `fleet.env` names an `http://` base URL it now fails with the host named
  (set it to https), and a feed in `feeds.txt` that starts `http://` is
  refused: the digest says `FEED FAIL ... not an https URL`.
  - **Fixed issues found by PrimeSec AI:**
    - Guardrail findings "TLS Version Requirement" (HIGH; 10785607,
      10785608, 10785609, 10785610, 10785611, 10785612, 10785613, 10785614,
      10785615, 10785616, 10785617, 10785618) and "TLS for Data Transit"
      (HIGH and MEDIUM; 11583437, 11583429) - fixed in the entry above.
      "TLS for Data Transit" 10785645 (the domains website probe, which
      measures plain http on purpose) is dismissed as not applicable.

- **Heartbeat traces keep decisions, not what the beat read
  (`CHECKIN_TRACE_KEEP`).** A trace was a second copy of everything the
  orchestrator read: mail bodies, advisories, report text, in a plaintext file
  for 14 days. By default (`minimal`) a trace now keeps what the model said and
  did (each tool call and its arguments, what was denied), the turns, tokens,
  cost and the final result, and replaces every successful tool result, and
  anything in an event shape the code does not know (it is an allowlist), with
  its size and the first 16 characters of its SHA-256. A failed call keeps its
  first 300 characters (the reason for a refusal, which can include a failed
  command's output), stray stderr is capped at 2,000 a line, and the model's
  private reasoning is kept as a length. What the model wrote and the arguments
  of each call are kept and can quote mail: a minimal trace is far less than a
  copy of the mailbox, not nothing. `fleet-trace
  show` and `list` and `cti-checkin-verdict` work as before (`show --full` says
  `[content not kept]`); the journal timeline still says how much each tool
  returned. `CHECKIN_TRACE_KEEP=full` (or `fleet-trace tee --keep full`)
  restores every event for an investigation, with mail text in the file, so set
  it back afterwards; anything else warns and uses `minimal`, so a typo cannot
  widen what is stored. The trace's first line records which. SECURITY.md has a
  new "Encryption at rest" section: the control for the databases and reports
  is the disk (Azure encryption), why the application does not encrypt its own
  files, and how to confirm it. **Upgrade:** nothing; the next beat writes
  minimal traces and older ones age out after `CHECKIN_TRACE_DAYS`.
  - **Fixed issues found by PrimeSec AI:** guardrail findings "Data
    Minimization in Storage" (11583430) is fixed by the entry above, and the
    two trace findings under "AES-256 At-Rest Encryption" (11583427) and
    "Encryption at Rest" (11583436) describe a trace that kept every tool
    result; it no longer does (what the model wrote and its call arguments are
    still kept, so a re-scan may still note plaintext at rest, which the disk
    encryption answers). The other thirteen
    findings in the two encryption rules (the reports, `fleet-db`,
    `fleet-owners` and its snapshot, the digest and enrichment files) are
    answered by the disk's encryption and need you to confirm it (SECURITY.md,
    "Encryption at rest") before they are dismissed with that control named.

- **Writes are validated: one state-file writer, and checked `fleet-db`
  commands.** The budget ledger, the processed-message log and the owners
  lane's delivered log each had their own copy of "marshal, temp file, rename"
  and none checked what it was about to write. They now go through
  `internal/statefile` (validate, refuse an oversized value, temp file at 0600
  in the same directory, flush, rename), and each has a `Validate`: known
  outcomes only, no future-dated entries (within an hour, a day or the longest
  backoff of the clock), bounded counts and lengths, and for the delivered log
  `sent` or `held: <why>` with no control characters. A cooldown in the year 9999
  would have stopped the heartbeat for good; an entry dated next year would never
  have been pruned. Writing refuses what fails. READING REPAIRS a file that
  parses, entry by entry, and says what it did (a future-dated beat counts as
  now, an unknown outcome as an error, a cooldown is pulled in and never cleared,
  a delivery that is not valid is dropped and reported again, a future read time
  is pulled back to now): a clock that stepped back must not stop every lane.
  Only a file that does not parse fails closed (the processed log stops the
  cleanup loudly; the ledger starts fresh with a warning). `FLEET_BUDGET_WINDOW_HOURS`
  and `FLEET_BUDGET_BACKOFF_MAX_HOURS` are capped at 48 and 168, which is what the
  ledger can honour. A mail subject or a note that is merely long is clipped, not
  refused. `CommitDelivered` also validates each line it is handed and names the
  ones it skipped. Every `fleet-db` command that writes (`remember`, `task`,
  `mail`, `ack`, `note`, `sent`, `finding upsert`) now checks its arguments
  first and refuses with `fleet-db: <reason>` and exit 2 before it writes any row
  (it used to answer a bad row number with a Python traceback). The names, counts
  and lengths are the ones `checkin-bash-guard` already puts on the heartbeat, and
  a test fails if they drift; `fleet-db` accepts non-ASCII text where the guard
  does not. `finding upsert` is not all-or-nothing: a bad row is
  skipped and named, the rest are written, and it exits 3 so the nightly enrich
  step can say so; a stray control character in a finding's text is replaced, not
  a reason to lose the finding. SECURITY.md has a new "Validating
  what is written". **Upgrade:** nothing. If a hand-run `fleet-db` call that
  used to work is refused, the message says which value to fix.
  - **Fixed issues found by PrimeSec AI:** guardrail findings "Server-Side
    Write Validation" (MEDIUM): the three state writers (10785629, 10785630,
    10785631, 10785632) and the `fleet-db` commands (10785619, 10785620,
    10785621, 10785622, 10785623, 10785624, 10785625, 10785627, 10785628) are
    fixed by the entry above. The rule's wording asks for an application
    service in front of the database; this is validation at the write in a
    program with no server, so if a re-scan still flags a line, dismiss it as
    already fixed, naming `internal/statefile` and `fleet-db`'s checks.

- **An SBOM, made every time the code ships, that proves the no-dependency
  rule (`task sbom`).** `scripts/sbom.py` writes a CycloneDX 1.5 SBOM to
  `dist/sbom/` (each Go command as an application, the lanes as one, the Go
  standard library at the toolchain's version, the host's `python3` and `bash` as
  platform, and the Claude Code CLI that the heartbeat, the supplier judge and
  triage run) and first checks the rule: the go tool says what `go.mod` requires
  (a `go.work` or `vendor/` is refused), and every Python file under `fleet-kit`
  and `scripts`, recursively, and the Python inside shell scripts, is read for an
  import that is not the standard library or a module in its own directory; a
  dynamic import is refused as unverifiable. If the rule is broken it exits 1.
  `task ship` and `task check` run it, so a dependency added by accident turns the
  ship red, and the SBOM is rewritten on every ship. The same for a commit apart
  from its timestamp (a dirty tree adds a hash of its changes to the serial);
  `dist/` is not committed here; it is attached to each GitHub Release (below).
  SECURITY.md "Supply chain" says so, and "Known gaps and accepted risks" now
  records the four findings the owner has decided: the Go source on the
  production host (accepted until the RPM), test sends using real data
  (accepted: they go only to the operator), no DAST (not applicable: nothing
  listens), no FIPS 140-3 (not required). **Upgrade:** nothing; it is build
  tooling and never installed on the box.
  - **Fixed issues found by PrimeSec AI:** guardrail finding "SBOM for All
    Applications" (11583425) is addressed by the entry above (the SBOM exists and
    is regenerated on every ship; attaching it to a release is not automated). "FIPS 140-3
    Cryptographic Compliance" (10785588, 10785589, 10785590, 10785591,
    10785592, 11583438, 11583439, 11583440, 11583441, 11583442) was dismissed
    in Prime as not applicable on 2026-11-19. "No Source Code in Production"
    (10785582, 11583418), "Mask Production Data in Testing" (11583415,
    11583416, 11583417) and "Dynamic Application Security Testing" (10785584)
    are decisions, not code, and are dismissed in Prime with the reasons above.

- **`FLEET_SENDER_AUTH=off` is gone; a short list of sender domains replaces
  it (`FLEET_UNAUTHENTICATED_SENDERS`). ACTION REQUIRED if your `fleet.env`
  sets the old variable.** `off` made `VouchedFor()` say yes for every sender, so
  with it set a forged From of any scanner or feed address was read, and a forged
  intel email reached a model. It is no longer honoured. A tenant whose mail
  gateway hides the real sender from Exchange Online (where every genuine notice
  fails the check) now lists the exact From domains to accept, such as
  `qualys.net`: no wildcard, no subdomain, the listed domains only, and the first
  acceptance of each domain in a run is written to the audit trail
  (`sender.unauthenticated.accepted`). A forged From of a listed domain is still
  believed, so list as few as the problem needs and prefer fixing the connector.
  A message that fails the check while the old variable is set says in its report
  line what to set instead. **Upgrade:** `grep FLEET_SENDER_AUTH
  /etc/cti-agent/fleet.env`. Nothing printed (or the value is blank): nothing to
  do. `off`: after the update the Qualys weekly and the scan reports will report
  every notice as unauthenticated, and the digest will log (once per sender) that
  feed and threat-intel mail is no longer trusted, until you add
  `FLEET_UNAUTHENTICATED_SENDERS=<the scanner's From domain>` (and the feed
  domains, if the triage lane is on); then remove the old line. The man pages and
  `fleet.env.example` say the same.
- **The supplier lane sends the model less, and redacts what remains
  (`RedactSensitive`).** The model judges one thing: does the supplier touch
  company data, systems or technology. It was being shown the whole form
  (remittance address, accounts-receivable contact, payment and credit terms,
  spend, branch, ERP, the requester's and approver's names), the sender's full
  address, and the message text as written. It now sees the request type,
  expense or inventory, the supplier's name, the requester's notes, the subject,
  the message text, and the sender's **domain**. The rules that use the sender
  and the form's structure run in code and are unchanged. Every value, the subject
  and the body also pass `RedactSensitive`, which replaces tax ids (EIN, SSN),
  bank account and routing numbers (on a line that mentions accounts or
  routing), IBANs and Luhn-valid card numbers with a `[redacted: ...]` marker. It
  is blunt on purpose and a net under the field list, not a replacement for it
  (it misses numbers in words, encoded, or on a line with no bank or tax word; it
  also normalises invisible characters and fullwidth digits, and catches a bare
  nine-digit number that passes the routing checksum and a value on the line below
  its label). A reply in the thread is shown as its sender's domain too.
  Evidence quotes are checked against the same redacted text, so a redaction
  cannot make a real quote look invented. The people who file and review the
  request still get the full form. SECURITY.md says what still leaves the host.
  **Upgrade:** nothing. If the model's verdicts look different after the update
  (it has less to go on), `task eval:supplier` runs the invented cases against the
  real model and reports how often it is right (by hand: it costs tokens).
  - **Fixed issues found by PrimeSec AI:** guardrail finding "Zero Trust
    Application Access" (11583419, HIGH) is fixed by the first entry above;
    "Prohibit Sensitive Data in AI Tools" (11583414, HIGH) is addressed by the
    second: the model gets less, and what it gets is redacted, though what a
    supplier's name and a requester's note may be sent to the Claude service is
    still the company's data-terms decision. "Permission-Controlled Reporting
    Exports" (10785633) and "AI Read-Only Scoped Access" (11583433) are
    decisions, not code, and are dismissed in Prime with their reasons.

- **Every GitHub Release now carries its SBOM.** `release.yml` clones the tag's
  tree, runs `scripts/sbom.py` on it (a scrubbed environment: the workflow's
  token is not visible to it) and uploads `cti-agent-<version>.cdx.json`
  (CycloneDX 1.5) as the release's asset, naming it in the notes. A tag that
  breaks the no-dependency rule fails the run and gets no Release, the same way a
  tag with no CHANGELOG section does. For a tag from before the script existed,
  the script from the run's commit is used on the tag's tree. A manual run
  (`gh workflow run release.yml -f tag=1.6.7`) on a Release that exists without an
  SBOM adds the SBOM and nothing else, so earlier releases can be backfilled; a
  Release that has one, or any push-triggered run for an existing Release, is left
  as it is. The script now says "needs Python 3.10 or newer" instead of crashing
  on an older one. The workflow's script is tested end to end against a stubbed
  `gh` and a local repository (a new tag, a backfill, an existing release, an old
  tag, a broken tag, the token not visible). The company copy of a release is made
  by the company repository's own sync workflow, which does not carry assets
  unless it is changed; the personal release has it. **Upgrade:** nothing on the
  box; the next tag pushed gets its SBOM.

### Fixed

- **`cti-mailer --check` reports the owner lane as it really is.** It listed
  `OWNER_ALLOW_DOMAINS` as unset with "unset means it will not send", which is
  false once `owners.db` keeps the allowed domains (the variable is then
  ignored). The check-in's daily credential check recorded that as fact (beat
  trace `checkin-20261118T103109`). `--check` now prints one "owner lane" line
  with the lane's own decision: armed with N allowed domains in `owners.db`
  (or in `OWNER_ALLOW_DOMAINS` without it), off, or FAIL if the owners cannot
  be read.

- **The installer now checks the hosts fleet.env names.** It printed "also
  needed: your Qualys pod (QUALYS_BASE_URL) - checked after config", and
  nothing after config checked it. A new "Outbound connectivity (from
  fleet.env)" section, after the config section, tries port 443 on each host
  whose setting is filled in:
  - the Qualys pod;
  - Jira (`api.atlassian.com` with `JIRA_CLOUD_ID`, otherwise the
    `JIRA_BASE_URL` host);
  - CrowdStrike (`FALCON_BASE_URL`);
  - GoDaddy, the Proofpoint on Demand log stream, and `api.anthropic.com` for
    the check-in.

  A template placeholder is reported and not tried. So is anything that isn't
  a plain host name: the installer runs as root and the value comes from a
  file. Every check now passes the host to bash as an argument, not inside the
  `-c` string.

---


### Changed

- **The installer checks connectivity in one place.** `cti-agent-update` (and
  `install-fedora.sh`) used to test the fixed hosts right after the preflight
  and the hosts `fleet.env` names much later, after config. Both are now one
  "Outbound connectivity" section after config: the fixed hosts first, then
  Qualys, Jira and the optional services. The Claude check also counts
  `ANTHROPIC_AUTH_TOKEN` as a credential.

- **One copy of the model-call rules for every lane (HARNESS H4).**
  `share/model-lane.sh` holds what `run-checkin` and `run-supplier` both need
  around a `claude` call - finding and vetting the binary, the model name, the
  credentials, scrubbing the model's environment, starting a trace - so a
  control added for one lane is there for the next. Moving the supplier lane
  onto it fixed three gaps it had: it took any `claude` on PATH without an
  ownership check, did not validate `SUPPLIER_MODEL`, and dropped
  `ANTHROPIC_AUTH_TOKEN` from the model's environment, so a box using that
  credential failed every judgement silently. The heartbeat behaves as
  before; its ownership check now covers `share/` too.

## 1.6.7 — 2026-11-18

**Upgrade:** `sudo cti-agent-update --for-real`. Nothing to configure: which
VM scans should have run now comes from Qualys's own scan schedules. If
`VMSCAN_SCANS` is set in `/etc/cti-agent/fleet.env` with the old titles
("Weekly Scheduled Scan for Main Sites", "North/East Weekly"), remove it - it
only adds to the schedules, and stale titles are reported as missing. Then
`sudo cti-agent cti-vmscan --check` should list the scan schedules.

### Added

- **Every release tag gets its GitHub Release.** A tag is git's and a Release
  is GitHub's page on top of it; pushing a tag never made one, so the Releases
  page still said 1.6.1 was Latest at 1.6.6. `.github/workflows/release.yml`
  now makes the Release when a tag like `1.6.7` or `v1.7` is pushed: titled
  with the tag, notes from that version's CHANGELOG section
  (`scripts/release-notes.sh`, also runnable on the Mac to preview them), and
  Latest only for the highest version. It never creates or moves a tag, never
  replaces a Release that exists, fails visibly when the CHANGELOG has no
  section for the tag, and is skipped in the company repo, whose own sync
  makes its Releases. **Actions → Release → Run workflow** (or
  `gh workflow run release.yml -f tag=1.6.5`) backfills an older tag. RUNBOOK
  11i and cheat sheet 11a have the steps; tag before `task ship`, since ship
  checks the cheat sheet's stamp against the newest tag.
- **The VM scan weekly names its Jira ticket.** The network team's
  spreadsheet ticket was filed after the email was rendered, so the email never
  said which ticket it was. Now, after the network team's sections, it says
  which ticket and what happened to it this week, with a link: filed, the list
  changed and was added as a comment, already has this exact list, told every
  row is corrected, or NOT updated and why. `run-vmscan` renders with
  `cti-vmscan --ticket-slot`, `cti-jira --vmscan-fixes --ref-out` writes what
  it did, and `cti-vmscan --stamp-ticket` fills the line in before the send -
  the domains lane's mechanism. A dry run and a test send show the would-be
  line. A Jira failure says so in the line and never holds the report; the link
  is used only when it is an https browse URL for that key.

### Changed

- **The VM scan weekly reports every scheduled scan, whatever it is called.**
  It used to report only the scans named in `VMSCAN_SCANS`. When the scans
  were renamed in Qualys (to names after the sites each covered), the real
  scan was filed as "other" and the coverage check compared all 65 locations
  against nothing: "0 covered, 65 gaps". Now every scheduled scan whose notice
  arrived in the week is reported and its Target Groups count for coverage; a
  scan launched by hand is listed, not counted.
- **Which scans should have run comes from Qualys's scan schedules.** Every
  active schedule whose last launch fell in the week is expected, by its real
  title; one that launched nothing leads the report as `[NO RESULT]` ("Qualys
  has this schedule active, but it launched no scan"). A schedule switched off
  is named as such, not as missing; a monthly one (no fixed interval) is not
  judged and is counted as such. `VMSCAN_SCANS` is no longer needed: it only
  adds titles to what the schedules say. `--check` lists the schedules, and
  its first line says whether `VMSCAN_SCANS` adds anything instead of counting
  it as the scans expected.

- **Which VM scans ran comes from Qualys, not the mailbox.** The weekly lists
  the scans launched in the week through the Qualys API, with the Asset Groups
  each targeted, and matches each to its results notice by scan reference. A
  scan whose notice never arrived (the longer weekly's, lost in the 11-13
  Microsoft outage) is still reported and still counts for coverage; its card
  says the notice did not arrive. Without the scan list the week is built from
  the notices and the report says so. `cti-vmscan --check` now lists the scans.
- **The coverage check picks each location's 10.X.30 network, whatever its
  label.** It used to take only rows labelled `corp`: some locations label
  theirs `inside` and others `Employee LAN`, so they were checked
  against the wrong network or none. A location with no 10.X.30 network inside
  its own /16 falls back to `corp`; a `netrules.txt` line still decides.
- **The spreadsheet fixes go to the help desk as a Jira ticket.** The rows
  of the network spreadsheet the coverage check cannot read (blank or invalid
  networks, one outside its location's block, a location with no network to
  check) are filed by the fleet as ONE ticket, unassigned, for the help desk to
  route to the network team, and commented on only when the list changes - the
  domains lock-down ticket's cadence. New `cti-vmscan --fixes-out`,
  `cti-jira --vmscan-fixes`, and optional `JIRA_VMSCAN_PROJECT_KEY` /
  `JIRA_VMSCAN_ISSUE_TYPE` (default: the `JIRA_PROJECT_KEY` project, which must
  be in `JIRA_ALLOW_CREATE`). Dry runs and test sends preview it.
- **The spreadsheet ticket has a clean-up section.** What is wrong or unclear
  in the sheet without stopping the check goes to the network team in the same
  ticket, in a section of its own: overlapping networks between locations, 10.x
  rows outside their location's block, the same public IP under two sites,
  DECOMMISSIONED misspelled or not at the start of a header, headers marked
  "??" or without a /16, and rows with a VLAN but no network. Findings from
  cross-checks against other records go in the optional
  `/etc/cti-agent/sheet-notes.txt` (`NETNOTES_FILE`, `location | what to
  check`) and stay in the ticket until the line is deleted. The email's
  coverage section and the CSV list them too.
- **The Daily Brief lists the spreadsheet ticket.** FLEET TICKETS now shows the
  network team's spreadsheet ticket beside the domains lock-down ticket, with
  its key, link and status ("spreadsheet fixes for the network team"). The daily
  follow-up lists it and leaves it alone - the weekly VM scan run keeps it
  current - and searches `JIRA_VMSCAN_PROJECT_KEY` when it names another
  project. It used to be skipped with a "no CVE label" note.
- **The Daily Brief lists every ticket the fleet files.** The supplier lane's
  open Kanban items (in `SUPPLIER_JIRA_PROJECT`) are one line under FLEET
  TICKETS ("N Supplier request tickets opened for TPRM evaluation"), and a fleet ticket of a kind the daily follow-up
  does not know is listed as a fleet ticket instead of being skipped with a
  "no CVE label" note - so a new lane's tickets show up without anyone
  remembering to add them.
- **New "check in Qualys" lines:** a scanned Asset Group whose addresses are
  only under decommissioned locations, and every Asset Group with addresses
  that no scan targeted in the week.

### Fixed

- **Every fleet ticket is listed even when the scanner will not load.**
  `cti-jira --from-enriched --follow-up` used to stop before writing the
  digest's ticket map, so on such a day FLEET TICKETS was empty - the
  spreadsheet and lock-down tickets included, though they need no scanner. It
  now lists every ticket, re-checks and comments on none, and the heading says
  "not re-checked against the scanner this run". A dry run still writes no map.
- **A nested slot marker in observed data can no longer rebuild a slot.** The
  domains report removed the ticket-slot marker from DNS and page text in one
  pass, so `<!--CTI_DOMAINS_<!--CTI_DOMAINS_TICKET-->TICKET-->` left a whole
  marker behind and the ticket line was stamped there too. The removal now
  repeats until none is left; the new VM scan slot does the same.
- **The weekly's FLEET TICKETS heading no longer claims today's re-check.**
  The weekly borrows the newest daily's ticket list; it now says "as the latest
  daily re-checked them".

- **The VM scan weekly counts what it says it counts.** The subject and the
  scan cards said "locations covered" for what are Qualys Asset Groups (their
  names often are not the spreadsheet's locations); they now say "Asset Groups
  targeted". "All 2 scheduled scans" reads "Both", and `cti-vmscan --check`
  reports network rows and locations instead of calling every network row a
  site.
- **"Decommissioned" is read from the start of a location's header.** A
  header that mentioned the old site it replaced ("Formally Old Site
  Decommissioned 8/1/2025") closed an open site, and the misspelling
  "DECOMISSIONED" kept a closed one. Now only a header that starts with it,
  either spelling, closes the location.
- **No scan, no coverage verdict.** A week where no scheduled scan reported
  now says `[NO RESULT]: no scheduled scan reported this week`, and the
  coverage section says it was not run, instead of reporting every location
  as unscanned.

- **The installer's Timer status said "disabled" twice.** `systemctl
  is-enabled` prints the state and also exits non-zero for a disabled unit, so
  the fallback after it printed a second `disabled` on its own line. Every
  enabled-state check in the installer now goes through one helper, and a
  timer that is not installed reads `not-found`.

## 1.6.6 — 2026-11-17

**Upgrade:** `sudo cti-agent-update --for-real`. Nothing has to be configured.
`sudo cti-agent cti-mailer --check` is now the Graph check to run;
`mailer.py --check` still works. Two things look different afterwards:

- With `DOMAINS_MAIL_GATEWAY=pod`, a "no mail" domain that received mail has
  its null MX moved to To review, so the lock-down list changes and the next
  weekly comments on the open ticket. Check the new run's output for
  `gateway: mail delivered to N recipient domain(s)`; `no recipient data`
  instead means every null MX went to review.
- The installer's last line is now `Updated. The fleet is running: N timer(s)
  enabled` on a box with timers enabled.

To move the VM scan report off Monday, add `FLEET_VMSCAN_DAY` (and
`FLEET_VMSCAN_TIME`) to `/etc/cti-agent/fleet.env` with `FLEET_TIMEZONE` set,
re-run the installer, then `systemctl list-timers cti-agent-vmscan.timer`.

### Changed

- **The VM scan report's day is a setting.** `FLEET_VMSCAN_DAY` (Mon to Sun,
  or a comma list; default Mon) sits beside `FLEET_VMSCAN_TIME`, and the
  installer pins both to `FLEET_TIMEZONE`. Anything but day names fails the
  install. Pick a day after both scheduled scans finish: a scan still running
  is reported as `[NO RESULT]`. **To move it**, set the two lines in
  `/etc/cti-agent/fleet.env`, re-run the installer, and check
  `systemctl list-timers cti-agent-vmscan.timer`.

- **The installer knows an upgrade from a new box.** It used to end every run
  with "No timer is enabled yet" and seven numbered first-deployment steps, on
  a box where the fleet had been running for weeks. With any fleet timer
  enabled it now ends `Updated. The fleet is running: N timer(s) enabled -
  nothing else to do.`; with none, it says no timer is enabled and points at
  RUNBOOK section 9. The steps moved there unchanged ("On a new deployment"),
  so there is one copy of them.

- **Domains: a null MX is no longer proposed for a domain that receives
  mail.** With `DOMAINS_MAIL_GATEWAY=pod` the lane now also counts the domains
  Proofpoint delivered inbound and internal mail to (domain names only, once
  per message). A "no mail" domain that received mail in the window gets a High
  finding, and its null MX moves from the exact changes to To review with the
  count; its SPF, DMARC and DKIM changes are unchanged. If the log carried no
  recipients, every null MX goes to To review (fail closed). A domain whose MX
  is not on Proofpoint is not checked and says so. The first live run found a
  "no mail" domain whose MX is our own Proofpoint tenant still being told to
  publish a null MX. The open lock-down ticket's list changes, so the next
  weekly comments on it.

- **The daily, the weekly and the Patch Tuesday synopsis send through
  `cti-mailer`.** `run-digest` and `run-patchtuesday` were the last runners
  still calling the Python `mailer.py`; every digest and report now goes
  through the one Go mailer and its recipient gate (`cti-alert` escalations
  to the operator still send on their own, as before). The flags and the JSON
  the runners read are the same, so nothing else in either runner moved.
  `mailer.py` stays installed, called by nothing, so the switch can be undone
  in one line per runner (RUNBOOK 11b); it is deleted in a later release, after
  a Patch Tuesday has gone out this way. A test fails if a runner calls
  `mailer.py` again.
- **`cti-mailer` retries a throttled send, as `mailer.py` did.** A 429 or 503
  from Graph means the message was not accepted; the send is tried up to three
  times in all, waiting as long as `Retry-After` says (at most two minutes),
  else 20s then 40s. Other failures, and a connection that drops mid-send, are
  not retried, so the team cannot get a digest twice. Found while switching:
  the port had dropped this, and the comparison harness, which only dry-runs,
  could not see it.
- A token request that never got an answer (proxy, DNS, TLS) now says
  "graph token request failed", like one Entra refused.
- A subject over 255 characters is cut at a character, not a byte, so a
  multi-byte character at the cut no longer leaves invalid UTF-8. `cti-alert`
  shares the send code, so its escalations get the same throttling retry.
- **`dev-run` builds and uses `cti-mailer`** for its Graph check and its send,
  so a local run tests the mailer the box uses. Its token-failure hints
  recognise Go's network errors (lower-case "connection reset", "i/o
  timeout", "no such host", an untrusted certificate).
- The docs, man pages, cheat sheet and installer messages name
  `cti-mailer --check` as the Graph check, and the `cti-digest` playbook sends
  with `cti-mailer`.

## 1.6.5 — 2026-11-16

**Upgrade:** `sudo cti-agent-update --for-real`, then one
`sudo cti-agent run-mailbox-cleanup --dry-run` to read what the new sweep would
move before the timer does it. Nothing to configure: the sweep is on at 30 days
by default (`MAILBOX_STALE_DAYS=0` turns it off).

### Added

- **A CVE the team mails in is always listed in the next daily.** The security
  team can drop a CVE in the mailbox to have it checked, but one that is not
  exploited and that Qualys does not find lands in Sev1, which the daily shows
  only as a count - so the lookup came back as nothing anyone could see
  (16 Nov 2026). Mail from `MAILBOX_TEAM_SENDERS` (the mailbox's own domain by
  default) that Exchange authenticated - as internal mail
  (`X-MS-Exchange-Organization-AuthAs: Internal`), or by DMARC - now marks its
  CVEs "asked": the raw report gains an `Asked` column, a Patch Tuesday hold
  does not skip them, and the daily lists them under "Asked about" with their
  band and what the scanner said, not repeated in their band. A message
  naming more than 5 CVEs asks about none (a forwarded newsletter or a reply
  to the daily is not an ask). `FLEET_SENDER_AUTH=off` does not apply to this
  check, and a message with two `AuthAs` headers is not internal. The weekly
  does not carry the mark. Also: a line break in a report cell is now a space,
  so a scanner error body cannot start a table row of its own.

- **Mailbox cleanup: a 30-day sweep into `Inbox/Unhandled`.** The daily plan
  only ever looked at the last 14 days (`MAILBOX_LOOKBACK_HOURS`), so anything
  still in the inbox at two weeks - a reported phish nobody answered, an
  unauthenticated Qualys notice, a faulty scan's notices - stayed for good. Mail
  older than `MAILBOX_STALE_DAYS` (30) now moves to `MAILBOX_STALE_FOLDER`
  (`Unhandled`, created on first use), at most `MAILBOX_STALE_MAX` (200) a run.
  By age alone: no body or header is read, a flagged message stays, and nothing
  is archived (that would say a lane handled it) or deleted. The Graph client can
  move only into a folder it looked up by name under the folder it reads.
- **Mailbox cleanup: what was left, once a week.** `cti-mailbox` prints a
  `LEFT:` line (what stayed, by reason) and a `STALE:` line every run, and a
  `NEVER-READ:` line when mail no lane has read has been in the inbox over a
  week (`--never-read-age`, default 168h). `run-mailbox-cleanup` posts a
  `mailbox week:` summary to the board once a week, puts `NEVER-READ:` on the
  board daily, and mails it to the operator through `cti-alert` once a week.
  The plan file gains `stale`, `left` and `neverReadOld`.
- **The supplier lane's model calls are costed.** `fleet-trace list` showed the
  heartbeat's spend only: `run-supplier` ran Claude in text mode, so what
  judging supplier requests cost was recorded nowhere. Each call now asks for
  JSON, and the new `fleet-trace unwrap` hands the lane the same answer text as
  before while adding the call's cost - usage and cost only, never the answer,
  which talks about untrusted supplier mail - to
  `state/traces/supplier-<timestamp>.jsonl`. A failed call is still costed. If
  the trace cannot be written the request is still judged; without
  `fleet-trace` on the box the lane runs in text mode as before.
- **Fewer wasted heartbeat turns.** A week of Sonnet beats lost a turn on 9
  refused calls, none of them a reasoning failure. `checkin-bash-guard` now
  refuses `< > | ; & * ? [ ~` only outside quotes, where bash acts on them;
  inside quotes they are plain text, so a message may hold a semicolon or ask
  a question. `$` is still refused outside single quotes, and a backtick, line
  break or backslash anywhere. `fleet-board tail -n N` works (passing `-n`
  through made `tail` fail), and `fleet-db findings --cve CVE-ID` looks up one
  CVE. The checkin skill lists the board kinds (there is no `WARN`) and says
  no command takes `--help`.
- **`fleet-trace list` totals.** One row per heartbeat or supplier run, newest
  first across both (it sorted by name, which put every heartbeat first), a
  `calls` column, and a last line with the total for the rows listed and per
  lane: `sudo cti-agent fleet-trace list -n 0` is the fleet's spend while
  traces are kept (`CHECKIN_TRACE_DAYS`). `show --last` is still the newest
  heartbeat.

### Changed

- **`cti-mailer --check` knows the SharePoint permission.** It listed
  `Sites.Selected` as UNUSED and suggested removing it - the grant IT adds for
  the VM scan coverage check's network spreadsheet. It is now reported OK (or
  `absent`, never fatal), `Files.Read.All` / `Sites.Read.All` are reported
  `BROAD` instead, and the output says that the site grant is not in the token:
  `sudo cti-agent cti-vmscan --check` reads the file to prove it. The first
  fix reached only `mailer.py`; the Go `cti-mailer` - what
  `sudo cti-agent cti-mailer --check` runs - printed no site line at all, so a
  missing grant looked like a check that did not know about it.

- **Qualys WAS notices are archived about two days after the owners get the
  report, not after Friday's weekly.** `run-appowners` now records, after a real
  send, the notices of each scan it mailed (`cti-appscan --commit-seen
  --only-sent`), matched on the scanner's own scan reference. A held scan's
  notices, and one without a reference, still wait for the weekly report. Before
  this, a week of notices sat in the inbox between weeklies.

### Fixed

- **AppSec owner email: no findings summary when Qualys sent no notice.** A scan
  the fleet knows only from the Qualys scan list (no notification email) has no
  counts, so the covering email dropped the severity tiles and said nothing
  about what is open (seen 15 Nov 2026). `cti-appreport`
  now counts the open vulnerabilities from the findings it already reads to
  build the attached report, the same numbers as the report's own summary,
  and the email shows them with a line saying the scanner sent no summary of
  this scan. No extra Qualys API calls.

- **Mail from a day the daily failed was never read.** The daily read a fixed
  `GRAPH_LOOKBACK_HOURS` (24h), so mail that arrived on a day it did not
  complete fell before the next morning's window: the 12 Nov 2026 roundup,
  due to be read on the 13th (the Graph outage), was never read, and four
  messages sat in the inbox as `NEVER-READ`. When the last daily that was sent
  started reading more than 10 minutes further back than that window,
  `run-digest daily` now reads back to that point plus 30 minutes, at most
  168h (or the configured window), and says so in the journal; past the cap
  it posts an INFO line to the board. The point is saved in
  `state/daily-read-start` only after a real send is recorded; before the
  first, the send time stands in. An operator's `--lookback` still wins. New:
  `fleet-db last-sent [kind] [--hours]`.
- **Supplier threads that went quiet stayed in the inbox.** The lane claimed a
  settled request's mail for the cleanup only on a run that saw the thread
  inside its 72-hour window, so a thread judged before claiming shipped (or
  quiet since a claim failed) was never filed away - 12 on 16 Nov 2026. It now
  also claims settled threads in the 21 days of mail it already reads for
  context, matched by the request's label, with nothing newer than the
  judgement; no attachment is opened. A thread set aside as not a supplier
  request still stays for a person, and so does any message a person has
  flagged: the cleanup now reads the follow-up flag and no lane's claim moves
  a flagged message.
- **The weekly's KEV count included CVEs not found here.** `fleet-db
  rollup` counted every stored finding with a passed CISA date, so the weekly
  said "9 KEV deadlines OVERDUE" on weeks `cti-kev` and the daily said none
  (4 and 9 Nov 2026), and the check-in could not tell which was right. It now
  uses the daily's rule - PRESENT on at least one host - and also gives the
  due-within-14-days count, ransomware count and overdue CVE list the daily
  carries. `cti-kev`'s report now says it covers the CVEs that day's mail
  named, not every open finding: a due pair it reported on 12 and 13 Nov
  dropped out on 14 Nov because no email named them again, which read as
  "none due".
- **The Go `cti-mailer` had no attribution safety net.** `mailer.py` adds the
  `FLEET_ATTRIBUTION` credit line to any page that lacks it; `cti-mailer`,
  which most lanes send through, did not, so a lane whose footer forgot the
  credit sent it without one. It now adds the same line and logs the same
  warning. Found by `compare-mailers`, which failed 11 of 19 cases and now
  runs with an attribution set so the credit path is compared too.
- **`compare-mailers` passes 19 of 19.** The two mailers had drifted in
  output only - the recipient gate was never different (every refusal case
  passed). `mailer.py` now logs the Cc line, puts a `refused` list in its
  JSON, and renders escalations in the same page as `cti-mailer`, credit
  (with the `FLEET_REPO_URL` link) in the footer. Its colours come from
  `email-tokens.json`, and a value that is not a plain colour or font list is
  ignored.
- **A lane's escalation email said the orchestrator sent it.** The mailbox
  cleanup's weekly never-read alert (13 Nov 2026) read "The orchestrator needs
  you" and "The orchestrator wrote this reason itself", and its journal section
  blamed "a hand run". `cti-alert` now credits the orchestrator only for
  `cti-agent-checkin.service`, the one unit its guard lets it name, and names
  the lane otherwise, still calling the reason a claim to check. A HOLD or
  ESCALATION says its journal was not included because the lane sent it while
  running.

---

## 1.6.4 — 2026-11-11

**Action required if you run the installer by hand:** `install-fedora.sh` now
needs `--for-real` (or `--dry-run`); see Changed. `cti-agent-update` passes it for you.

**Upgrade:** `sudo cti-agent-update --for-real`. Nothing to configure: the
defaults apply; the limits can be tuned with `CHECKIN_MAX_*` in `fleet.env`.
Preview one application with `sudo cti-agent cti-appreport --owner-report <id>
--out-dir /var/lib/cti-agent/state/preview` before the first real owner send
(the service account writes it, so not under `/root`).
Optional: set `WAS_OWNER_CC` in `fleet.env` to the security team to copy it on
every owner email (see Added).

### Changed

- **Action required: `install-fedora.sh` no longer installs by default.** `sudo ./install-fedora.sh` with no flag now prints usage and exits 2 without changing anything, like every other command that changes the system. To install or upgrade by hand add `--for-real` (or `--dry-run` to look first). `--uninstall` and `--purge` also need a mode (`--uninstall --for-real`); `--uninstall --dry-run` and `--purge --dry-run` now say what they would remove instead of removing it. **Upgrade:** nothing if you only use `sudo cti-agent-update --for-real`, which passes the flag. Anyone who runs the installer from their own notes or scripts must add `--for-real`.
- **The orchestrator opens every question to the operator in plain English.** An alert reason, a `HOLD` or `ESCALATION`, a board `ERROR` or a `fleet-board say @operator` line now starts with "What I am asking:" and "If you do nothing:", ahead of the detail, with worked examples sized for the existing 400/600-character limits. A test fails if the rule is dropped. **Upgrade:** nothing to configure.
- **`cti-jira` picks its CVE lookup the way the daily digest does.** `LOOKUP_PROVIDER` is now honoured by ticketing and the follow-up, through the shared `internal/vulnlookup/providers` package. With `none` it needs no Qualys credentials and every lookup is UNKNOWN; an unsupported value is an error. Qualys behaves as before. `cti-patchtuesday` still builds Qualys itself (INTERFACES.md says why). **Upgrade:** none.
- **The mailbox cleanup deletes the "scan scheduled to start" notice of a finished run even when the results email says only `Finished` (WAS 10.21.2).** The pairing now runs after the scan list has confirmed which runs completed, so those notices no longer pile up in the inbox. The guards are unchanged: only authenticated messages, only a notice matching the run's title and start time, and a faulty or never-completed run keeps its notice (an auth-failed or unreachable run now does too). **Upgrade:** none.
- **The orchestrator's instructions are regrouped and about 30% shorter.**
  `fleet/CLAUDE.md` went from 503 to 392 lines (36 KB to 25 KB), read on
  every beat. It now has the hard rules in one numbered list, one table of what
  a beat can run beside one of the operator's commands, one section on
  escalating, one beat loop, and one place per lane for everything about that
  lane, which before was spread across up to four sections. Contradictions are
  gone:
  - "if a variable is unset, read `$FLEET_ENV`", against the rule never to
    open it;
  - "you are the only agent permitted to send mail outbound" and "sending the
    scheduled digests" as something it may do, when the timers send them and
    it can run no lane;
  - recipient rules for mail it cannot send, and a Sev5 "said plainly in the
    next digest", which it does not write.

  The reviewed wording on the Bash guard, the per-beat limits, untrusted text
  and escalations is kept as it was.

- **Docs: `FLEET_OPERATOR_EMAIL` takes more than one address.** RUNBOOK, `fleet.env.example` and the fleet-kit README now say it is comma-separated (the code always split it), for two people acting as operators. The allowlist does not check it, so spell each address carefully.
- **The AppSec reports' foot no longer says "Agent Fleet" twice.** The organisation
  name (`FLEET_ORG`, for example "CR Agent Fleet") already ends in it, so the owner
  report, the owner email and the weekly said "CR Agent Fleet Agent Fleet AppSec
  lane". They now read "Generated by the CR Agent Fleet AppSec lane".
- **The owner email's title is "<ORG> Web Application Scan Results".** It was "Web
  application scan results" in the email's heading and the front of its subject.
  The organisation is `FLEET_ORG` without its trailing "Agent Fleet" (so "CR Web
  Application Scan Results"; the header band above it still shows the full name).
  **Upgrade:** a mail rule that matches the old subject needs the new one.
- **The attached HTML report is titled "Web Application Scan Report".** The page
  heading and the browser tab title were "Web application scan report"; each word
  now starts with a capital, to match the email's title.
- **The orchestrator now knows every lane, and a test keeps it that way.** It had
  never been told the owner-email lane existed, so when that lane held a scan it
  said nothing. `fleet/CLAUDE.md` now lists the owner lane (`@appowners`), names
  every lane's timer, and has a journal row for the owner, supplier and VM scan
  lanes; the checkin skill has a "did it run" check for the owner, supplier,
  mailbox cleanup and VM scan lanes, and says the VM scan timer is held off until
  its coverage check works so a disabled timer is not reported as a fault. A new
  test fails when a timer or `run-*` runner is missing from its instructions.
- **The hold and ticket texts say "no owner on file", not "app-owners.txt".** The
  owners live in the database now, so an alert that named the old file sent
  people looking in the wrong place. Affects the owner lane's hold alert and the
  unassigned note and owner line on an AppSec ticket.

### Security

- **Output encoding at rendering boundaries (PrimeSec Top-232).** A new test (`internal/renderguard`) parses every Go file and fails when a non-constant, unescaped value is formatted or concatenated into an HTML tag or Jira wiki markup, with each deliberate exception listed and reasoned. An audit of every email, report and Jira builder found no raw untrusted value; the Domains ticket's DNS record type is now wiki-escaped like its neighbours. **Upgrade:** none.
- **Fixed issues found by PrimeSec AI:**
  - Top-232 (output encoding at every rendering boundary) - see the entry below
  - Design review 39260, Scenario-222 (Orchestrator Context Window Content Sanitization) - see the entry below
  - Design review 39260, Scenario-223 (Orchestrator Tool Argument Scope Restriction) - see the entry below
  - Design review 39260, Scenario-224 (Heartbeat Session Tool Invocation Anomaly Detection) - see the entry below

- **What the orchestrator reads is cleaned first.** The heartbeat reads the
  journal, the board and its memory, and most of that text began in mail or a
  feed, so hidden characters could carry instructions the operator never saw.
  Inside a beat only, `fleet-journal`, `fleet-board read` and `tail`,
  `fleet-db`, `cti-kev` and `cti-mailbox` now pass their output through
  `fleet-sanitize` (`internal/sanitize`), as do `cti-patchtuesday` and
  `cti-alert`: control characters, C1 controls, every Unicode format character
  (bidi overrides, zero-width and tag characters, soft hyphens), line and
  paragraph separators and the Hangul fillers are removed, lines over 1024 characters
  are cut with a `[cut N chars]` marker, output over 64 KB is cut, and each
  changed line is logged under the tag `cti-sanitize`. If the cleaner is
  missing the beat gets nothing. Outside a beat output is untouched, so lanes
  that parse it are unaffected. **Stays:** the Read grant on `reports/`,
  `logs/` and `archive/` bypasses the wrappers, so file reads are not cleaned,
  and only standard output is cleaned (error text on standard error is not).
  Accepted on 2026-11-10: the beat has no write tools, no mail address of its
  own, and every action it can take passes the argument policy and the
  per-beat limits.
- **Each command the orchestrator may run has rules on its arguments.** A
  grant such as `cti-alert:*` named a command, and any arguments passed.
  `checkin-bash-guard` now holds a static table of the subcommands, flags,
  values and lengths each granted command may take (board message 400
  characters, memory text 1500, alert reason 800, printable ASCII only;
  `cti-alert` only `--unit cti-agent-checkin.service --kind ESCALATION` with
  exactly one of `--for-real` or `--dry-run`). A command not in the table, an
  unknown flag or an out-of-rule value is refused (exit 2). Brace expansion,
  parentheses and an unquoted `#` outside quotes are refused too, because bash
  and the guard read them differently (one word of braces expands to thousands,
  past every length rule). A test fails when `run-checkin`'s grant and the
  table differ. Found on the way: `fleet-db findings --status` was accepted and
  ignored, so a beat asking for UNKNOWN findings got all of them; it now
  filters. **Stays:** the shell-syntax
  rules and the grants themselves.
- **A beat that does too much is stopped and the operator is told.**
  `run-checkin` gives each beat an id and the guard counts its calls in
  `state/checkin-counts/<id>.json`, a directory the beat cannot read, refusing
  calls past `CHECKIN_MAX_BASH` (20), `CHECKIN_MAX_ALERTS` (2),
  `CHECKIN_MAX_BOARD_WRITES` (4) and `CHECKIN_MAX_DB_WRITES` (6). After the
  beat the runner also checks the board's growth (`CHECKIN_MAX_BOARD_GROWTH`,
  8 lines), and flags a beat that left no counts at all. Any trip posts a board
  line and a journal line; the second trip in a day emails the operator once
  (`cti-alert --kind HOLD`), and later trips that day send nothing more. The defaults come from real beats (a busy normal beat
  makes about 11 calls and one write, no alerts). Counter files older than 7
  days are deleted. **Stays:** a refused call is a safety limit, not an
  outage; the next beat starts fresh.

---

### Added

- **`cti-jira --list [--all] [--json]` lists the fleet's tickets.** Key, status, age, assignee, kind (CVE, AppSec, lock-down, test) and summary; `--all` includes closed ones. It only reads, so it needs no `--dry-run` or `--for-real` and not `JIRA_ALLOW_CREATE`. It finds the test ticket's key for `--appscan-close-test`. **Upgrade:** none. It refuses to run together with another action or a mode flag.
- **The heartbeat checks the lanes' credentials before they are needed.**
  - New `--check` on `cti-domains` (the inventory, and one GoDaddy account
    listing) and on `cti-vmscan` (a Graph token, the network spreadsheet and
    one Qualys Asset Group list: everything the coverage check needs). Both
    write nothing and print counts only, never a domain, network or group name.
  - The beat is granted those two and the existing `cti-mailer --check`,
    `cti-jira --check` and `cti-appreport --check`, each as the exact command:
    the guard refuses any other argument, so `cti-mailer` still cannot address
    mail.
  - It runs them once a day and after a login failure, so an expired token is
    escalated before the lane's next run fails, not after.
  - The lanes' `--dry-run` was considered and not granted: it prints
    recipients and inbound subjects, spends the Qualys budget, and some lanes
    write state their real runs read.

- **The security team can be copied on every application owner email.** Set
  `WAS_OWNER_CC` in `fleet.env` (next to `WAS_TO`). Each address goes on Cc of
  every `run-appowners` email, after passing the same allowed-domain check as a
  watcher; one that fails is left off and logged, and the owner's email still
  goes. Already on the email as owner or watcher means one copy, not two. It is
  a separate list from `WAS_TO` because the AppSec weekly's audience is wider
  than the people who should see every owner's report. `cti-mailer --lane owner
  --armed`, and so `run-appowners --dry-run`, says how many addresses it will
  copy. Unset means owner emails are as before.
- **An owner report is sent, with a warning, when the scan finished with
  Qualys's "Service Errors Detected".** It used to be held with no clear reason.
  Since WAS 10.21.2 the notice email says only "Finished", and the result is in
  the scan list API; when that says the scan finished with service errors, the
  report goes to the owner and every place that shows the scan says it may be
  incomplete: a yellow notice in the email, a "Scan result: May be incomplete"
  row and no green clean result in the report, and an entry under SCANNER FAULTS
  in the AppSec weekly, which still counts what it found. The operator's HOLD
  alert from `run-appowners` names those applications. Only a notice that
  itself says the scan finished is treated this way; cancelled, timed-out and
  failed-login scans are still held.

- **Tickets for any detection with a Qualys Detection Score above 90.** The
  daily now files a Jira ticket for a confirmed-present CVE whose QDS is 91 or
  more, whether or not it is on CISA KEV or rated CVSS 9.0+, and files it
  automatically like those (no `--approve`). The morning report's QDS selects
  it and the fresh scanner lookup's QDS decides, so one that has dropped to 90
  or below is not filed. The ticket carries the label `qds-high`, "QDS 95" in
  the summary and a QDS row in the body. A Sev5 below all three bars is still
  held for approval, and the digest's HELD FOR APPROVAL text says so.
- **Patch Tuesday CVEs on CISA KEV are no longer held back from the daily.**
  Once the monthly synopsis is sent, the daily holds that release's CVEs back,
  and a held CVE was never looked up, so it could never be ticketed - including
  a Microsoft CVE that CISA added to KEV after the synopsis went out. KEV CVEs
  are now reported, looked up and ticketed every day; the rest of the release
  stays held. The KEV list is the catalog `enrich.py` keeps in
  `state/kev-cache.json`; if it cannot be read, the daily holds as before and
  logs a WARNING. The Patch Tuesday lane itself still files no tickets.

### Fixed

- **Two orchestrator instructions the heartbeat could never carry out.**
  - The `/checkin` skill checked the daily and weekly sends with
    `fleet-db was-sent $(date ...)`, which the Bash guard refuses for its
    dollar sign, so the check cost a turn and never ran. It now says to write
    the date out.
  - The guard did not know the `@appowners` handle, so a board line addressed
    to the owner lane was refused.

  A test now fails if either instruction file shows a command substitution.

- **The lane lock and rehearsal directory reach the other three runners.**
  `run-appowners`, `run-vmscan` and `run-patchtuesday` now take the same lane
  lock as the four lanes below (a rehearsal refuses with exit 75 while its lane
  runs; a real run waits `FLEET_LOCK_WAIT_SECONDS`, then fails past a real run
  or goes ahead past a rehearsal), and their dry runs and test sends write only
  under `$FLEET_HOME/dryrun/<lane>/`:
  - `run-vmscan`'s rehearsal began by deleting the day's SEEN list (what lets
    the mailbox cleanup archive the notices once the report is out), then
    replaced the day's report and findings worksheet.
  - `run-patchtuesday`'s rehearsal, a `--month` replay included, replaced the
    `reports/patchtuesday-<tag>.*` record of the synopsis that was sent.
  - `run-appowners` had no protection against two real runs at once, which
    would each plan the same finished scans and mail every owner twice. Its
    rehearsal's plan and reports now go to `dryrun/appowners/` (still deleted
    on exit), and only a real run clears a killed run's leftovers in `state/`.
  A failed Patch Tuesday dry run's board line now starts "DRY RUN". No flag
  changed. **Upgrade:** nothing.

- **A dry run no longer writes the state the real run depends on.** Run on the
  day of a timer run, `--dry-run` (and `--to-dev`, which is one except at the
  mailer) could change what the real run did:
  - `run-digest daily`: the ingest recorded every message it read in the
    processed-message log, which is mailbox cleanup's only authority to
    archive, so a rehearsal licensed the cleanup to file away mail no sent
    digest had reported; and `enrich.py` upserted the findings into
    `memory.db`, so the next real digest counted the rehearsal's CVEs as seen
    before and left them out of "new since the last run". It also replaced
    the day's raw report (the email's attachment), enriched file and digest,
    the record of what was sent.
  - `run-appscan`: began by deleting the day's SEEN list, ticket input, refs,
    plan and scanner reports, so it could break a running Friday run, then
    replaced its report.
  - `run-supplier`: `rm -rf` on the day's work directory, under a running
    real run, and kept its own work directory (request mail text and the
    model's answers) until someone deleted it.
  - `run-domains`: wrote `state/domains-websites.json`, which `run-appscan`'s
    NOT SCANNED coverage check reads, and the day's report and actions files.

  A rehearsal of these four lanes now writes only under
  `$FLEET_HOME/dryrun/<lane>/` (0700, emptied each time): the digest gets its
  own processed log and `--no-db`, while still reading `memory.db`, today's
  ticket map and `products.json` so the preview matches; the supplier lane
  removes the work directory on every way out and keeps only the rendered
  digest. And each lane now takes a lock (`state/locks/<lane>.lock`, `flock(2)`,
  released by the kernel however the run ends): a rehearsal refuses with exit
  75 while any run of its lane is active, and never waits; a real run waits up
  to `FLEET_LOCK_WAIT_SECONDS` (default 600) for the other run, then fails if
  that is a real run (two real runs never overlap) or goes ahead with a
  warning if it is a long rehearsal (which can no longer harm it). A failed
  dry digest's board line now starts "DRY RUN". The AppSec one-ticket rehearsal (RUNBOOK 11f) now takes its
  tickets file from `dryrun/appscan/`. No flag changed.
  **Upgrade:** nothing to configure. Files a dry run left in `state/` before
  this (a `supplier-work-<date>/` after a supplier rehearsal holds request text)
  can be deleted.

- **A held owner report names the real reason.** A scan whose notice said only
  "Finished" was held as "the Qualys scan list did not confirm the run" even
  when the list had the run and said why it was not complete. The hold now
  quotes the list ("the Qualys WAS scan list says FINISHED /
  TIME_LIMIT_EXCEEDED"), and says "no matching run was found" only when there
  was none.

- **AppSec open counts left out findings that had come back.** Qualys's
  notice splits an application's findings into New, Reopened, Active, Fixed
  and Ignored, which add up to the total; three of them are open. The lane
  counted Active alone, so a Reopened finding vanished from the owner email's
  tiles and "Open findings" line, and from the weekly's tiles, Urgent totals
  and per-application lines - in the case that found it, 0 Urgent shown above
  "Found by this scan: 1 Urgent". Open is now New + Reopened + Active
  (`Lifecycle.Open`), the same three states the open-findings query asks the
  scanner for. Expect higher numbers in the next weekly and owner emails:
  they are the real ones.
- **Qualys's new scan notice format counted every scan as unfinished.** From
  WAS 10.21.2 (seen on scans from 9 November) the notice reads `Scan Status :
  Finished`, with a separate `Triggered By : Success` line, where it used to
  read `Finished : OK`. Only the exact old text counts as complete (the
  PrimeSec 10969075 fix: notice text is anyone's to write), so the owner lane
  held every new scan as "did not finish (Finished)", and Friday's AppSec
  weekly would have marked each one `[INCOMPLETE]`. A bare `Finished` now
  counts only when the Qualys WAS scan list - the API, not the mail - confirms
  that reference `FINISHED` with `SUCCESSFUL` results; that is the one case the
  API may upgrade a notice, and every other status still only ever gets worse.
  Unconfirmed (the list unreachable, or no matching run), the scan is held with
  that reason, not "did not finish".
- **The owner lane could not start.** `run-appowners` asks `cti-mailer --lane
  owner --armed` whether the lane has an allowed domain before every real or
  dry run, and `cti-mailer` refused it with "say how to run it": only `--check`
  was exempt from the rule that every command names its mode, and `--armed`,
  which also only reads, was missed. So `--dry-run` and `--for-real` stopped
  with "cti-mailer could not read the owners (exit 2)", and only `--to-dev`,
  which skips the question, got through. `--armed` is now exempt beside
  `--check` (and in `commands.manifest`), with a test that runs the exact
  question the runner asks.

### Changed

- **The owner email's attachment is the fleet's own report, built from the Qualys API.**
  The Qualys export was hard to read, repeated the same text for every
  finding, did not say which URL was scanned, and had to be redacted after
  the fact. The owners lane now builds one self-contained HTML file with no
  scripts and no external resources; every value is escaped. It has a
  summary (application, URL scanned, scan, when and how long, login, links
  crawled) beside the severity tiles, the worst open finding with its fix,
  charts by severity, group and OWASP Top 10 (2025), one card per kind of
  finding (what it is, why it matters, how to fix it, written once) with a
  table of every place it was found, sensitive content, security weaknesses
  and the scanner's diagnostics. Request headers are never read. Cookie
  values, session identifiers, tokens and login headers are removed. The
  payloads that prove a finding are kept, so developers can reproduce it.
  The knowledge-base lookup is now a POST, so it takes 1,000 kinds of
  finding per call instead of 100 (a URL-length limit, not Qualys's).
  The email now names the URL scanned. The cost is one finding search per
  application plus one knowledge-base lookup per 1,000 kinds of finding, against
  about five calls per application before; nothing is created in Qualys, so
  `--deliveries` no longer uses `--keep`. New `cti-appreport --owner-report
  <id> --out-dir <dir>` builds one application's report and email as a
  preview; nothing is mailed or recorded. The weekly ticket attachments
  (`--tickets`, `--app-id`) are unchanged and still use the Qualys export.

## 1.6.3 — 2026-11-10

**Upgrade:** `sudo cti-agent-update --for-real`. Nothing to configure. The first
digest after the upgrade re-reads NVD once for every CVE in its cache and the
KEV catalog once, to pick up the product data the old cache dropped, so that
run is slower (about 6.5 seconds a CVE without `NVD_API_KEY`). It also
downloads the whole Qualys KnowledgeBase once (a few minutes, as on a first
install) to record each QID's title in `<QUALYS_KB_CACHE>.titles.json`. If that
download fails, the run carries on with the cache it has and tries again next
time.

### Added

- **Every finding and fleet ticket names the product it is about** (Google
  Chrome, Apple Safari, PHP), highlighted:
  - on each finding card in the daily and weekly digests, next to the CVE,
    with "product not identified" when no source had a name;
  - on each row of FLEET TICKETS and HELD FOR APPROVAL;
  - in the plain-text digest;
  - in the Jira summary, right after the CVE (`CVE-… - Google Chrome - 12
    hosts, CISA KEV - …`), and as a Product row in the ticket body. New
    tickets only: existing tickets keep their titles.

  The name comes from the CISA KEV catalog's vendor and product first, then
  from NVD's CPE data (vulnerable entries only, so a Chrome bug never names
  Windows), then from the scanner's own detection title, cut down to the
  product ("Google Chrome Prior to 131.0 Multiple Vulnerabilities" → Google
  Chrome; "Red Hat Update for kernel" → kernel (Red Hat)). The card says which
  source it used when you hover over the name. Nothing guesses one from the
  description. For the titles, the Qualys client now keeps each QID's
  KnowledgeBase title, and the raw report gains a last column, Detection
  Titles; older reports still parse. `enrich.py` keeps a
  CVE-to-product map, `state/products.json`, so a ticket whose CVE is not in
  today's mail still gets its name.

### Security

- **Fixed issues found by PrimeSec AI:**
  - Attack vector 10969091 (Medium) - heartbeat model runs `$(...)` through a
    granted command via a quote-stripping bypass in `checkin-bash-guard`.
    Fixed by the `checkin-bash-guard` entry below.
  - Attack vector 10786537 (Medium) - prompt-injected command substitution
    through run-checkin's prefix-matched Bash allowlist. The guard has
    refused `$(...)` since 1.5; the same entry closes the quote bypass that
    still got it through.
  - Attack vector 10969069 (Medium) - externally sent mail with a spoofed
    Auto-Submitted header is moved to Deleted Items by the mailbox cleanup
    lane. Fixed by the auto-reply entry below.
  - Attack vector 10969075 (Medium) - forged Qualys scan notice with a "not
    finished: OK" status is accepted as a complete scan. Fixed by the scan
    status entry below.
  - Attack vector 10969084 (Medium) - apex sp= override on locked-down
    domains lets forged subdomain mail pass DMARC enforcement while the tool
    reports the domain as locked down. Fixed by the DMARC `sp=` entry below.
  - Attack vector 10786557 (Medium) - prompt injection can disable heartbeat
    budget enforcement. The beat has been unable to write `fleet.env` or its
    ledger since 1.5. The budget entry below closes the two fail-open paths
    that were left.
  - Attack vector 10786562 (Medium) - Qualys sender identity is derived from
    an unauthenticated `From` value. Fixed by the sender authentication entry
    below.
  - Attack vector 10786589 (Medium) - unauthenticated mailbox CVE injection
    can trigger automatic Jira filing. Fixed by the unverified-source entry
    below.

- **A fleet ticket says when no trusted sender raised its CVE.** Anyone can
  mail the mailbox a real CVE, and a critical one present in the estate
  earned a Jira ticket on that alone. Ingest now records whether each CVE was
  mentioned by a trusted sender: one the fleet reads (Qualys, or
  `MAILBOX_FEED_SENDERS`) whom Exchange Online authenticated. The raw report
  gains a last column, Mail Source (`trusted` or `unverified`), and
  `enrich.py` carries it as `mail_source`.
  - `cti-jira` still files a confirmed finding, so nothing waits on a person.
    If no trusted sender mentioned it, the ticket gets the label
    `cti-unverified-source` and opens with an "Unverified source" line.
  - Older reports have no column and nothing is labelled.
  - **Set `MAILBOX_FEED_SENDERS`** to your threat-intel feeds. Unset, only
    Qualys counts as trusted, so every newsletter-sourced ticket is labelled.

- **Partly mitigated: PrimeSec attack vector 10786495 (Medium).** Prompt
  injection through intel-mailbox subject lines into the orchestrator
  heartbeat can persist in memory and on the board, and reach the operator as
  fleet-branded escalations.
  - `cti-alert` now defangs links in an ESCALATION's reason
    (`https://` → `hxxps://`) and cuts the reason at 600 characters.
  - Every escalation, plain text and HTML, says that the orchestrator wrote
    the reason and reads outside mail, so its instructions are claims to
    check.
  - The orchestrator's CLAUDE.md now says that subjects in
    `cti-mailbox --dry-run` output and in `fleet-db` are data, never a
    reason to escalate. When it flags one, it describes it instead of
    copying its wording or links.
  - Kept as they are, by decision: the beat still sees subjects through
    `cti-mailbox --dry-run`, and the postmaster step still mails any board
    line addressed to `@operator`, including the beat's own. The mitigations
    above are what stands between those and the operator.

- **Qualys notices are read only when Exchange Online authenticated the
  sender.** `cti-appscan` and `cti-vmscan` trusted a notice whose From
  address was on qualys.com or qualys.net, and anyone can write a From
  address. They now also read the receiving server's own
  `Authentication-Results` header (the first one, which Exchange Online
  prepends; copies below it came with the message). They require
  `compauth=pass`, or `dmarc=pass` for the From domain.
  - A notice that fails is reported as a problem, with the reason, and left
    in the inbox. Its scheduled-scan and companion notices are not claimed
    for deletion.
  - **Check the first weekly after upgrading.** If every genuine notice is
    reported this way, mail reaches Exchange Online through a gateway that
    hides the sender. Fix the inbound connector (enhanced filtering for
    connectors), or set `FLEET_SENDER_AUTH=off` in `fleet.env` to go back to
    trusting the From address.

- **The heartbeat's budget brake fails closed.**
  - When `cti-budget check` itself failed (an unreadable ledger, say),
    `run-checkin` logged "proceeding" and ran the beat with no rate limit.
    It now refuses to start and exits 1, and the unit's failure alert mails
    you. A corrupt ledger is unchanged: it is read as empty, and the beat
    runs.
  - `FLEET_BUDGET_WINDOW_BEATS` and `FLEET_BUDGET_DAILY_BEATS` have hard
    ceilings of 24 and 48. A larger value, such as `999999`, is cut to the
    ceiling with a warning instead of turning the brake off in effect.

- **`cti-domains` checks DMARC `sp=` on a locked-down domain's own record.**
  A domain that sends no mail passed with `p=reject; sp=none`, though `sp=`
  is what its subdomains get, so mail forged from any of them was not
  refused. The evaluation now flags any `sp=` other than `reject` on the
  domain's own record. The suggested DNS change drops the tag, so subdomains
  take `p=reject`. A subdomain that inherits its parent's record was already
  judged by the parent's `sp=`, and still is.

- **A Qualys scan counts as complete only on "Finished : OK", and only if
  the scan list agrees.** The notice parser tested the Scan Status for the
  substrings "finished" and "OK", so "Not Finished : OK" counted as a
  complete measurement. It now accepts exactly `Finished : OK`, ignoring
  spacing and case. Reconcile also takes the list's word when it is worse:
  if the run with that reference was cancelled or did not finish
  successfully, the result is marked incomplete. The list never marks an
  incomplete notice complete, and a run it still shows in flight is left
  alone.

- **A header-declared auto-reply gets the same two checks as a subject
  match.** `Auto-Submitted: auto-replied` sent a message to Deleted Items on
  sight, before the not-yet-read grace and the "archive it if the digest took
  a CVE from it" exception that subject matches already had. Any outside
  sender can set that header, so a real advisory carrying it could be deleted
  before the digest read it. Both checks now apply to either kind of match.
  A genuine out-of-office still goes to Deleted Items: once the digest has
  read it, or after `GRAPH_LOOKBACK_HOURS` if no lane has.

- **`checkin-bash-guard` reads quotes the way bash does.** It found the
  single-quoted spans with a regex, which also took the `'` inside a
  double-quoted `"'"`, or an escaped `\'`, as the start of one. Two of them
  hid whatever lay between, so `fleet-board say @all INFO "'" $(id) "'"`
  passed the guard and bash ran `id` as the service account, with
  `fleet.env` in its environment. A plain `$CLIENT_SECRET` got through the
  same way. The guard now walks the command one character at a time:
  - a `'` inside double quotes is an ordinary character;
  - double-quoted text is checked like unquoted text, since bash expands `$`
    there;
  - a backslash outside single quotes is refused, and so is an unbalanced
    quote.

  Text the beat writes legitimately is unaffected: an apostrophe inside
  double quotes (`"the digest didn't run"`) still passes. The fix comes with test cases, and the guard's man page,
  SECURITY.md and the orchestrator's CLAUDE.md describe the new rule.

### Changed

- **Every fleet email has the same two-line header**: the organisation
  (`FLEET_ORG`) on the first line, the lane's own name on the second. The
  AppSec weekly and the VM scan weekly repeated the organisation in the second
  line, the Domains weekly said "CTI Domains Weekly", and the daily and weekly
  briefs said "CTI Daily Brief". They now read "AppSec Weekly", "VM Scans
  Weekly", "Domains Weekly", "Daily Brief" and "Weekly Brief". Subjects are
  unchanged. **Upgrade:** none.

---

## 1.6.2 — 2026-11-09

**Upgrade:** nothing. Documentation only: the 1.6.1 tag was cut before this
changelog was dated and before the architecture, lanes, runbook and fleet-kit
notes described the supplier cleanup and the emails-read list. The code is the
same as 1.6.1.

---

## 1.6.1 — 2026-11-09

**Upgrade:** `sudo cti-agent-update --for-real`. Nothing is required. Two things
to know: the daily mailbox cleanup now also files supplier requests away once the
supplier lane has dealt with them (see below), and new supplier items are filed
as To Do. Optional: `SUPPLIER_OWNER_EMAIL` decides who new items are assigned to,
and `SUPPLIER_JIRA_STATUS` (default To Do) which status they are moved to.

### Changed

- **The supplier digest lists every email the lane read**, like the daily
  digest's "emails read this run": newest first, each with the time, sender,
  subject and what came of it (Critical, Unsure, Not critical, Set aside,
  updated, reported earlier with nothing new, or left out as an automatic
  message). The list is capped at 60 rows, the rest counted. It shows only on a
  day a digest is sent, since a day with nothing new still sends nothing.
- **The orchestrator writes escalations in plain English.** Its instructions and
  the check-in skill now ask for the same order every time: one sentence saying
  what it asks the operator to do or decide, one saying what happens if they do
  nothing, then the detail (ticket numbers, counts, unit names), abbreviations
  spelled out, under about 600 characters. A test checks that the skill's
  example gets past the Bash guard.
- **A reply that changed nothing is no longer judged every day.** The supplier
  runner recorded requests as reported only on a day a digest was sent, so a
  quiet reply on a day with no digest was judged again, with a model call, until
  some other request caused one. It now records on every real run. What a digest
  would have listed but none was sent for (a thread set aside, on a day whose
  only news is such threads) is still held back, so it appears in the next
  digest.
- **Seven more model-evaluation cases from the real run**: account applications
  for a product line, a credit application for an existing vendor, a vendor
  reactivation with and without notes, a question about whether a vendor is
  approved, and an individual set up as a vendor. Run on Sonnet, 3 runs each:
  20 of 21 acceptable, none dangerous; the one miss was a dues-paying
  association judged Unsure once where No was wanted. The model stays cautious on
  existing-vendor credit applications (Unsure each time), so the Unsure volume
  on the board will not fall from instruction changes alone.
- **The mailbox cleanup files supplier requests away once they are dealt with.**
  The supplier lane now records the messages of every request it judged not
  critical, or critical or unsure with its Kanban item filed, in
  `state/processed-supplier.json` (new `cti-supplier --commit-owned`, called by
  `run-supplier` after every real run, including a day with nothing new), and
  `cti-mailbox` archives them after its usual grace. A request set aside as not a
  supplier request, a request whose item could not be filed, and a reply newer
  than the judgement all stay in the inbox. The lane still never replies to a
  requester and never moves mail itself; the digest and item footers say so.
  Mail dealt with before this change is handed over on the first real run, while
  the cleanup's 14-day window still reaches it.
- **Supplier items are filed as To Do.** Jira creates every issue in the
  workflow's first status, here Open, which the board has no column for, so the
  first items landed in the assignee's backlog and not on the board. The lane
  now moves each new item to `SUPPLIER_JIRA_STATUS` (default To Do) by the one
  transition that leads there, and only that: no resolution, no comment. A move
  that fails logs a warning with the key, since the item exists and filing it
  again would duplicate it. Items filed before this change stay in Open until
  someone moves them.
- **The orchestrator knows the supplier and VM-scan lanes.** Its lane table and
  handle list lacked both, so its first look at the new
  `cti-agent-supplier.timer` read as an unknown unit and it asked the operator
  to confirm it. Both are now listed, the supplier timer marked as intended.
- **The orchestrator is told what its Bash guard refuses.** A beat's escalation
  text with a semicolon or a tilde in it was refused and cost a turn before it
  was reworded.

---

## 1.6 — 2026-11-08

**Upgrade:** `sudo cti-agent-update --for-real`, then open a new shell for the
tab completion. **One thing changes how you type commands:** every command that
changes something now needs `--dry-run` or `--for-real` (see "Every command that
changes something has to be told how to run"). Everything else is optional
configuration; each entry says what.

### Added

- **`fleet-owners sync`: the owners list asks the scanner, not the operator.**
  Bringing `owners.db` in step after a web application was added took a saved
  `--list-apps` file, `names`, a read for "no owner" and a `set` and `site rm`
  per application. `sudo cti-agent fleet-owners sync` now lists the scanner
  itself, keeps every web application's name (owned or not, display only, never
  in `owners.json`) and reports what is out of step with the command for each:
  an application with no owner, a `site:` row a web application now scans, a
  site the domains lane no longer lists, an id Qualys no longer has. `--apply`
  makes only the changes that follow from owners already on file: a new web
  application takes the owner of the one matching `site:` row, and the row goes.
  The scanner runs through the `cti-agent` wrapper as the service account, and
  reads a new `cti-appscan --list-apps --json` listing (`cti-applist/1`) with
  the id, name and host as separate fields, so a name cannot pose as scanning a
  site; any malformed field refuses the whole listing. **Upgrade:** re-run the
  installer. Run `sync` after adding web applications in Qualys.

- **`cti-agent-update` has a man page and tab completion.** `man
  cti-agent-update` covers both modes, what each checks before it pulls, and
  the exit codes. In bash and zsh, `sudo cti-agent-update <TAB>` offers
  `--dry-run` and `--for-real`, tagged or coloured by risk like `cti-agent`'s
  own completion, and offers nothing more once a mode has been given. The
  updater is not in the command manifest, so a test now ties its flags to the
  page and both completions. **Upgrade:** re-run the installer, then open a
  new shell.

- **A record of what each heartbeat did: beat traces.** Every check-in beat
  now runs with the CLI's `stream-json` output, kept as one file per beat in
  `state/traces` (0600, in a 0700 directory, kept 14 days). It holds the model
  and tools the beat started with, every tool call with its arguments, which
  calls failed or were denied, what the beat said, and the turns, tokens and
  cost at the end. `sudo cti-agent fleet-trace show --last` prints a beat as a
  timeline (`--full` adds each tool's output), and `fleet-trace list` gives
  one line per beat. The journal shows the same timeline, without tool
  output, in place of the raw text. A trace holds the untrusted text the beat
  read, so the beat cannot read traces (no grant on `state/`, `fleet-trace` is
  not granted), and `show` strips terminal escapes from it. `cti-budget`
  still classifies only what the CLI's text mode used to print (stderr, API
  errors, the final result), so token counts and tool output cannot turn an
  ordinary beat into a rate-limit or out-of-credit hold. Traces are
  best-effort: if `state/traces` cannot be written the beat runs untraced and
  says so, and a trace that hits `CHECKIN_TRACE_MAX_MB` stops recording, not
  the beat. New command `fleet-trace`, with a man page; HARNESS.md, item H1.
  **Upgrade:** re-run the installer. Optional: `CHECKIN_TRACE_DAYS` (default
  14; 0 turns traces off) and `CHECKIN_TRACE_MAX_MB` (default 20) in
  `fleet.env`.

- **Every fleet email carries `FLEET_ATTRIBUTION`.** The supplier digest footer
  ignored it; it now uses the shared credit line. `mailer.py`, which every send
  passes through, also adds a credit line when a body lacks the configured text
  (and says so in its log), so a new lane that forgets it still sends it.

- **The supplier-request lane: judge each new supplier request and point the
  security team at their Kanban board.** `run-supplier` (timer
  `cti-agent-supplier`, daily 07:45, `FLEET_SUPPLIER_TIME`, off until enabled;
  does nothing until `SUPPLIER_ADDRESS` is set) finds each new request in the
  shared mailbox - a conversation with that address in To or Cc - reads the
  message text and the supplier request form (an `.xlsx`, read by its labels;
  never the W-9 or bank attachments, which a policy refuses by type and by
  name), and judges it: will this supplier touch company data, systems or
  networks, or provide technology? A Yes, and an Unsure (no certain Yes, so
  treated as critical), each get a Jira item in `SUPPLIER_JIRA_PROJECT` (found
  again by a label, never filed twice); a No appears in the digest only. One
  digest email to `SUPPLIER_TO`, checked against `SUPPLIER_ALLOW_TO` (no
  fallback), links the board; a day with no new requests sends nothing. A form
  shared as a link is not opened - that request is Unsure, with the reason.
  A request already reported that gets a newer message in its thread is judged
  again; if the verdict changed (or the form is now read) a comment is added to
  its existing item and the digest lists it as updated - the lane never closes,
  reopens or edits an item. Each Yes or Unsure item says what information is
  still needed (the form, blank required fields, what the supplier provides), in
  fixed wording. A request whose item could not be filed is no longer recorded as
  reported, so the next run files it.
  A thread that is not a request to set up a supplier at all (staff updating an
  existing vendor, a customer's credit application) can be **set aside**: no
  item, listed last in the digest, no digest of its own. Code accepts it only
  for a thread started at the company's own domain (`SUPPLIER_ADDRESS`'s, plus
  `SUPPLIER_INTERNAL_DOMAINS`), with no form attached or linked, a quote from the
  request, no technology word and no attempt to steer the reader.
  `task eval:supplier` runs the real model on 46 invented requests (by hand,
  never in ship) and reports how often its verdict is the one wanted, failing
  only when a supplier would have been waved through.
  The mail filter's quarantine digest, which also lands on the list, is left
  out (the address already in `MAILBOX_DIGEST_SENDERS`, exact sender and
  subject) and counted in the digest; nothing else is skipped.
  The judgement is a Claude session with **no tools** (`SUPPLIER_MODEL`); code
  checks its quotes against the request and can only move an answer toward
  Unsure, and with no model, or one that is down, every request is Unsure.
  New commands `cti-supplier` and `run-supplier`, with man pages; new
  packages `internal/supplier` and `internal/xlsx` (the `.xlsx` reader moved
  out of `internal/netmap`, behaviour unchanged). **Upgrade:** re-run the
  installer; set the `SUPPLIER_*` settings in `fleet.env` (see
  `fleet.env.example`), add the project to `JIRA_ALLOW_CREATE`, run
  `sudo cti-agent run-supplier --dry-run`, then `--to-dev`, then enable
  `cti-agent-supplier.timer`.

- **The weekly Qualys VM scan report: the two scheduled scans in one email.**
  `run-vmscan` (timer `cti-agent-vmscan`, Mondays 08:00, `FLEET_VMSCAN_TIME`)
  reads the "Qualys: Scan Results" notices for "Weekly Scheduled Scan for
  Main Sites" and "North/East Weekly" from the CTI mailbox and sends one email to
  `VMSCAN_TO`, checked against `VMSCAN_ALLOW_TO` (no fallback; set both to
  `$VM_ALLOW_TO` to reuse the VM audience - a lane's recipient list may now
  reference another list the way an allowlist always could), with the two scans in separate
  sections: that it ran, when and for how long, addresses scanned and alive, and
  the locations it covered (its Qualys Target Groups). It carries no severity
  counts, on purpose: the audience does not act on them from this email and the
  two scans overlap. A scheduled scan with no result leads the report
  (`[NO RESULT]` in the subject), and one that did not finish is `[INCOMPLETE]`.
  The notices it used are recorded after a real send, so the mailbox cleanup
  archives them 48 hours later; the other Qualys notices for the same scan are
  left alone. `VMSCAN_SCANS` changes which scans are combined. New commands
  `cti-vmscan` and `run-vmscan`, with man pages.
  The report also **checks the network spreadsheet against the Qualys Asset
  Groups the scans cover**, by address, and says which corp networks no scan
  reaches (in no Asset Group, in a group no scan covers, or only partly
  covered), which scanned groups hold addresses the spreadsheet does not, and
  which locations it could not decide. It only reads; it never guesses a
  location's corp network. The spreadsheet is the network team's: where it is
  wrong or unclear (no corp row, a blank or invalid network, one outside its
  location's own block, an overlap) the email lists it for them to correct, by
  row, and that location is not checked until they do. Nothing is escalated to
  the operator. An optional `/etc/cti-agent/netrules.txt` lets the security team
  record how to treat a location meanwhile. The email is written for the network and
  acquisitions teams as well as security: each line names the location, the
  spreadsheet row and what to do (not scanned, fix in the spreadsheet, check in
  Qualys; why a network is not scanned is left to the network and M&A teams, with
  a blank column for them in the CSV), the findings are attached as a CSV worksheet,
  and it ends with how the spreadsheet has to be laid out to be read. It needs
  `SUBNETS_DRIVE_ID` and
  `SUBNETS_ITEM_ID` and a Graph application permission that reaches the file
  (`Sites.Selected` on the site, or `Files.Read.All`); without them the report
  says the check did not run. New: `internal/netmap`, `Client.DriveItemContent`.
  **Upgrade:** re-run the
  installer and set `VMSCAN_TO=$VM_ALLOW_TO` and `VMSCAN_ALLOW_TO=$VM_ALLOW_TO` in
  `fleet.env`, then enable
  `cti-agent-vmscan.timer`. Set `VMSCAN_SCANS` to the two schedules' Qualys titles;
  the built-in titles are examples. For the North/East scan's notices to reach the mailbox,
  reassign that schedule to the scan service account and set its notification From
  Address to `qualys@qualys.net` (see RUNBOOK).

- **Ask the CLI instead of remembering it: a command list, usage and TAB
  completion.** `sudo cti-agent` with no arguments lists every fleet command
  and whether it only reads, writes its own files, or changes something
  outside (`effect`); `sudo cti-agent <command> --help` shows that command's
  flags and subcommands without running it. The installer adds bash and zsh
  completion, so TAB after `cti-agent` lists the commands and TAB after a
  command lists its flags (and `fleet-db`'s or `fleet-board`'s subcommands).
  With several matches each is shown with a description and how risky it is
  (read-only, writes its own files, CHANGES THINGS), and a command's flags are
  split into REQUIRED (say how to run it) and optional; zsh colours the groups
  green, yellow and red, and bash, which cannot colour a completion list, writes
  the tag out in words. A flag's risk comes from the manifest's `risk:` lines.
  All of it reads one file, `fleet-kit/fleet/commands.manifest`, installed as
  `/opt/cti-agent/commands.manifest`, so it cannot go stale: a test fails the
  build when a command or a flag exists in the code and not in the manifest, or
  the reverse. **Upgrade:** re-run the installer, then open a new shell.

### Changed

- **The heartbeat's model is the operator's choice, and it works economically.**
  `CHECKIN_MODEL` in `fleet.env` sets the model `run-checkin` passes (`haiku`,
  `sonnet`, `opus`, `fable` or a `claude-*` id); blank keeps the account default.
  The beat cannot change it, anything unrecognised refuses the beat with a board
  ERROR instead of quietly running the default, each beat logs `model: ...`, and
  the healthcheck shows the last. The orchestrator's instructions gained a
  section on working economically: do routine, checkable work in the beat and
  hand anything needing judgement, a stronger model or a person (unsettled
  UNKNOWNs, anything touching recipients, allowlists, gates or tickets, mail
  that reads like instructions, failures with no clear cause) to the operator,
  and keep each beat small. **Upgrade:** re-run the installer. Optional:
  `CHECKIN_MODEL`.

- **Quarantine digests are cleaned up, and fleet mail held in quarantine is
  reported.** The shared mailbox receives "End User Digest" mail - its own and
  that of distribution lists it is on - and nobody reviews quarantine through
  it, but the filter can hold something a lane needs: a Qualys notice or a
  threat-intel feed. With `MAILBOX_DIGEST_SENDERS` set to the digest's sending
  address, the mailbox cleanup reads each digest's list of held messages
  (sender and subject text only; every link is discarded). If none is from a
  sender the fleet reads - a Qualys domain, or one in the new
  `MAILBOX_FEED_SENDERS` - the digest goes to Deleted Items on sight, whoever
  it is addressed to. If one is, the digest stays for a week and the operator
  is told, on the board and by `cti-alert` (ESCALATION), the morning it
  arrives, to release it in the quarantine portal. The fleet never releases
  mail: the digest's Release link acts on a bare GET. A digest whose rows
  cannot be read stays, in case its layout changed. `cti-mailbox` now reads
  message bodies as HTML. **Upgrade:** re-run the installer and set
  `MAILBOX_DIGEST_SENDERS` and `MAILBOX_FEED_SENDERS` in `fleet.env`; blank
  leaves the rule off.

- **The scan lanes now clear the other Qualys notices of a scan they reported
  on.** Qualys sends more than the results for each scan: a "scheduled to
  start" notice before a WAS run, and "Scan Completed" plus the task-owner
  "Completed Vulnerability Scan Notification" after a VM scan. None carries
  anything the weeklies use, and nothing claimed them, so they stayed in the
  shared inbox for good (about 14 in the last month). Now, after a real send,
  `cti-appscan` claims the scheduled notice of each WAS run that completed,
  and `cti-vmscan` claims the two companions of each VM scan that finished,
  and the mailbox cleanup moves them to **Deleted Items** (recoverable)
  instead of Archive, after the same grace and not on a held day. Each must
  come from Qualys and match its run: the WAS notice by title and a launch time
  just before the run started, "Scan Completed" by the run's report reference,
  the task-owner notice by an identical title and launch time. A run that did
  not complete keeps its notices in the inbox for a person. New:
  `mailbox.Processed.Delete`, carried through `Merge` from the lane's log.
  **Upgrade:** re-run the installer; it takes effect from the next weekly run of
  each lane.

- **Every command that changes something has to be told how to run.** Each
  one now takes exactly one of `--dry-run` (do everything but the change and
  show what it would do) or `--for-real` (do it), and the ones that have a test
  send also `--to-dev` (which may go with `--dry-run`). With none, the command
  prints usage and exits 2 without touching anything. There is no default,
  because a default is a choice made for you and remembered by nobody: the
  mailbox lane used to rehearse unless told `--for-real` while every other lane
  acted unless told `--dry-run`, so the command an operator typed from habit
  did the opposite of what they meant. The same rule holds for a person, a
  systemd unit and the heartbeat agent. Covered: `run-digest`, `run-appscan`,
  `run-domains`, `run-appowners`, `run-patchtuesday`, `run-mailbox-cleanup`,
  `run-checkin` (`--for-real` fires a beat, `--dry-run` is `--audit`),
  `cti-alert`, `cti-mailer`, `mailer.py`, `cti-mailbox` and `cti-jira`
  (`--check` only reads and needs none). `fleet-owners`, `fleet-db` and
  `fleet-board` write only their own data and are not changed. Every systemd
  unit now passes `--for-real`, so a unit that loses its flag fails loudly and
  `cti-alert` emails you. A test fails the build if an effect command stops
  refusing a missing mode, or a timer stops saying `--for-real`.
  Two things moved because `--for-real` now means "send":
  `run-patchtuesday`'s already-sent guard used to be skipped by `--for-real`, so
  skipping it now takes `--resend` (`--for-real --resend`), and a past
  `--month` is replayed with `--dry-run` (it used to be "rendered, not sent"
  with no flag). The heartbeat's tool grant for the mailbox plan is the exact
  command `cti-mailbox --dry-run`, and its `cti-alert` calls say `--for-real`.
  **Upgrade: this one changes how you type commands.** Re-run the installer.
  Afterwards `sudo cti-agent run-digest daily` (and every `run-*`, `cti-jira`,
  `cti-mailer`, `cti-alert` and `cti-mailbox` without a mode) prints usage
  instead of running; add `--dry-run` or `--for-real`. Notes and scripts of
  yours that call these without a mode need the same.

### Added (updating)

- **`cti-agent-update`: one command to update the box.** There are two checkouts
  on the box: the kit (`install-fedora.sh`, the runners, the units, the manifest)
  and the Go source under `/opt/cti-agent/agent`, which the installer pulls
  itself. Nothing pulled the kit, and the installer runs from it, so the old
  "`git pull`, then the installer" was easy to do halfway or in the wrong order,
  and a tag pushed after the commit it names left a box reporting the wrong
  version. `sudo cti-agent-update --for-real` pulls the kit (with tags), then runs
  the installer from the updated kit; `--dry-run` shows what is incoming and
  changes nothing. It says how to run, like every command that changes
  something. It refuses a kit with local edits or one inside the installed tree,
  says when the result is not an exact release tag, and survives updating its own
  file. The installer puts `cti-agent-update` in `/usr/local/sbin`; before that,
  run `fleet-kit/update-fedora.sh` by path. **Upgrade:** re-run the installer once.

### Fixed

- **`cti-agent-update` stopped without a word when a tag had moved.** After a
  history rewrite and force push, `git fetch --tags --quiet` refuses to move
  the box's old tags, and with `--quiet` says nothing; the update ended there
  with no output. The fetch now shows git's message when it fails, and a
  moved tag or a branch that cannot be fast-forwarded prints the one-time fix
  for both checkouts on the box (the kit and `/opt/cti-agent/agent`). It is
  printed, never run. See REWRITTEN HISTORY in `cti-agent-update(1)`.

- **A typo on `cti-agent-update` pulled the kit and then installed nothing.**
  Anything other than `--dry-run` or `--for-real` was passed on to the
  installer, which refuses every option it could receive, so `sudo
  cti-agent-update --for-real --foo` fast-forwarded the kit and then stopped.
  An unknown argument is now refused before anything is fetched (exit 2), the
  installer is always run with no arguments, and `--help` prints the usage
  line. **Upgrade:** nothing; it takes effect at the next update.

- **Section headings in the Go lanes' emails showed in lowercase in Outlook.**
  They were typed in normal case and relied on a CSS `text-transform` that
  Outlook ignores, so "Coverage check" and its like appeared as written. The
  capitals are now written into the heading. **Upgrade:** nothing.

- **The mailbox cleanup archived nothing on a day with no new CVEs.** Its
  health check ("has the digest read the mailbox today?") asked for a message
  that carried a CVE, so on a quiet day - newsletters, Qualys notices and
  supplier mail all read, none naming a CVE - it decided the fleet "may not be
  reading the mailbox" and held every archive. The Qualys WAS and VM notices
  the weekly lanes own stayed in the inbox on every such day, and once older
  than `MAILBOX_LOOKBACK_HOURS` (14 days) they were never looked at again. The
  check now counts any message the digest read today except automatic
  replies, so a day of only out-of-office replies still holds. The hold
  message now reads "the digest has read no mail today". Mail already older
  than the lookback is not swept by this; a one-off
  `sudo cti-agent cti-mailbox --lookback 720h --timeout 10m --dry-run` shows
  what a longer window would do. **Upgrade:** nothing; it takes effect at the
  next cleanup.

## 1.5.2 — 2026-11-07

**Upgrade:** pull and re-run the installer. Nothing else is required.

### Fixed

- **The lock-down ticket stopped updating once its list got long.** Jira
  refuses a comment or description over 32767 characters, all or nothing, and
  the weekly list of 206 DNS changes plus 7 to review went over it
  (`INF-590 ... exceeds the allowed limit of 32767 characters (HTTP 400)`), so
  the ticket was not updated and the lane only said so in the journal. Text over
  30000 characters is now posted as several comments at line breaks, each saying
  "part n of m"; a description that long becomes the first part with the rest
  added as comments. This covers every Jira write, not only the domains ticket.
  The report email was never affected. **Upgrade:** nothing; the next domains
  run updates the ticket.

- **The AppSec weekly no longer says "nothing urgent open" about scans it has
  no counts for.** A week with one counted scan and twelve whose completion
  notices never arrived (the scanner account's notices were being sent from the
  team mailbox and, correctly, not read) was subject-lined as an all-clear. The
  subject and the opening paragraph now say how many scans have counts and how
  many do not: "nothing urgent in the 1 scan(s) with counts; 12 scan(s) have
  none", or "no counts for 12 scan(s)" when there are none at all. A week where
  every scan has counts reads as before. **Upgrade:** nothing.

## 1.5.1 — 2026-11-07

**Upgrade:** pull, then re-run the installer (it pins three more timers to
`FLEET_TIMEZONE`, installs `email-tokens.json` and the `FLEET_MAILBOX_TIME`
drop-in). Set `PROOFPOINT_POD_IPS` (comma separated) if the mail admin lists
PoD addresses in SPF. Nothing else is required.

### Added

- **`fleet-owners list` shows each application's name.** An id says which
  application; the name says which one to a person, so you no longer look it up
  in Qualys. Names are kept beside each entry (a new `app_names` table, created
  on first use in an existing `owners.db`, no schema change), shown by `list`
  and `show`, and never written to `owners.json`, so no lane reads them and
  they decide nothing. `fleet-owners names FILE` fills or refreshes them from a
  `cti-appscan --list-apps` listing; `import` takes them from the file it
  loads. Names come from the scanner, so they are stripped of control
  characters and capped before they reach your terminal.

### Changed

- **One place for what a fleet email looks like.** `internal/emailkit` holds the
  palette, the font and the 640px card, and the pieces every email is built
  from: header band, lead block, severity tiles, section headings, cards,
  callouts and a footer that carries the `FLEET_ATTRIBUTION` credit. (A CSS
  file cannot do this: Outlook ignores linked stylesheets, which is why the
  emails are inline-styled tables.) The application-owner email, the AppSec
  weekly, the domains report, the Patch Tuesday synopsis, `cti-alert` and the
  Go mailer's escalation are all built from it, so the domains report, alerts
  and escalations now carry the attribution line too, and Patch Tuesday and
  alerts are the standard 640px instead of 680. An alert keeps a colour-coded
  header band (red failure, amber hold, green test, navy escalation) and now
  has a lead block with its "WHAT THIS MEANS" paragraph.
  `TestNoLaneDrawsItsOwnPageShell` fails the build when a Go lane writes its
  own header band or page background.
- **The daily digest shares the palette.** The colours and font are one file,
  `internal/emailkit/tokens.json`, which the Go lanes embed and `brief.py` reads
  from `lanes/email-tokens.json` (installed by `install-fedora.sh`); a Go test
  fails when the two copies differ, and a Python test pins `brief.py`'s built-in
  fallback (used if the file is missing) to the file. Change the look in
  `tokens.json`, then `cp` it over the lanes copy.
- **The application-owner emails match the rest of the fleet.** They were a bare
  paragraph; they now use the fleet's layout (navy header band with the org
  name, a lead block coloured by the worst finding, the five severity tiles,
  the attachment and confidentiality notes, a footer) and carry the
  `FLEET_ATTRIBUTION` credit line, linked when `FLEET_REPO_URL` is set. The
  AppSec weekly's footer takes the same attribution. The reading of
  `FLEET_ATTRIBUTION` / `FLEET_REPO_URL` for Go lanes is now one package,
  `internal/attribution`.

### Added

- **Static analysis for the Python and shell.** `task ship` and `task check` now
  run `ruff` (`task lint:py`), `bandit` (`task bandit`) and `shellcheck`
  (`task lint:shell`), the counterparts of staticcheck and gosec for the lanes
  and the bash runners; settings are in `pyproject.toml`. `task test:syntax`
  also parses `checkin-bash-guard`, which its hand-written list had missed. The
  first run found real things: `scout.py` opened `file://` and `ftp://` feed
  URLs, read a feed of any size, and parsed one that declared XML entities (all
  three are refused now, with tests); every `run-*` script sources `fleet.env`
  without telling shellcheck; and `run-mailbox-cleanup` had a mis-joined
  string. Thirteen test `subprocess.run` calls now state `check=False`.
- **AppSec: application owners in a database, `owners.db`, edited with
  `fleet-owners`.** Owners, watchers, `covers=`, `site:` entries and the owner
  lane's allowed domains move out of the hand-edited `app-owners.txt` into
  `/etc/cti-agent/owners.db` (SQLite, root:root 0600), with a history of every
  change and who made it. `fleet-owners` is Python (Go has no stdlib SQLite
  driver and `go.mod` stays empty) and rewrites `/etc/cti-agent/owners.json`
  after every change; `cti-appscan` and `cti-mailer --lane owner` read that
  snapshot through the new `appscan.OwnerSource`, and read `app-owners.txt`
  only while there is no snapshot. An unreadable snapshot stops the owners
  lane. New: `cti-mailer --lane owner --armed`, which `run-appowners` now asks
  instead of reading `OWNER_ALLOW_DOMAINS` itself. The wrapper runs
  `fleet-owners` as root, the one command that does.
  **Upgrade:** pull, reinstall. Nothing changes until you run
  `fleet-owners init` and `import` (RUNBOOK 11f, "Application owners in
  owners.db").

### Changed

- **`task cheatsheet:pdf` uses pandoc and pdflatex, not reportlab.** The
  Python renderer (`scripts/cheatsheet-pdf.py`) is removed, so there is no pip
  library to install. `scripts/cheatsheet-header.tex` wraps long lines in code
  blocks. The task checks for pandoc, pdflatex and the `fvextra` LaTeX package,
  and refuses non-ASCII text in `CHEATSHEET.md`, which pdflatex cannot set.
- **Docs: a laptop-to-production diagram** (`docs/cti-agent-flow.svg`) in
  SECURITY.md under "Build and release gates" and in the README, and
  CHEATSHEET 11a describes the release flow (tag on the personal repo; the
  sync workflow copies it to the company GitHub).
- **`CHECKIN_MODEL` picks the heartbeat's model.** Set it in `fleet.env` to
  an alias (`haiku`, `sonnet`, `opus`, `fable`) or a full `claude-...` id;
  blank keeps the account's default, as before. It is the operator's choice,
  read by `run-checkin` and passed as `--model`; the beat cannot change it.
  A value that is not a model name refuses the beat with an ERROR on the board
  rather than quietly running the default, so weeks of beats meant for one
  model are never silently another. Each beat logs `model: ...` and the
  healthcheck shows the last one. Groundwork for escalating hard problems to a
  stronger model (BACKLOG: "Heartbeat escalation to a stronger model").
- **`fleet-owners sync`: owners.db asks Qualys instead of you.** Bringing
  owners.db in step after adding web apps took a `--list-apps` file, `names`,
  reading for `<- no owner`, and a `set` and `site rm` per app - and `names`
  silently skipped ids not yet in owners.db, so running the steps in the
  documented order lost the new apps' names. `sync` runs `cti-appscan
  --list-apps` itself, through the `cti-agent` wrapper so the scanner runs as
  the service account with `/etc/cti-agent/fleet.env` and never as root (run
  straight from root's empty environment it would have read a `fleet.env` from
  the service account's state directory). It keeps every web app's
  name whether or not it has an owner yet (a new `scanner_apps` table,
  display-only, never in `owners.json`), and reports each thing out of step
  with its command: an app with no owner, a `site:` row a web app now scans,
  a site the domains lane no longer lists, an id Qualys no longer has.
  `--apply` makes only the changes that follow from owners already on file -
  the new web app takes the `site:` row's owner when exactly one unowned app
  matches, and the row goes - each recorded in `history`. It reads a new
  `cti-appscan --list-apps --json` (format `cti-applist/1`: id, name and URL
  host as separate fields), so a web app whose name contains a URL cannot pose
  as scanning a site, and refuses the whole listing if any field is off. It
  acts only where cti-appscan's own coverage check agrees; a `site:` row
  several unowned apps match is kept; and with no domains-lane website list it
  only reports. `names` with no
  file does the same as `sync`; `names FILE` now names every listed app too.
- **The User-Agent names a contact: the fleet's own mailbox.** Since 4 Nov
  www.cisa.gov answers every scout fetch with 403, and the agent was a bare
  `cti-agent-fleet/1.0` that gave CISA nobody to ask. Every fetch from a public
  site - scout and enrich (NVD, EPSS, CISA, the feeds), Patch Tuesday
  (Microsoft and the wrap-ups) and the domains web check - now sends
  `<FLEET_USER_AGENT or the component's name> (+mailto:<GRAPH_MAILBOX>)`. The
  address is read from `fleet.env` at run time, never written into the repo,
  and a malformed one is left out rather than reshaping the header. A
  `(...)` comment of your own in `FLEET_USER_AGENT` replaces the contact. One
  helper in Go (`internal/useragent`) and its mirror in the two lanes, tested
  to agree. It never impersonates a browser.

**Upgrade:** nothing on the box beyond the reinstall; `GRAPH_MAILBOX` is
already required, and `owners.db` gains its `scanner_apps` table on first use.
After adding or removing web apps in Qualys, run `sudo cti-agent fleet-owners
sync`. To try the heartbeat on a cheaper model, add `CHECKIN_MODEL=sonnet` to
`/etc/cti-agent/fleet.env`; the next beat picks it up, no reinstall needed. To ask CISA to allow the fleet, quote the
`x-reference-error` value from a 403 response. To build the cheat sheet PDF on
a Mac: `brew install pandoc`, then a LaTeX with pdflatex (`brew install --cask
basictex`, then `sudo tlmgr install fvextra etoolbox framed`, or MacTeX), and
`task cheatsheet:pdf`. To fill the application names once `owners.db` exists
(the listing must be root-owned): `sudo sh -c 'cti-agent cti-appscan
--list-apps > /root/apps.txt' && sudo cti-agent fleet-owners names
/root/apps.txt`, then `sudo cti-agent fleet-owners list`.

- **The AppSec lane no longer calls Qualys directly.** `cmd/cti-appscan` asks
  the scanner for what it can do through interfaces in `internal/appscan`
  (`Scanner`, `Reconciler`, `AppLister`, `OpenFetcher`, with the existing
  `DetailFetcher` and `RemedyFetcher`), and each is optional: a scanner with
  only some of them is used for those and skipped for the rest. Qualys is named
  in one file, `cmd/cti-appscan/wiring.go`, and `TestOnlyWiringNamesAVendor`
  fails the build if that stops being true. Behaviour is unchanged (the
  scan-list log lines now say "scan list" rather than "WAS scan list").
  **Upgrade:** nothing.

### Fixed

- **The AppSec and domains timers ran on the server's clock.** The owner
  report, the Friday AppSec weekly and the Tuesday domains check were left out
  when the other timers were moved onto `FLEET_TIMEZONE`, so on a UTC server
  they fired four or five hours earlier than the unit files say. They are now
  pinned at `FLEET_APPOWNERS_TIME` (07:15), `FLEET_APPSCAN_TIME` (07:30) and
  `FLEET_DOMAINS_TIME` (08:00). The installer also checks every schedule parses
  and fails the install if one does not. The scout (every 4 hours) and the
  heartbeat are left alone: the hour they run at does not matter. **Upgrade:**
  re-run the installer.

## 1.5 — 2026-11-03

### Added

- **Domains: who each SPF include is for.** The weekly gains an "SPF INCLUDES -
  WHO EACH ONE IS FOR" section and the CSV an `spf_includes_described` column:
  each include/redirect in the domains' own SPF records once, with the vendor
  (SMTP2GO, KnowBe4, Mailchimp, Microsoft 365, and about thirty more) and the
  domains that carry it, unrecognised ones first. `DOMAINS_SPF_VENDORS` adds or
  corrects entries, so the mail admin can answer "do we use this vendor?" from
  the report.
- **Domains: Proofpoint listed by address counts.** `PROOFPOINT_POD_IPS` names
  the PoD addresses some SPF records list instead of the include (to stay under
  the 10-lookup limit); an SPF that lists one is no longer reported as not
  authorising Proofpoint.
- **Operator alerts open with what the problem is.** `cti-alert` emails now
  start with a "WHAT THIS MEANS" paragraph, above systemd's verdict and the
  journal: what the unit does, how it ended, a plain cause when the last error
  matches a known one (expired secret, missing permission, timeout, full disk,
  missing setting), and that error line quoted. A hold or an orchestrator
  escalation leads with its own reason.
- **`scripts/healthcheck.sh`** - one read-only command that says whether the
  fleet is up: failed units, every timer enabled with a next run, code
  root-owned (the rule the heartbeat now enforces), `/etc/cti-agent` modes,
  disk, clock sync, SELinux, Go and Python versions, journal errors since
  boot, the last heartbeat's result, and the budget, board and memory db.
  `--deep` adds `cti-mailer --check`, `mailer.py --check`, `cti-jira --check`
  and a comparison with the latest published commit. Exit 1 on any FAIL.

  **Upgrade:** nothing to install; run it from your clone with
  `sudo ~/cti-agent/scripts/healthcheck.sh`.


- **AppSec: each application's report goes to its owners by email, daily.**
  New runner `run-appowners` and `cti-agent-appowners.timer` (07:15). For each
  scan finished since the last run it fetches the scanner's report of open
  findings (`cti-appreport --deliveries`), redacts the scan account's session
  from it, and mails it with a covering note through the new
  `cti-mailer --lane owner`, which takes its recipients only from the
  application's `app-owners.txt` line (owner To, watchers Cc) and only at a
  domain in `OWNER_ALLOW_DOMAINS`. Scans that did not finish, failed their login
  or reached no host, and applications with no owner, are held and reported to
  the operator once. Each scan is sent once (`state/appowners-sent.json`).
  New flags: `cti-appscan --deliveries-out/--delivered-log/--commit-delivered`,
  `cti-appreport --deliveries/--no-fetch`, `cti-mailer --app-id/--app-name`.
  **Upgrade:** pull, reinstall. Off until you set `OWNER_ALLOW_DOMAINS`; run
  `run-appowners --to-dev` and read a report before enabling the timer
  (RUNBOOK 11f).

- **Mailbox cleanup keeps the fleet's own reports for a week.** They used to be
  archived the day they arrived. `MAILBOX_SELF_MIN_AGE_HOURS` (default 168, 0
  for the old behaviour) holds them in the inbox that long, then archives them;
  the dry run states the grace beside the other two numbers.
- **Domains: the mail gateway's log decides who may be locked down.** With
  `DOMAINS_MAIL_GATEWAY=pod` the weekly domains lane reads the Proofpoint on
  Demand log for the last `DOMAINS_GATEWAY_DAYS` days (1 to 28, default 7),
  aggregates only, through the new `domains.MailGateway` interface (`podgw` is
  the first implementation). A domain the inventory says sends nothing that
  has outbound mail gets a High finding and is not asked to be locked down;
  sending domains with none get an Info; a "sends nothing" domain that only has
  inbound mail passing DMARC as it is also left alone (a service is authorised
  to send as it); outbound domains missing from the inventory get a Medium
  (first 10); inbound mail using our domains is counted, with
  DMARC passed and not passed, as the evidence for `p=reject`. If the read
  fails or is incomplete (token in use, network, byte cap, idle, a connection
  dropped without a close frame, undecodable messages, sender-domain overflow,
  an empty window, or events that do not cover the window) no lock-down action is produced, the actions file
  carries `held`, `cti-jira` files, comments on and resolves nothing (ref
  action `held`), and the report has a Medium "(mail gateway)" finding saying
  why. **Upgrade:** pull, reinstall. The feature is OFF until you add these
  lines to `/etc/cti-agent/fleet.env` (the `POD_*` pair is the same one
  `cti-podprobe` uses; nothing changes without the first line):

  ```
  DOMAINS_MAIL_GATEWAY=pod
  DOMAINS_GATEWAY_DAYS=7
  POD_CLUSTER_ID=<cluster id>
  POD_API_TOKEN=<token>
  ```

  Then run `sudo cti-agent run-domains --to-dev` and look for the
  `[domains] gateway:` lines; a run without them did not use the gateway.
  The read takes roughly 15 to 20 minutes for 7 days. Do not run
  `cti-podprobe` while the weekly runs (one session per token).

- **`cti-podprobe` and `internal/podlog`: a read-only probe of the Proofpoint
  on Demand Log API.** One archived window is read over a standard-library
  WebSocket client and printed as aggregate counts only: events per
  direction, route names, DMARC and SPF results, outbound header-From domains
  and DKIM data, and inbound mail using our domains. It shows what the stream
  holds before the domains lane's mail-gateway half is built. No message,
  address or token is printed or stored; the token is read from the
  environment, never a flag. New settings `POD_CLUSTER_ID` and `POD_API_TOKEN`
  (commented in fleet.env.example). **Upgrade:** pull, reinstall. Nothing
  runs it on a timer. To use it, add the two settings (the token must be the
  fleet's own: one session per token) and see RUNBOOK 11g part 7.

- **AppSec: a Qualys notice from the wrong sender is reported, not lost.** A
  scan-results notice whose sender is not a Qualys address was silently
  dropped. One from the mailbox's own address was dropped earlier still, at
  the self-sent skip. Seen on 2026-11-02: a scanner account whose notification
  sender is `cybersecurity@`. It is still not parsed or archived (the sender
  check is what keeps a forged notice out), but the run now logs a warning
  that names the sender and says what to fix in Qualys. **Upgrade:** nothing.
  If the warning appears, change that Qualys user's notification sender.

- **AppSec: more of the notification is read.** The application-status link's
  web app id (kept as `NoticeAppID`: it tells two runs of one application
  apart without the scan list, and the scan list's id still wins, with a
  warning if the two disagree), hosts scanned and active, launch type and
  account, option profile, duration, the links-crawled delta, the comparison
  scan's reference, the first-scan marker, and the sensitive-content and
  information-gathered counts. In the weekly: a scan where no host answered is
  a SCANNER FAULT (`[UNREACHABLE]`) rather than a clean row, and an OPEN NOW
  row is annotated when the scan is a first scan with no baseline, was run by
  hand, or found sensitive content. Run titles ending "Biweekly Run #N" now
  lose the suffix like Weekly/Monthly ones. **Upgrade:** nothing.

- **The daily ignores Qualys's weekly Knowledge Base mail.** "Latest
  Vulnerabilities Added to the Knowledge Base" lists thousands of CVEs (5,292 on
  2026-11-02); the digest tried a live Qualys lookup for each at about 3.5 s,
  hit the one-hour limit and sent nothing. New `DIGEST_SKIP_SUBJECTS`
  (case-insensitive substrings; unset = that mail; empty = skip nothing). Skipped
  mail is named in the log and stays in the mailbox. Matching is on the subject
  only, so confirm the real subject contains "latest vulnerabilities added" or
  "added to the knowledge base". **Upgrade:** nothing; set the variable only if
  other bulk mail needs the same treatment.

- **The domains lock-down ticket can live in another Jira project.** New
  optional `JIRA_DOMAINS_PROJECT_KEY` and `JIRA_DOMAINS_ISSUE_TYPE` send only
  the weekly domains ticket (INF, for IT); unset, it follows `JIRA_PROJECT_KEY`
  and nothing changes. The write gate checks that project, and the digest's
  FLEET TICKETS still lists the ticket from there. A hand-made ticket is
  adopted only if it carries the labels `cti-agent` and `cti-domains-lockdown`.
  **Upgrade:** nothing unless you want INF; see the RUNBOOK ("Filing the
  lock-down ticket in another project").

- **The daily names Sev5s held for approval.** A Sev5 that is neither on KEV nor
  CVSS 9.0+ is still not filed by the scheduled run (the rule is unchanged), but
  the digest now has a "HELD FOR APPROVAL" section with each CVE, its host count
  and the `cti-jira --from-enriched <file> --for-real --approve` command. Before,
  the only trace was a journal line (CVE-2026-111497, 2026-10-27). `cti-jira`
  records them as `held` in the `-tickets.json` map; `brief.py` renders them.
  **Upgrade:** pull and reinstall; nothing to configure.

- **AppSec closes the ticket of a deleted web app.** When a Qualys WAS web app
  is deleted, the weekly `cti-jira --appscan-tickets` closes its open ticket
  with a comment. Guards: only when `cti-appscan` fetched the complete web-app
  list that run (`scannerApps` in the `--tickets-out` file); only open tickets
  labelled `cti-appscan` and `cti-appscan-<numeric id>` that carry the fleet's
  state property (name-keyed apps never); the list must agree with that run's
  scans and the tickets file be under 24 hours old; at most 3 per run and never
  most of the open queue, more would-be closures close none and warn (it looks
  like lost scanner visibility); a full search page (100) skips. Gated by
  the new `JIRA_ALLOW_CLOSE` (project keys, empty = never, independent of
  `JIRA_ALLOW_CREATE`) and `--for-real`. The transition is chosen by its
  destination status category (Done); `JIRA_CLOSE_TRANSITION` picks among
  several; one needing another required field is refused. Needs the Jira
  permission "Transition issues" (`--check` lists it when the gate is set).
  `--appscan-close-test KEY` rehearses on a `--appscan-test` ticket only. Closing
  is reversible; a returning app gets a new ticket linked to the closed one.
  The domains lane is unchanged.

- `cti-jira --appscan-comment-probe KEY` (with `--appscan-tickets` and
  `--appscan-test`): posts the weekly comment for one application onto an
  `--appscan-test` ticket and, if the gateway refuses it (the firewall's HTTP 403
  page seen on 2026-10-30), bisects it by line to name the refused text. Preview
  unless `--for-real`; refuses any ticket that is not a test ticket; at most 80
  comments.

### Changed

- **AppSec: no Jira tickets unless `WAS_TICKETS=1`.** The help desk does not
  want AppSec tickets in CR, and many owners are not in Jira. `run-appscan`
  no longer files or comments on application tickets by default.
  **Upgrade:** nothing, unless you want tickets kept: then add `WAS_TICKETS=1`.
  Close the existing AppSec tickets in CR by hand.

- **One footer for every lane.** The daily and weekly briefs, Patch Tuesday and
  domains emails now end with "Generated by the `<FLEET_ORG>`" instead of
  "Generated by the `<FLEET_ORG>` CTI agent fleet", so setting
  `FLEET_ORG="CR Agent Fleet"` gives the same name in every header and footer.
  `FLEET_ATTRIBUTION` still overrides it.
- **Cheat sheet: retiring a website.** Section 11 says to delete the Qualys web
  app; the Friday run closes its ticket.

**Upgrade:** pull, reinstall. Nothing is required for closing: it stays off
until you grant the service account "Transition issues" in the project, run
`cti-jira --check`, and set `JIRA_ALLOW_CLOSE=<project key>` in fleet.env;
rehearse with `--appscan-close-test` first. To get "CR Agent Fleet" on the first line of the
briefs, set `FLEET_ORG="CR Agent Fleet"` in `/etc/cti-agent/fleet.env`. Note that
it also renames the AppSec, domains and Patch Tuesday headers.

### Fixed

- **Mailbox cleanup ran before the digest.** `install-fedora.sh` moved the
  digest, weekly and Patch Tuesday timers onto `FLEET_TIMEZONE` but not the
  mailbox timer, so on a UTC server cleanup fired at 07:00 UTC (02:00 Eastern),
  four hours before the 06:00 Eastern digest. It found no CTI mail processed
  "today" and archived nothing, every day, while still deleting auto-replies.
  The mailbox timer is now pinned too, at `FLEET_MAILBOX_TIME` (default
  07:00:00). Re-run the installer to apply it.

- **The digest and weeklies were never archived.** `mailer.py` sent them
  without the signed `X-CTI-Agent-Sent` header the Go lanes add, so cleanup,
  which only archives our own reports on a verified signature, left every one
  in the inbox. `mailer.py` now signs them (the same HMAC as
  `internal/graph/selfsign.go`, pinned by a golden-value test). Reports sent
  before this change stay unsigned and have to be filed by hand.

### Security

- **Fixed issues found by PrimeSec AI:**
  - Attack vector 10786586 (High) - generic installer leaves unattended
    fleet code and tool policy service-account-writable. Fixed by the
    heartbeat entry below.
  - Attack vector 10786439 (High) - advisory text steers the orchestrator
    into overwriting CLAUDE.md, the board and the findings database under
    FLEET_HOME. Fixed by the heartbeat entries below: no file-edit tools, a
    root-owned working directory and instructions, the Bash guard, and
    bounded board and database grants.
  - Attack vector 10786503 (High) - subject-line prompt injection makes the
    heartbeat write fleet.env, which every timer-driven wrapper then
    executes as bash (generic install layout). Fixed by the same entries:
    the beat cannot edit files, the generic layout is retired, and
    `fleet.env` is `root:ctiagent` `0640` on the only supported layout.
  - Attack vector 10786525 (High) - wrapper `$1` path traversal to arbitrary
    execution and fleet.env disclosure as ctiagent. Fixed by the
    `cti-agent` wrapper entry below.
  - Attack vector 10786546 (High) - forged automatic-reply headers trigger
    unowned mailbox deletion. Fixed by the auto-reply entry below.
  - Attack vector 10786576 (High) - caller-selected Go toolchain can exclude
    code from `gosec` scanning. Fixed by the `GOSEC_GOTOOLCHAIN` entry below.

- **`sudo cti-agent` runs fleet commands by name only.** The wrapper joined
  its first argument onto `/opt/cti-agent/bin/` as given, so
  `sudo cti-agent ../../../../usr/bin/env` ran `env` as the service account
  with `fleet.env` loaded, printing every secret, and `../../bin/bash` was a
  shell as an account meant to have none. It now refuses (exit 2, before
  `sudo -u`) anything that is not letters, digits, dots and dashes, or not a
  regular, non-symlink file in `bin/` (or `lanes/` for the `.py` lanes).
  Only reachable by someone with sudo rights to the wrapper, so the operator
  already; still worth closing for a narrower sudoers rule.

  **Upgrade:** re-run `install-fedora.sh`, which rewrites
  `/usr/local/bin/cti-agent`.

- **Auto-generated mail is no longer taken for an out-of-office reply.**
  `IsAutoReply` also accepted any `Auto-Submitted` value merely containing
  "auto" when `X-Auto-Response-Suppress: All` was present - which takes in
  `auto-generated`, the value RFC 3834 uses for system notifications and the
  code's own comment said must never be deleted. A vendor or platform
  notification carrying both headers went to Deleted Items ahead of every
  ownership, hold and age check. Only the RFC reply values (`auto-replied`,
  `auto-notified`) count now; out-of-office mail that declares only
  `auto-generated` is still caught by its subject, and that path archives
  instead of deleting when the digest took a CVE from the message. A sender
  who forges `Auto-Submitted: auto-replied` on their own message can still
  have it moved to Deleted Items (recoverable); they cannot do that to anyone
  else's mail. The cleanup now decides on the live headers only, not on the
  auto-reply verdict stored in a processed record, so records the old binary
  wrote cannot delete a notice the new rule keeps.

  **Upgrade:** none beyond the usual reinstall (rebuilds `cti-mailbox`,
  `cti-agent`, `cti-appscan`).

- **`GOSEC_GOTOOLCHAIN` cannot hide code from gosec.** With the override set,
  `task gosec` now lists packages and files (`GoFiles`, `CgoFiles`,
  `IgnoredGoFiles`) under both the current Go and the override, and refuses,
  printing the difference, unless they match. A file behind a build
  constraint only the newer Go honours would otherwise be built, tested and
  shipped but never read by gosec, which would still report `Issues: 0`. A
  package that fails to load under either toolchain (`go list -e` exits 0 and
  still lists its files) is refused too.

  **Upgrade:** nothing; `GOSEC_GOTOOLCHAIN=go1.26.9 task ship` now prints
  "same packages and files ... - checked" before gosec runs.

- **The heartbeat can no longer edit files, and refuses to run code it could
  edit.** A PrimeSec scan found two things that were unsafe together. The beat
  ran `claude` with `--permission-mode acceptEdits`, which auto-approves file
  edits, and the generic `install.sh` left the fleet's runners and tool
  policy owned by the service account. A beat steered by a hostile advisory
  or mail could have rewritten `run-checkin` or a granted binary, and every
  later run would have executed the change with the fleet's credentials.
  - `run-checkin` now uses `--permission-mode default` with
    `--disallowedTools "Edit,Write,NotebookEdit"`. Nothing in `/checkin`
    writes a file, so nothing is lost; the beat keeps its read-only file tools
    for `reports/` and logs.
  - On Linux `run-checkin` fails closed: it exits 1, before posting to the
    board or starting `claude`, unless it, its directory, `$FLEET_CODE`,
    `$FLEET_CODE/bin` and each granted binary are root-owned, not group- or
    world-writable, and not writable by the running account. The unit's
    `OnFailure` alert notifies the operator. On macOS the check is skipped
    with a log line.
  - `fleet-kit/install.sh` and `fleet-kit/fleet/systemd/` are removed.
    `install-fedora.sh` (code in `/opt/cti-agent`, `root:root` `0755`) is the
    only installer. The docs and man pages no longer describe the generic
    layout.
  - Found by the follow-up review: on Linux the beat now uses only a
    root-owned `claude` (`CLAUDE_BIN`, `/usr/bin/claude` or
    `/usr/local/bin/claude`) and checks it like the rest of the code. It used
    to look in `~/.local/bin` first, which is the service account's own HOME.
    `journalctl` and `systemctl list-timers` are granted by absolute path
    (`/usr/bin/...`), so a same-named binary earlier on `PATH` gets nothing.
    `fleet-db` runs as `/usr/bin/python3 -sE`, so `PYTHON*` variables and the
    account's user site-packages cannot load code into it.

  **Upgrade:** on the Fedora box, check `command -v claude` first. If it is
  under `/var/lib/cti-agent/.local/bin`, install the dnf package
  (`sudo dnf install claude-code`, repo in `install-fedora.sh`) and remove the
  per-account copy, or the heartbeat refuses to start. Then pull and
  reinstall with `install-fedora.sh` as usual. After the first beat,
  `journalctl -u cti-agent-checkin.service -n 30 --no-pager` should show
  `disallowed tools: Edit,Write,NotebookEdit` and no `REFUSING to start`.
  Anyone still on an `install.sh` layout must move to `install-fedora.sh`: the
  heartbeat now refuses to start there.

- **Nothing the heartbeat reads its instructions from is writable by its
  account, and its last write and outbound-request paths are closed.** The
  review after the fix above found the beat could still persist a change or
  widen its reach without editing code:
  - **Instructions and settings.** `CLAUDE.md` and the skills were installed
    in `/var/lib/cti-agent`, owned by `ctiagent`, and the beat started there,
    so Claude Code also loaded settings, hooks and MCP servers from a
    directory the account owns. They now live in `/opt/cti-agent/orchestrator`
    (`root:root`, `0644`/`0755`) and the beat starts there, with
    `--setting-sources project`, a root-owned
    `--settings /opt/cti-agent/checkin-settings.json` (one guard hook, see below; no
    project MCP servers, edit and web tools denied) and `--strict-mcp-config`. File
    tools may read `reports/`, `logs/` and `archive/` under `$FLEET_HOME`.
  - **Steering audit.** `run-checkin` refuses to beat (exit 1, board ERROR)
    when Claude Code files nobody installs are in the account's reach:
    `~/.claude/{CLAUDE.md,skills,commands,agents,hooks,rules,...}`,
    `~/.mcp.json`, extra settings in the orchestrator dir, or a
    `~/.claude/settings.json` / `~/.claude.json` that sets hooks,
    permissions, MCP servers, env or allow rules. Its integrity check now
    covers every `$FLEET_CODE/bin/*` entry, the settings file and the
    orchestrator files. `run-checkin --audit` runs the checks alone.
  - **journalctl.** `Bash(/usr/bin/journalctl:*)` allowed
    `--cursor-file=PATH`, which overwrites `PATH` as the account
    (`state/budget.json` resets the quota). The grant is now
    `$FLEET_CODE/bin/fleet-journal`, a root-owned wrapper that accepts only
    `-u cti-agent-*`, `--since`, `-n` and `--no-pager` (new man page).
  - **systemctl list-timers and cti-alert (H2, hardening review).** The
    grant `Bash(/usr/bin/systemctl list-timers:*)` accepted `--host=user@box`
    and `--machine`, which run the query over ssh or into containers, so a
    steered beat could make outbound ssh connections from the box. The grant
    is now `$FLEET_CODE/bin/fleet-timers`, a root-owned wrapper that accepts
    only `--all` and `cti-agent-*` patterns, passes them after `--`, defaults
    to `cti-agent-*` and exits 2 on anything else (new man page). `cti-alert`
    had the same hole through `--unit=--host=...`: it now refuses (exit 2) any
    unit not matching `^cti-agent-[A-Za-z0-9@._-]+$` and calls
    `/usr/bin/systemctl show ... -- UNIT` and `/usr/bin/journalctl
    --unit=UNIT` by absolute path.

    **Upgrade:** pull and re-run `install-fedora.sh`. It installs
    `fleet-timers` and rebuilds `cti-alert` (the binary is built on the box,
    so the fix is not in place until the installer has run). `run-checkin
    --audit` should pass, and the next beat's allowed tools show
    `fleet-timers`.
  - **Beat commands cannot carry shell syntax, and four grants are
    narrower (internal review).**
    - A new PreToolUse hook on Bash, `$FLEET_CODE/bin/checkin-bash-guard`
      (`python3 -I`, named in `checkin-settings.json`, which now has
      `disableAllHooks: false` and this one hook), blocks (exit 2) any beat
      command containing `<` `>` `|` `;` `&`, a backtick, a newline or CR
      anywhere, and, outside single quotes, `$` (any expansion, plain `$NAME`
      included: the beat's environment carries `fleet.env`, so
      `$CLIENT_SECRET` could reach the board or a `cti-alert` mail), `*`, `?`,
      `[` and `~`. A leading `NAME=value` is blocked too. Single-quoted text
      is literal, so `'cti-agent-*'` still works; the beat types absolute
      paths, never `$FLEET_CODE`. It fails closed on unreadable input. A prefix
      grant can therefore never become a redirect-to-file write, run a
      substituted command or leak a secret.
    - On Linux `run-checkin` refuses to start if the guard is missing, if the
      settings do not parse to `disableAllHooks: false` with a Bash
      PreToolUse command hook at `$FLEET_CODE/bin/checkin-bash-guard`, or if
      piping a redirect payload through the guard does not exit 2. A hook
      whose command is missing, or a guard whose python is missing, would
      otherwise fail open.
    - The `fleet-board` grant is `say`, `read`, `tail`, `resolve` and
      `expire`. Not `post` (it names its own sender, so a beat could sign as
      `@operator` or `@systemd`) and not `prune` (a regex; `prune .` empties
      the board, ERROR lines included). The beat still tidies the board each
      beat: `resolve <id>` archives the `id=<id>` line and its `re:<id>` lines
      (whole words, so q17 does not take q170) and `expire <days>` (2-365)
      archives older lines, keeping ERROR lines 7 days whatever is passed and
      lines with no timestamp. `say <to> <kind> <body>` posts as `@you`.
      `read` now requires an `@name` handle. `fleet-board post` exits 2 on a
      handle that is not `@name` from `[A-Za-z0-9._-]` (32 at most) or a kind
      that is not upper-case letters and digits (16 at most); a newline in a
      handle used to forge a second board line. Control characters are
      stripped from post bodies.
    - The `cti-budget` grant is `status` only; `record` and `check` are
      `run-checkin`'s.
    - `cti-kev --enriched PATH` accepts only a regular file named
      `enriched-*.json`, symlinks resolved, and with `FLEET_HOME` set only one
      directly in `$FLEET_HOME/state`. It used to open any file the account
      could read.

    **Upgrade:** re-run `install-fedora.sh`, which installs the guard and
    rebuilds `cti-kev`. After the first beat, `journalctl -u
    cti-agent-checkin.service -n 40 --no-pager` should show no `REFUSING to
    start`. Free-pattern `fleet-board prune` is now the operator's alone. A `checkin-bash-guard:` line in a beat log means the guard blocked
    a command; that is expected, not a fault.
  - **cti-patchtuesday.** `--dry-run` (granted with any arguments) now
    refuses `--url-msrc` (except `none`), `--url-bleeping`, `--url-qualys`
    and `--drop-dir`, so a beat cannot make the box fetch an arbitrary URL or
    read an arbitrary folder, and refuses a `--dry-run` that a later
    `--dry-run=false` turns off (the flag package lets the last one win, so
    that matched the grant and was a real run: `--mark-sent`, `--json PATH`
    writes, any URL). The operator's by-hand runs without `--dry-run` are
    unchanged.
  - Claude Code's auto-memory is off for the beat
    (`CLAUDE_CODE_DISABLE_AUTO_MEMORY=1`), and the installer's quarantine
    will not follow a symlinked `~/.claude` onto the root-owned files.

  **Upgrade:** pull and re-run `install-fedora.sh`. It installs the
  orchestrator directory and settings file, and moves the old
  `/var/lib/cti-agent/CLAUDE.md`, `.claude/skills` and any planted Claude Code
  files into `/etc/cti-agent/quarantine/<time>/` (nothing is deleted). If you
  had edited the old `CLAUDE.md`, compare it with the diff command the
  installer prints and apply your edits to
  `/opt/cti-agent/orchestrator/CLAUDE.md`. The Verification block must show
  `run-checkin --audit` passing; until the installer has run, the heartbeat
  refuses to start. After the next beat,
  `journalctl -u cti-agent-checkin.service -n 30 --no-pager` should show
  `using /usr/bin/claude in /opt/cti-agent/orchestrator` and `fleet-journal`
  in the allowed tools.

---

## 1.4 — 2026-10-25

### Changed

- **`cti-jira` also files CVSS 9.0+ findings:** a PRESENT CVE now earns a
  ticket when it is on CISA KEV, rated Sev5, **or has a CVSS base score of
  9.0 or more** (`CriticalCVSS`, CVSS's own Critical band). CVSS 9.0+ tickets
  file automatically like KEV ones (no `--approve`), unassigned for triage,
  with the extra label `cvss-critical` and ", CVSS 9.8"-style text in the
  summary. A non-KEV Sev5 below CVSS 9.0 still waits for `--approve`. Why:
  CVE-2025-27918 (CVSS 9.8, not on KEV, low EPSS) ranked Sev4 and got only a
  digest line for two weeks, with no ticket.

- **The AppSec weekly is named for the organisation:** "<FLEET_ORG> AppSec
  Weekly" in the heading, title and subject (was "CTI AppSec Weekly" /
  "CTI Fleet AppSec"), and the footer reads "Generated by the <FLEET_ORG>
  Agent Fleet AppSec lane." Mail rules matching the old subject need updating.

- **Weekly lanes spread across the week:** the domains weekly moved from
  Monday 08:00 to Tuesday 08:00 and the AppSec weekly from Monday 07:30 to
  Friday 07:30. The weekly digest stays Monday 07:00. Domains runs before
  AppSec because AppSec's NOT SCANNED check reads the website list
  run-domains writes; Friday because the weekly WAS scans finish by Thursday.

### Fixed

- **The AppSec lane called the Qualys WAS API twice per run.** `run-appscan`
  got its subject line from a second `cti-appscan --subject-only`, a full
  re-run that re-read the mailbox and repeated every scanner call - double the
  load against the rate limit, and log counts that disagreed. The subject now
  comes out of the one run (`cti-appscan --subject-out`).

- **AppSec read the Qualys notices as Graph's plain-text conversion**, which
  ran every field onto one line and dropped the report link, so no scan
  matched the WAS scan list and every application was left alone.
  `cti-appscan` now reads the HTML body the parser was written for (the
  digest and mailbox cleanup still read text), splits re-written layouts
  (table rows, `<br>` with attributes, spaced hidden preheaders) into fields,
  and claims a notice as read only when its scan reference is well-formed.

- **The domains email now names its Jira lock-down ticket.** `run-domains`
  filed the ticket after the email had gone, so the report never said which
  ticket IT was working from. The ticket is now filed or updated first
  (`cti-jira --domains-actions --ref-out`) and its key, status and link are
  stamped beside the DNS changes (`cti-domains --ticket-slot`,
  `--stamp-ticket`): "filed", "list changed, added as a comment", "already
  has this list", "nothing left - it can be closed", or "NOT updated this
  run - why". A dry run or `--to-dev` says what it would do. Jira trouble
  still never stops the email. Only an https Jira browse link for that key
  is put in the email.

### Added

- **How the scanner found it, on the ticket.** The AppSec open-findings search
  is now verbose (100 per page, response capped at 64 MB). Each application
  ticket shows one place in full - request, payload, access path and a response
  excerpt in a `{noformat}` block - and the attached file shows every place.
  Request headers are never read and `Cookie`/`Set-Cookie`/`Authorization`
  lines are redacted. Evidence does not change a ticket's fingerprint.

- **`INTERFACES.md`.** One page listing every Go interface the fleet is built on
  (`LookupProvider`, `appscan.Provider` and its capability interfaces,
  `Registrar`, `Resolver`), how complete each is, the places where a command
  still calls the Qualys client directly, and where new interfaces could go.
  The proposals are on the backlog. **The README is now the front page:** its
  design decisions, binaries table and project layout moved to
  `ARCHITECTURE.md`, its lookup-provider and AppSec boundary sections moved into
  `INTERFACES.md`, and its backlog became `BACKLOG.md`. Documentation only.

- **Recurring AppSec tickets link back to the last closed one:** a new
  application ticket now names the application's most recent closed ticket
  ("Recurring: ... previous ticket, KEY, is done"), says how many of its
  findings were on that ticket when it was last updated, and is linked to it
  ("Relates"). The preview shows the note and a "would link to" line. Best
  effort: a failed search or link is logged and the ticket is still filed.
  `cti-jira --check` now lists LINK_ISSUES. **Upgrade:** grant the Jira API
  account "Link issues" on the project; otherwise the link is skipped and
  logged.
- **Rehearse an AppSec ticket before Friday:** `cti-jira --appscan-tickets`
  previews now end each would-create and would-comment with the attachments
  ("would attach appscan-DATE.txt (N KB)", the scanner report or "no scanner
  report to attach"). `--appscan-test <web-app id>` files (with `--for-real`)
  ONE "[TEST]" ticket for that application, labelled `cti-agent-test` only,
  unassigned, no component or watchers, nothing in state, with the findings
  text and report attached; `JIRA_ALLOW_CREATE` applies. `run-appscan --to-dev`
  with `WAS_ATTACH_REPORT=1` now fetches the reports so the preview file names
  each attachment and size (`--dry-run` does not). **Upgrade:** reinstall;
  nothing to configure.

- **One Jira ticket per application, assigned to its owner, with the fix.**
  The AppSec weekly now keeps one live ticket per application
  (`cti-jira --appscan-tickets`, filed before the email goes): every active,
  confirmed finding of Qualys severity 5-3, grouped by QID with every URL and
  parameter, and for each the **risk, what the scanner found and how to fix
  it** from the Qualys KnowledgeBase entry for the QID (the WAS finding itself
  carries none of that). Assigned to the owner in
  `/etc/cti-agent/app-owners.txt` - looked up in Jira by email, never guessed;
  unlisted means unassigned, and the email says so. Commented only when the
  findings change, told once when nothing is left, left alone the week a scan
  was incomplete, failed to log in, or its detail could not be fetched. The
  weekly email gains a JIRA TICKETS section and a one-line fix under each new
  finding. Dry runs and `--to-dev` preview only.
- **`cti-appscan --list-apps`** prints a complete `app-owners.txt` from every
  web app defined in Qualys WAS, keyed on web-app id: owners already on file
  kept, new apps with an `OWNER@example.com` placeholder (refused by the
  parser until replaced), stale lines listed. The weekly email names any web
  app with no owner.
- **Coverage check: live websites with no web application scan.** The domains
  lane writes our live websites (`cti-domains --websites-out`,
  `state/domains-websites.json`; redirects, registrar landers, parked pages
  and the new `landing` inventory marker left out). The AppSec weekly lists any
  that no Qualys WAS web app points at under NOT SCANNED, and `--list-apps`
  adds them as `site:<domain>` lines in `app-owners.txt` for whoever should get
  the scan set up.
- **Staging copies that stand in for production.** `covers=<host>` on a web
  app's line in `app-owners.txt` says that web app - typically a staging copy
  such as a WP Engine `*.wpenginepowered.com` install - is scanned instead of
  the production site. The production site moves from NOT SCANNED to a new
  COVERED VIA STAGING section ("production not scanned directly"), the web
  app's ticket says the fix goes into the code and is then deployed, and
  `--list-apps` keeps `covers=` and flags staging-looking web apps that have
  none. RUNBOOK 11f covers what a stand-in does not test and recommends
  password-protecting the staging copy and adding a non-intrusive scan of
  production.
- **Watchers on application tickets.** An optional
  `watchers=a@example.com,b@example.com` field (max 10, any field order) on a
  line in `app-owners.txt` adds each as a Jira watcher on that application's
  ticket, on create and on every weekly comment (idempotent). Looked up by
  email like the owner; one not found, invalid or refused is logged and
  skipped, never blocking the ticket. The owner field stays one email.
  `--list-apps` keeps `watchers=` on lines with a real owner.
- **Scoped Jira API token support (`JIRA_CLOUD_ID`).** Optional. Set it and
  Jira API calls go through `https://api.atlassian.com/ex/jira/<cloud id>`,
  which an Atlassian scoped token on a service account requires (three scopes:
  `read:jira-work`, `write:jira-work`, `read:jira-user`); email links still use
  `JIRA_BASE_URL`. UUID only. Unset changes nothing. `cti-jira --check` now
  also prints each Jira permission the fleet uses as ok or MISSING, writing
  nothing. RUNBOOK 11c has the setup, switch and rollback.
- **`cti-appreport`: the scanner's own report on each AppSec ticket.** New
  command (`sudo cti-agent cti-appreport ...`) that fetches the DAST scanner's
  per-application report - Qualys WAS: create, poll, download as HTML_ZIPPED,
  delete - for `cti-jira --appscan-reports DIR` to attach when a ticket is
  filed or its findings change. The ticket text says it is attached and that
  it contains scan-account session cookies. `run-appscan` does this when
  `WAS_ATTACH_REPORT=1` (default **off**) on a real run: a `cti-jira` preview
  decides which applications need one, `cti-appreport --tickets --only-ref`
  fetches only those, `cti-jira --for-real --appscan-reports` attaches, and the
  reports directory is deleted. Never fatal. Files 0600, directory 0700. The
  scanner is chosen by `APPSCAN_REPORT_PROVIDER` (default `qualys-was`) behind
  the Go interface `appscan.ReportFetcher`, so Invicti or Wiz is a package and
  one case. Flags for testing against a live account: `--list-ids` (the
  application ids from the last weekly run's tickets file; no API calls), `--check`,
  `--dump-request`, `--request-file`, `--probe-findings` (output passes through
  `Redact()`, which strips Cookie, Set-Cookie and Authorization). The live
  Qualys Report API element names have **not** been verified yet; that is what
  the probe sequence in RUNBOOK 11f is for.
- **Qualys API rate limiter (`internal/qualysrl`).** The WAS client used by
  `cti-appscan` and `cti-appreport` now reads Qualys's `X-RateLimit-*` and
  `X-Concurrency-Limit-*` headers on every response, waits out a short
  refusal, and gives way when only `QUALYS_RL_RESERVE` calls (default 5) are
  left, so the optional report work never starves the VM lane or KnowledgeBase
  lookups. `QUALYS_RL_MAX_WAIT` (default 5m) is the longest it sleeps; longer is
  an error. It follows limit increases automatically: nothing to change when
  the Qualys contract raises limits. The VM-lane client is not wired to it.
- **AppSec tickets list potential Critical and Urgent findings.** The
  scanner's unconfirmed (POTENTIAL) findings of severity 4 and 5 now appear in
  their own "POTENTIAL - please verify" section under a callout saying they are
  deliberately listed, not confirmed, and that not confirmed does not mean not
  there. Each line reads "POTENTIAL <sev> - unconfirmed, please verify", and the
  summary and header count them separately ("To verify: ..."). Potential
  Serious and below are still left out. A finding that moves between potential
  and confirmed counts as changed, so its ticket is told.
- **`cti-jira --appscan-tickets` preview honours the write gate.** With
  `JIRA_ALLOW_CREATE` closed, a preview now reports `gate-closed` instead of
  `would-create`/`would-comment`, so no scanner report is fetched for a ticket
  the real run would not touch.

### Upgrade

Pull, reinstall (or, if you only copy the timers, `sudo systemctl
daemon-reload`) so the new timer days take effect: domains now Tuesday 08:00,
AppSec Friday 07:30. Check with `systemctl list-timers --all 'cti-agent-*'`.
Then:

1. Create `/etc/cti-agent/app-owners.txt` from the scanner's list:
   `sudo cti-agent cti-appscan --list-apps > /tmp/app-owners.txt`, replace
   every `OWNER@example.com`, then install it mode 0640 root:ctiagent
   (RUNBOOK 11f has the commands).
2. Give the Jira API account the **Browse users and groups** permission, or
   every ticket is filed unassigned. Using `watchers=` (optional, no action
   otherwise) also needs **Manage watcher list**.
3. `sudo cti-agent run-appscan --to-dev` to preview the tickets, then let
   Monday's run file them.
4. Optional: nothing to do unless you switch to a scoped Jira token (RUNBOOK
   11c, "Using a scoped service-account token").
5. Rebuild and install (`install-fedora.sh`): there is a new binary,
   `cti-appreport`. Nothing else to configure.
6. `WAS_ATTACH_REPORT` is **off by default**; the lane behaves as before until
   you set `WAS_ATTACH_REPORT=1`. Run the probe sequence first (RUNBOOK 11f,
   "Attaching the scanner's report": `cti-appreport --check`, `--dump-request`,
   one report with `--keep` then without, `--probe-findings`), because the
   Report API field names are not yet verified against a live account. The
   Qualys account needs permission to create WAS reports.
7. CVSS 9.0+ ticketing: nothing to configure. CVEs already past their first
   daily are not re-read by the daily, so a one-off backfill picks them up:
   `sudo cti-agent fleet-db rollup --days 30 | sudo -u ctiagent sh -c 'umask
   077; cat > /var/lib/cti-agent/state/rollup-backfill.json'`, then
   `sudo cti-agent cti-jira --from-enriched
   /var/lib/cti-agent/state/rollup-backfill.json` (preview), the same with
   `--for-real`, then `sudo rm -f /var/lib/cti-agent/state/rollup-backfill*.json`.
   The file goes in the state directory, owned by the service account,
   because `cti-agent` runs every command as that account - a 0600 file of
   yours in /tmp is unreadable to it. Only CVEs the
   scanner still finds today are filed, and a CVE that already has a ticket is
   updated, not filed again. Existing tickets keep their summary and labels.
8. **Existing AppSec tickets will get one comment** on the next run listing the
   newly included potential Critical and Urgent findings (the findings
   fingerprint now includes them). That is expected, not a fault.

## 1.3.2 — 2026-10-19

### Changed

- **Automatic replies always go to Deleted Items.** The mailbox cleanup only
  deleted an out-of-office when the digest had recorded reading it, checked
  only its headers, and skipped the whole run on a day with no CTI email - so
  replies arriving after the morning read, from systems that omit the
  auto-reply headers, or on a quiet day stayed in the inbox for good. Now an
  automatic reply is deleted read or not, recognised by its headers **or** a
  subject that starts `Automatic reply:`, `Out of Office:`, `Autoreply:` and similar
  variants, on every run. Anyone can title a message that way, so a
  subject-only match no lane has read yet waits `GRAPH_LOOKBACK_HOURS` for
  the digest, and one the digest took a CVE from is archived instead.
  Deleted Items is recoverable; nothing purges.
- **Mail is archived once the lane that owns it has seen it.** Qualys WAS scan
  notifications used to stay in the inbox forever: the digest reads them and
  finds no CVE, and the AppSec weekly that reports on them recorded nothing.
  `cti-appscan --seen-out` / `--commit-seen` now record the notices a weekly
  covered, only after a real send (`state/processed-appscan.json`), and the
  cleanup archives them after the usual grace. Only notices that parsed are
  claimed, and the Qualys sender check now matches the address's domain
  exactly - it was a substring test on "Name <address>", which a display
  name could satisfy. Mail no lane owns - reported phish, Defender alerts,
  colleagues - is still left alone.
- **The cleanup looks back 14 days, not 3** (`MAILBOX_LOOKBACK_HOURS` default
  336, was 72), so a weekly lane's mail is still in view when it is
  archived. `cti-mailbox --lookback 720h` sweeps further for a one-off.
- **Domains: Proofpoint on Demand, from DNS.** A new weekly section, on when
  any domain's MX is on PoD: domains NOT YET ON THE GATEWAY (acquisitions
  whose mail is still at Microsoft 365, Google or another system, named, with
  how many weeks), MX on another organisation's PoD tenant (High), senders
  whose SPF does not authorise PoD (send route unconfirmed), and leftovers
  after a move (another mailbox provider still in SPF, a Google DKIM key).
  The tenant is learned from the MX records only when one has a strict
  majority (otherwise the check is off and the log says to pin it with
  `PROOFPOINT_POD_TENANT`); nested SPF includes count.
  No credentials. The PoD Log API half stays on the backlog.

### Fixed

- **`install-fedora.sh` was not executable.** A commit on 2026-10-12 dropped
  its executable bit (and those of `run-digest`, `run-patchtuesday`,
  `run-mailbox-cleanup`, `dev-run`, `brief.py`, `mailer.py`), so
  `./fleet-kit/install-fedora.sh` answered "Permission denied". The box's
  installed runners were unaffected (the installer copies them 0755). Bits
  restored, and a lane test now fails on any script git does not record as
  executable.

### Upgrade

Pull, reinstall. Then, in `/etc/cti-agent/fleet.env`:

```bash
sudo sed -i 's/^MAILBOX_LOOKBACK_HOURS=72$/MAILBOX_LOOKBACK_HOURS=336/' /etc/cti-agent/fleet.env
```

The next cleanup will move mail it used to leave: auto-replies without the
headers or never read, and WAS notices after the next AppSec weekly. Look
at a dry run first - `sudo cti-agent run-mailbox-cleanup` - and, for the
backlog already sitting there, a one-off
`sudo cti-agent cti-mailbox --lookback 720h --timeout 10m`, then the same
with `--for-real`.

## 1.3.1 — 2026-10-18

### Fixed

- **Qualys host counts stopped at the first page.** The Host List Detection
  API returns 1,000 hosts per page and a WARNING with the next page's URL
  when there are more. The client read the first page only, so a QID on
  more than 1,000 hosts - a cumulative update across the Windows estate -
  was counted from whichever hosts happened to be on page one, and nothing
  in the daily, the Jira tickets or the Patch Tuesday exposure table said
  the number was partial. Every page is now read and merged (a host is
  counted once per QID across pages). The page size is set explicitly.
- **When not every page can be read, the count says "at least".** A later
  page failing, a next-page URL pointing anywhere but `QUALYS_BASE_URL`
  (it is never followed - the request would carry the account's
  credentials), or the 200-page safety limit marks every count from that
  call as a floor, through the same path the 5,000-host cap already used.
  A failure on the first page is still an error.
- **The KnowledgeBase download follows pages too**, and a rebuild or
  incremental refresh that could not read every page is refused rather
  than saved: the cached CVE→QID map is kept.

### Changed

- **`FLEET_ALLOW_TO` is now `VM_ALLOW_TO`.** It only ever gated the
  vulnerability digest, and beside `WAS_ALLOW_TO` and `DOM_ALLOW_TO` the
  "FLEET" name read as if it covered every lane. Lane lists already
  referenced it as `$VM_ALLOW_TO`. Both mailers still read the old name and
  log a note asking for the rename; `$FLEET_ALLOW_TO` and `$VM_ALLOW_TO`
  references in lane lists both resolve. Both names set to **different**
  lists refuses every send that uses an allowlist (escalations to the
  operator still go) and `cti-mailer --check` reports it - one control,
  one value.

- **`--to-dev` on every runner that mails, and on `cti-alert`.** It reached
  only `cti-mailer` in 1.3, so testing a lane meant a dry run and then a
  hand-built `cti-mailer --to-dev` against the right file. `run-digest`,
  `run-patchtuesday`, `run-appscan` and `run-domains` now take `--to-dev`:
  the real lane, mailed to `FLEET_DEV_EMAIL` only with a `[DEV TEST]`
  subject, and **otherwise a dry run** - no already-sent record (so the real
  send still goes), no Jira writes, no baseline advanced, no Patch Tuesday
  manifest or mark-sent, no board line. A lane's own `*_TO` / `*_ALLOW_TO`
  are not consulted, so a report can be seen before its audience is
  configured. `run-patchtuesday --month M --to-dev` replays a past release
  to you without `--for-real`. `run-appscan --to-dev` sends its
  authentication-failure alert to you as well, through the new
  `cti-alert --to-dev`, which mails `FLEET_DEV_EMAIL` and posts nothing to
  the board. With `--dry-run` too, nothing is mailed. Unset
  `FLEET_DEV_EMAIL` is refused before any work.
- **`run-patchtuesday` and `run-mailbox-cleanup` on macOS bash 3.2.** An
  empty argument array (no `--month`, no `--no-manifest`, no thresholds) is
  "unbound" there under `set -u`, so the runners died on the Mac while
  working on the box's bash 5. Guarded expansions now, and a test refuses
  the unguarded form in any runner.

### Upgrade

Pull, reinstall. Expect larger host counts on widespread QIDs in the next
daily and on open Jira tickets - those are the real numbers, not a
regression. Worth one spot check: pick a QID on most of the estate and
compare the daily's host count with the Qualys console.

Rename `FLEET_ALLOW_TO=` to `VM_ALLOW_TO=` in `/etc/cti-agent/fleet.env`
when convenient - nothing breaks until you do, the mailer just notes it:

```bash
sudo sed -i 's/^FLEET_ALLOW_TO=/VM_ALLOW_TO=/' /etc/cti-agent/fleet.env
sudo cti-agent cti-mailer --check | grep -i allow
```

## 1.3 — 2026-10-17

### Added

- **Man pages for every operator command** - the ten Go binaries, the six
  `run-*` runners, `fleet-db`, `fleet-board`, the `cti-agent` wrapper, the
  four Python lanes and `dev-run`: NAME, SYNOPSIS, DESCRIPTION, OPTIONS or
  COMMANDS with every flag, ENVIRONMENT, FILES, EXIT STATUS, EXAMPLES and
  SEE ALSO, in `man/man1/`. The installer copies them to
  `/usr/local/share/man/man1`. A lane test fails if a flag, runner argument,
  lane argument or subcommand is missing from its page; `task man:lint`
  checks rendering.
- **Patch Tuesday reads Microsoft's own release data.** The Security Update
  Guide's CVRF API (`api.msrc.microsoft.com`, public, no key) is now the
  primary source for the counts, severities, exploited and publicly disclosed
  CVEs, the by-impact table, product families and the CVE list correlated
  with Qualys. The release is the CVEs Microsoft assigned, first published on
  Patch Tuesday, that need customer action; cloud-only fixes are counted
  separately. New `--url-msrc URL|none`.
- **BleepingComputer is the cross-check.** A total that differs from
  Microsoft's is stated in the email with the likely reason.
- **The Qualys blog is optional.** It answers 403 to Azure addresses. It is
  still tried for its published QQL; when it fails it is listed as "optional,
  not read" and does not mark the report incomplete.
- **Domains lane follows the security team's decision chart.** New
  inventory markers `receive`, `saas`, `unknown`, `legacy` (with `send`)
  choose each domain's row; no marker is "no mail at all". Each row says what
  MX, SPF, DKIM and DMARC the domain should publish, and the difference is
  listed as DNS CHANGES FOR IT: exact records for the lock-down rows (`v=spf1
  -all`, DMARC `p=reject`, null MX `0 .`, DKIM keys deleted), a starting
  `p=none` DMARC for senders with none, review items otherwise. `unknown` is
  never tightened; broken SPF is fixed before DMARC enforcement.
  **`send` alone now means send-only** - mark mail domains `send receive`.
- **`cti-mailer --to-dev`** sends a report only to `FLEET_DEV_EMAIL`, never
  CC'd, subject prefixed `[DEV TEST]`: a preview in a real mail client
  without mailing the team.
- **Patch Tuesday reads saved copies of the articles.** Both publishers'
  bot checks refuse the Azure box. Save the Qualys review and the
  BleepingComputer article in a browser into
  `/var/lib/cti-agent/inbox/patchtuesday/YYYY-MM/` (names containing
  `qualys` / `bleeping`, `.html` or `.txt`) before running it and the lane
  reads them instead of fetching (`--drop-dir`). Run by hand for now, timer
  disabled: CHEATSHEET section 7a. Without them it sends
  from Microsoft's data and says where to save them. With Microsoft's data
  loaded, a missing article no longer marks the report incomplete.
- **Long-lapsed registrations are not reported as problems.** A domain
  cancelled, expired or transferred out more than 45 days ago is listed once
  under INVENTORY for removal from `domains.txt` and not probed; unlisted
  ones are ignored. They used to produce "no nameservers", "status CANCELLED"
  and "expired 2013" every week.
- **INVENTORY vs GODADDY at the top of the domains report.** Domains in the
  registrar account but missing from `domains.txt` (with status, expiry and
  auto-renew) and domains in `domains.txt` that the account does not hold,
  as one section and one sentence in the lead, instead of 40-odd separate
  review cards.
- **One Jira lock-down ticket per domains run.** `cti-domains --actions-out`
  writes the changes; `cti-jira --domains-actions` files them as one ticket
  (every change needs the same GoDaddy access), or comments on the open one
  only when the list changed, and says once when nothing is left.
- **CHEATSHEET.md** - the operator's one-page view of the box: health check,
  installed version, timers, dry runs, logs, troubleshooting. `task
  cheatsheet:pdf` renders it to a PDF (needs `pip3 install reportlab`).
- **FLEET TICKETS in the daily.** Every fleet ticket cti-jira re-checks is
  listed - key and link, CVE, Jira status, hosts the scanner sees today, and
  what the re-check did ("commented: no detections remain", "no change - no
  comment", "not re-checked: the scanner lookup failed") - with tickets closed
  in the last 30 days below. A ticket used to appear only on a day its CVE was
  back in the mail, so the daily follow-up reached Jira and not the reader.
  The domains lock-down ticket is listed there too, and the follow-up no
  longer reports it as a ticket "with no CVE label".
- **The domains report leads with WEBSITES.** Which domains have a live
  site - sitecheck.go's first use - was only in the inventory table at the
  bottom. The report now opens with it (after INVENTORY vs GODADDY, when the
  account and the inventory disagree), grouped as live (final host, status,
  page title), redirecting to another domain, registrar-hosted, parked, DNS
  but no working page, no website, and not checked, and the lead says it in
  one sentence.
- **The incomplete-sources banner says what the report was built from**
  ("Built from X only; could not read Y"), not just what failed.

### Fixed

- **Uninstall left three timers enabled.** It disabled a hand-kept list that
  stopped at patchtuesday; the mailbox, appscan and domains timers stayed
  enabled, pointing at removed units. It now disables every installed
  `cti-agent-*.timer`.
- **Anyone could get mail archived by setting `X-CTI-Agent-Sent`.** The header
  was the mailbox name and its mere presence marked a message as the fleet's
  own: the digest skipped it unread and cti-mailbox archived it. The value
  now carries an HMAC keyed from the app's client secret; an unsigned or
  forged header is ignored. cti-mailbox archives only signed mail (the sender
  address alone is no longer enough); the digest still also skips mail from
  its own mailbox.
- **A failed heartbeat was never recorded.** Under errexit a non-zero
  `claude` exit ended run-checkin before the budget record, so failures were
  not counted, rate-limit backoff never engaged, and out-of-credit could not
  reach the HOLD path.
- **A digest that sent but failed to record could be sent twice.** The
  post-send steps ran under errexit (the 1.2.1 weekly `KeyError`). Counts now
  fall back to zero; a failed `fleet-db sent` exits 3 with the exact command
  to record it by hand; a failed board post is a warning.
- **Patch Tuesday replays overwrote the release manifest.** With `--month`,
  the runner's `--json` path was `state/patchtuesday-YYYY-MM.json`, the
  manifest's own name. The dump now goes to `reports/`, and
  `cti-patchtuesday` refuses a `--json` path that is the manifest.
- **`run-patchtuesday --dry-run` reset a sent manifest to unsent**, putting
  the release's CVEs back into the next daily. New `--no-manifest` flag,
  passed on dry runs.
- **`cti-patchtuesday --dry-run --json` wrote the file.** A dry run now writes
  nothing.
- **`cti-alert --dry-run` posted a real line to the board.** It now prints
  the line it would post. ESCALATION is posted as INFO "escalated", not
  ERROR "failed".
- **cti-jira commented on tickets with the write gate closed.** An empty
  `JIRA_ALLOW_CREATE` stopped new tickets only; comments, CSV attachments and
  exposure properties went ahead. Every write is gated now; with the gate
  closed the follow-up runs read-only and the digest keeps its ticket links.
- **Hand runs did not load `fleet.env`** for cti-kev, cti-budget, fleet-db
  and the Python lanes. The `cti-agent` wrapper loads it as the service
  account (keeping its own layout variables), and cti-budget loads it too.
- **cti-budget panicked on an unreadable ledger.** It now reports the path
  and exits 1, and `record` never overwrites a ledger it could not read.
- **dev-run** read P1-P4 counts (a `KeyError` since the Sev rework), missed
  `MISSING  Mail.Read` (two spaces), and reported both roles granted when
  `mailer.py --check` stopped before the token.

### Upgrade

Reinstall. `man cti-domains` works afterwards.

Patch Tuesday is run by hand for now: leave `cti-agent-patchtuesday.timer`
disabled (`sudo systemctl disable --now cti-agent-patchtuesday.timer` if it is
on) and follow CHEATSHEET 7a each month. Microsoft's data loads from the box;
save the two articles into the release's inbox folder before the run to
include their commentary.

Update `/etc/cti-agent/domains.txt`: change `send` to `send receive` on every
domain that also receives mail, and add `receive`, `legacy`, `saas` or
`unknown` where they apply. Run `sudo cti-agent run-domains --dry-run` and
read DNS CHANGES FOR IT before the Monday run files the ticket - every
unmarked domain gets a null MX in it.

Mail the fleet sent before this upgrade carries the old unsigned header, so
cti-mailbox leaves it in the inbox instead of archiving it. It drops out of
the 72-hour window by itself; archive it by hand if the backlog alarm fires
in the meantime. Rotating the client secret has the same effect on mail
already in the inbox.

An old `state/patchtuesday-YYYY-MM.json` that a replay overwrote is not a
valid manifest. Check `jq .sent /var/lib/cti-agent/state/patchtuesday-*.json`;
a file that prints `null` was clobbered. Delete it; the daily then reports
that month's CVEs again, which is the safe direction to be wrong in.

## 1.2.1 — 2026-10-12

### Fixed

- **Jira ticket links appeared only for CVEs in that day's mail.** The
  cve -> ticket map the digest reads held only the tickets cti-jira filed or
  updated from that morning's findings, so a ticketed CVE lost its link on
  any day it was not back in the news. `--follow-up` already finds every
  fleet ticket; it now hands them all to the map (today's references win).
- **The Monday weekly overwrote the Monday daily's findings, and had no ticket
  links.** Both wrote `state/enriched-$DAY.json`, an hour apart. The weekly
  now writes `weekly-enriched-$DAY.json` - not prefixed `enriched-`, so
  `cti-kev`'s newest-file pick still finds the daily - and borrows the newest
  daily ticket map, since it never runs cti-jira itself.

- **The weekly failed after sending, and the send went unrecorded.** The
  rollup counted only the severity bands that had findings; a week with no
  Sev5 had no `Sev5` key, and the log step after the send died with
  `KeyError`. The unit showed failed, and because the send was never
  recorded, restarting it would have mailed the weekly a second time. The
  rollup now always lists all five bands, and the log step tolerates a
  missing one.

- **The domains check used the box's own DNS, which can be internal.** On the
  first real run the organisation's main sending domains showed "no SPF
  record" and "no DMARC record" - the internal zone for them has neither,
  the public zone has both. It now asks public resolvers by default
  (`DOMAINS_DNS_SERVERS`, `system` to opt out), and the web and SMTP probes
  connect to the addresses those return.
- **A failure on the domains lane's first run read as a change the next
  week.** A lookup that failed, or a site that did not answer, with nothing
  earlier to carry forward was saved as absent or down; six hours later the
  dry run reported "MX appeared", "DMARC appeared" and "started serving a
  working page" for domains that had not changed. Both are saved as unknown
  now, and unknown is never reported as a change.

### Upgrade

Reinstall, and delete `/var/lib/cti-agent/state/domains-state.json` once, so
next Monday's run starts a clean baseline from public DNS instead of diffing
against one taken through the internal resolver. Links return from the next daily; the weekly gets them from the
following Monday. If a weekly failed this way, it WAS sent: record it by hand
rather than restarting the unit, which would send it again -
`sudo cti-agent fleet-db sent <day> <S5> <S4> <S3> <S2> <S1> <request-id> weekly`
with the numbers from the journal's `[brief] wrote ...` and `sent` lines.

## 1.2 — 2026-10-10

### Added

- **A weekly domains check (`cti-domains`, `run-domains`,
  `cti-agent-domains.timer`, Mondays 08:00).** For every domain in an
  operator-kept inventory (`/etc/cti-agent/domains.txt`, never in the
  repository; `send` marks a domain that sends mail): is it in the GoDaddy
  account, and is the account holding domains the inventory does not list;
  status, expiry, auto-renew and transfer lock; registrar nameservers against
  DNS; live, parked or dark; dangling CNAMEs; certificates verified separately
  from reachability; and mail records by role - SPF, DKIM at known selectors
  and an enforcing DMARC with `rua=` for senders, `v=spf1 -all` and
  `p=reject` for everything else, with a non-sender that authorises senders
  asked as a question. Then what changed since last week. Mailed to the
  security team through `cti-mailer --lane dom` (`DOM_TO` / `DOM_ALLOW_TO`,
  fail-closed, no fallback). Forked from a standalone checker and reshaped:
  a failed lookup is reported as not checked rather than as a missing record,
  and the parking indicators no longer match real Website Builder sites.
- **Every check `sitecheck.go` made.** A/AAAA, CNAME, status, final URL and
  response time per host; one retry; live as 2xx/3xx; its GoDaddy markers kept
  as "registrar-hosted" beside the stricter parked test; `-mxstrict` (MX hosts
  must resolve); `-smtp` (banner from the first answering MX) with STARTTLS,
  each MX dialled once per run; and its full CSV, same columns first, attached
  to every send with formula-leading cells defused. Added beside them: 5xx and
  off-portfolio redirects, `http://` that does not upgrade, DKIM key size,
  certificate SANs and HSTS in the CSV.
- New settings: `DOMAINS_SMTP`, `DOMAINS_SMTP_PORT`.
- New settings: `DOM_TO`, `DOM_ALLOW_TO`, `DOMAINS_FILE`, `GODADDY_PAT`
  (read-only, `domains.domain:read`; the client never requests auth codes),
  `DOMAINS_DKIM_SELECTORS`, `DOMAINS_DMARC_RUA` (empty pending a decision on
  where aggregate reports go).

### Fixed

- **`example.com,send` in the inventory was skipped as "not a domain".** A
  list exported from a spreadsheet uses commas, and the parser split only on
  whitespace, so the four domains that had been marked as senders were the
  four that were dropped. Commas now separate like spaces.

### Upgrade

Reinstall, then configure the new lane before enabling its timer - nothing
existing changes:

1. Create `/etc/cti-agent/domains.txt` (`root:ctiagent`, `0640`), one domain
   per line, `send` after the ones that send mail.
2. In `fleet.env`: `DOM_TO`, `DOM_ALLOW_TO` (required to send), and
   `GODADDY_PAT` when you have it (without it the subject says
   `[REGISTRAR NOT CHECKED]`). Set `DOMAINS_DKIM_SELECTORS` to your mail
   service's selectors. Leave `DOMAINS_SMTP` empty if outbound 25 is open.
3. `sudo cti-agent run-domains --dry-run`, read the report and its CSV, then
   `sudo systemctl enable --now cti-agent-domains.timer`.

Separately, if your live `/etc/cti-agent/feeds.txt` still has
`msrc.microsoft.com/blog/feed`, replace it with
`https://api.msrc.microsoft.com/update-guide/rss` - the installer never
overwrites that file, so the template fix did not reach it.

---

## 1.1.1 — 2026-10-06

### Fixed

- **Tickets were only re-checked when their CVE was back in the news, and were
  never told they were finished.** Ticketing started from that morning's mail,
  so an open ticket whose CVE nobody mentioned again was never compared with
  the scanner. And the "no detections remain - this ticket can be closed"
  comment, though written, could never be sent: only PRESENT findings reached
  the ticketing step, and a remediated CVE is not present. `run-digest` now
  passes `cti-jira --follow-up`, which re-checks every fleet ticket that is
  open or touched in the last 30 days, under the same quiet rules. A lookup
  that failed or returned `UNKNOWN` leaves the ticket alone, so an outage can
  never be reported to IT as a fix.

  **At most one host-change comment a week per ticket, against what IT was
  last told.** The first dry run against real tickets showed three of four
  would be commented on every morning, each for one host swapped for another
  on a list of hundreds. Two causes, both fixed: the stored host list was
  overwritten every run, so a host that missed one scan was "newly affected"
  when it came back - it is now the list IT was last given, updated only when
  IT is told; and there was no rate limit - hosts that appear within a week of
  the last host-change comment are now held and named together in the next.
  "No detections remain", a new QID, a comeback after the all-clear, and
  closed-but-still-detected are never held.
  Tickets from before this change have no record of when IT was last told,
  so on the first morning their weekly clock starts instead of a comment
  going out; a host still affected a week later is reported then. Test tickets no longer carry the
  `cti-agent` label, and the setup test ticket (`CVE-1900-00000`) is skipped
  by name.

  A dry run now says what each ticket would get - `WOULD COMMENT: grew 300 ->
  340 host(s), 40 new host(s)`, `WOULD COMMENT: no detections remain`, or
  `no change - no comment` - from the same decision function the real run
  acts on, so the preview and the run cannot disagree.

- **The orchestrator's grant allowed what its prompt forbade.** `fleet-db:*`
  let a beat record a digest as sent (so `run-digest` would skip the real one)
  and rewrite stored findings; `cti-patchtuesday:*` let it mark a Patch Tuesday
  manifest sent, which makes the daily drop the release's CVEs. The grant is
  now per subcommand, and `cti-patchtuesday` refuses `--mark-sent` with
  `--dry-run` - previously the combination marked the manifest sent despite
  `--dry-run` promising to write nothing.
- **The orchestrator's prompt described a capability it did not have.** It
  said it could "run any lane", recover with `run-digest`, escalate through
  `mailer.py`, check timers with `systemctl`, and read replies from the
  mailbox. None was granted; on an unattended beat a denied command just does
  not happen. The prompt and the `/checkin` skill now say exactly what a beat
  can run, re-runs are escalated as `sudo cti-agent ...` commands for the
  operator, and answers come back on the board. `systemctl list-timers` is
  now granted - read-only, and the only way a beat can see a disabled timer.
- **The prompt told the agent to read `fleet.env`.** It holds the Graph secret,
  the Qualys password and a Claude token, and what the model reads is sent
  with its context. It now says never to.

### Upgrade

Reinstall. Nothing to configure. The first morning after, IT may see a "no
detections remain" comment on tickets that were fixed some time ago and never
told - that is the backlog clearing once, not a burst of new activity. The
three operator playbooks
(`/cti-digest`, `/patch-tuesday`, `/scout-sweep`) are unchanged in content and
now say they are for a session with you present.

---

## 1.1 — 2026-10-06

### Added

- **A weekly application-security lane.** `cti-appscan` +
  `cti-agent-appscan.timer`, Mondays 07:30. It reads the DAST scanner's own
  scan-completion emails out of the CTI mailbox, optionally pulls per-finding
  detail from the Qualys WAS Findings API, and mails the result to the people
  who own application code.

  `internal/appscan` is a provider boundary, the way `internal/vulnlookup` is
  for host VM. A new scanner needs `Name`, `Recognises(sender, subject)` and
  `Parse(body)` — **no credentials**, so Invicti or Wiz becomes useful the day
  its email arrives rather than the day somebody negotiates API access. An API
  is an optional second interface, `DetailFetcher`; losing it costs
  per-finding detail and not the report.

  The lane reports the Qualys **Active** counts, never the lifecycle totals.
  The two differ by an order of magnitude on a real application — one carries
  270 "Urgent" on record of which 247 are already fixed — and leading with the
  lifecycle number would be a false alarm twelve times too large.

- **Per-lane recipient allowlists, fail-closed.** `cti-mailer --lane was`
  resolves `WAS_TO` against `WAS_ALLOW_TO` and **refuses if either is unset**,
  naming the variable that is missing. There is no fallback to the digest
  audience, and `--approve` does not override an empty list. An allowlist may
  reference another by name — `PT_ALLOW_TO=$VM_ALLOW_TO,extra@example.com` —
  with cycles caught and a depth limit; a wildcard reference (`$*_ALLOW_TO`)
  is refused by name rather than resolved to something surprising.

### Fixed

- **An unauthenticated scan was being reported as a coverage gap.** It is not
  one. The first real send of this report put three applications under a
  heading reading `COVERAGE GAPS`; all three are public sites with **no login
  at all**, so there is no missing authentication record, nothing to configure
  and nothing for the audience of that mail to do. The lane was filing a
  defect against three applications for being public.

  Authentication is now two separate things. A **label** — every count in the
  report says whether an authenticated or an unauthenticated scan produced it,
  because a zero from a scan that never logged in is not the same number, and
  that caveat is the part of the old design worth keeping. And a **fault**,
  but only when a credential *was* configured and *failed*: then the scan
  covered the public surface while still looking configured in Qualys, and
  this week's counts are not comparable with last week's.

  `Auth.Blind()` is gone, replaced by `Configured()`, `Authenticated()`,
  `Failed()` and `Label()`. `ScanResult.Attention()` no longer fires merely
  because a scan did not authenticate — it used to sort three public sites to
  the top of the report every week with nothing actionable in them, and a
  permanent alarm is read as no alarm.

- **A failed login no longer alerts the wrong people — or nobody.** An
  authentication failure now emails the fleet operator through `cti-alert`
  (kind `HOLD`), because the App Dev audience cannot fix a scanner credential.
  `cti-appscan --auth-fail-out` writes the finding to a file and the runner
  decides what to do with it: this binary does not send mail and must not
  learn how, since `cti-mailer` holds the only recipient gate in the fleet.
  The file is written on **every** run — empty means "checked, none failed",
  absent means an older binary that never checked, and the runner says which.

- **A broken login stopped erasing the open backlog.** Found by rendering it:
  the report partitioned "faulted" and "counted" scans as mutually exclusive,
  so the week an application's login failed it dropped out of `OPEN NOW`
  entirely and the severity tiles went to zero with it. An application with 23
  Urgent findings open does not become clean because the scanner had a bad
  password. The two sets now overlap; only an *incomplete* scan has no numbers
  to print.

- **`run-appscan` did not source `fleet.env`.** Every other runner does, and
  this one did not, so `cti-appscan` ran with no credentials at all and
  reported `missing required environment variables: CLIENT_ID CLIENT_SECRET
  GRAPH_MAILBOX TENANT_ID` on a box where all four are set. The error was
  accurate and pointed at the wrong thing. A lane test now asserts that every
  runner reads the config file, because four of the five followed an unwritten
  convention and the fifth did not.

- **`cti-appscan` did not load `fleet.env` itself.** The runner fix above made
  the timer work and left the hand-run broken: `sudo cti-agent cti-appscan
  --since 336h` still reported the same missing variables, because the binary
  never opened the file - only its runner did. Every other command that reads
  credentials calls `fleetenv.Load()`; a lane test now fails one that does not.

- **The AppSec unit logged as the weekly digest.** It was generated from the
  weekly's unit and kept `SyslogIdentifier=cti-agent-weekly`, so its lines -
  including `AUTH FAILED` - read as the digest's, and `journalctl -t
  cti-agent-appscan` returned nothing. A lane test now checks every unit logs
  under its own name.

- **Per-finding detail was empty for nearly every application.** The finding
  search was keyed on `webApp.name`, and the name it was given came from the
  scan title ("Example Run #47" -> "Example"), which on the real estate matched
  the scanner's application name in almost no scan. The search returned zero
  findings without error and the report said "detail not available". It is
  now keyed on `webApp.id` from the scan list, asks for vulnerabilities only,
  marks unconfirmed ("potential") findings as such, and no longer lists
  findings someone set to ignored in Qualys as new work. The application name
  falls back to the notification's `Target` line, not the title.

- **Quiet applications had no report link.** The link was rendered only under
  CHANGED THIS WEEK, so an application with nothing new - on the first send,
  all three public sites - never showed one. It is now one line under every
  application in OPEN NOW, and under the fault entry for a scan that did not
  finish.

- **`run-appscan` accepted and ignored unknown arguments.** The unit file was
  first generated from the weekly one and arrived with a stray `weekly` on its
  `ExecStart`. The runner would have shrugged and run in the default mode while
  the service file looked correct to anyone reading it; it now refuses.

### Changed

- **The application-security email looks like the rest of the fleet's mail.**
  The daily brief's palette, navy header band and 640px card, severity tiles,
  and a subject in the family shape — `CTI Fleet AppSec Oct 05: ...`, with
  `[AUTH FAILED]` or `[INCOMPLETE]` in front when something is broken. It
  previously read `[AppSec] Week of Oct 4: ...`, which nowhere said where the
  mail had come from.

  The severity **colours** are shared with the daily; the severity **words**
  are not, and the footer says so on every send.

- **One clickable link, for links the lane builds.** Every URL that arrived in
  scanner mail stays plain text. Each application's "open in Qualys" link is
  built from the WAS scan list: the UI host derived from `QUALYS_BASE_URL`,
  a constant path, and the scan's integer id -
  `/was/#/reports/online-reports/email-report/scan/<id>`, the same page
  Qualys's own email links to, with the id checked against a real
  notification. It is rendered as an anchor only after an https and
  exact-host check against hosts registered for that scan's provider.

- **The mailbox is reconciled with the Qualys WAS scan list.** Joined on the
  scan reference. The API supplies the real application name and id, can mark
  a scan's authentication FAILED (never the reverse), and adds vulnerability
  scans whose completion email never arrived - listed under SCANNED, NO
  NOTIFICATION with no counts, never totalled. Discovery scans, scans still
  running, and on-demand runs that failed with no email are left out; a
  scheduled authentication failure is a fault whether or not an email came.
  With no Qualys credentials the lane reports from the notifications exactly
  as before. Qualys severity 5 is a claim
  about one HTTP response; the fleet's Sev5 means exploited in the wild and
  confirmed present in the estate.

- **The weekly digest is a roll-up of stored findings, not a second mailbox
  read.** It never was a week: `cti-agent-weekly.service` runs `run-digest`
  with no `--lookback`, so it read the same 24 hours as the daily. On
  2026-10-05 both briefs reported reading the same four emails an hour apart,
  and the operator reasonably read that as the daily having sent twice.

  Widening the mailbox query to 168h does not fix it — the cleanup lane
  archives advisories on a 48-hour grace once a completed run has read them, so
  a 7-day query sees only what happened not to be archived yet. That is a
  partial week presented as a whole one, which is worse than the honest 24
  hours it produced before. `fleet-db rollup --days N` reads the findings table
  instead: those are what the fleet concluded, they outlive the mail they came
  from, and they are immune to the archive grace.

- **The weekly subject is no longer byte-identical to the daily's.**
  `subject(data, kind)` accepted `kind` and used it in none of its six return
  paths, so the Monday weekly went out with the daily's subject line —
  including "in the last 24h" on a report covering seven days.

### Upgrade

Reinstall and set two variables. The lane's timer is **not** enabled by the
installer; see [RUNBOOK 11f](docs/lanes/appscan.md#11f-the-weekly-application-security-lane).

```bash
# in fleet.env, both required - the mailer refuses without them
WAS_TO="appdev-leads@example.com"
WAS_ALLOW_TO="appdev-leads@example.com,security@example.com"
```

```bash
sudo cti-agent run-appscan --dry-run     # open the HTML it leaves in state/
sudo systemctl enable --now cti-agent-appscan.timer
```

Nothing else changes meaning. The Qualys WAS Findings API uses the same
credentials as the VM lane and the same `QUALYS_BASE_URL`, but needs the WAS
module enabled on the account's role — without it the lane reports counts from
the notification emails and logs a warning naming the role.

---

## 1.0.2 — 2026-10-04

### Fixed

- **The daily digest was reading its own output back in.** The digest is
  delivered to the same mailbox it reads, so yesterday's digest arrived as
  today's input, the extractor pulled the CVEs out of our own report, and they
  were presented as newly mentioned. Self-sustaining: a CVE reported once
  re-entered every subsequent run, so the daily could never go quiet and the
  "emails mentioning a CVE" count was fiction. Observed on 2026-10-04, where
  the single CVE-bearing email of the run was the previous day's own Sev5
  digest. Outgoing mail now carries `X-CTI-Agent-Sent`, and the ingest skips
  anything carrying it — with the sending address as a backstop for mail sent
  before the header existed. The count of skipped messages is logged, because a
  filter that silently removes input is how the next blind spot starts.
- **The cleanup lane would have left those reports in the inbox forever.** Its
  first rule is "no processing record → leave, absolute", and our own mail is
  now deliberately never processed. Left alone it would have filled the inbox
  and then escalated *"the agent has stopped reading the mailbox"* about a
  mailbox it was reading perfectly well. Self-sent mail is archived — not
  deleted; there is no case for a schedule quietly destroying our own audit
  trail in a shared mailbox.
- **A dead feed was reported as malformed XML for four days.**
  `msrc.microsoft.com/blog/feed` now 302s to an HTML page. Every run logged an
  identical `mismatched tag: line 124, column 158` — true about a stable HTML
  document, thoroughly misleading about the cause, and it sent the diagnosis
  looking for a bad byte in somebody's XML. Twenty-four consecutive beats
  recorded it as "known, persists". Microsoft advisory coverage was dark
  throughout. `scout` now distinguishes "this is not XML at all" from "this XML
  is malformed" and says which, and the feed is replaced by the MSRC Update
  Guide RSS — one item per CVE, which is what the lane keys on.

### Changed

- `task ship` ran `gofmt -w .` and then `git push`, so any reformatting it
  performed was left uncommitted and never pushed. That is how `v1.0` got
  stamped `-DIRTY`. It now fails instead: a gate may not modify the thing it is
  checking. Run `task fmt` yourself and commit the result.
- `task check` referenced a task named `fmt:check` that did not exist, so the
  CI entry point would have errored on first use. It exists now.

### Upgrade

Nothing required. Pull, reinstall.

On the first scout run after this, expect a large batch of first-seen CVE IDs:
the Update Guide feed carries every revision, including a lot of republished
Chromium entries, and none of them are in the seen-set yet. Worth watching that
run rather than letting it land unattended.

---

## 1.0.1 — 2026-10-02

### Fixed

- **The installer could stop halfway and look like it had finished.** Reading
  an optional `FLEET_*` key from `fleet.env` with a `grep` pipeline ends the
  script when the key is absent: grep exits 1 on no match, `set -o pipefail`
  carries that status to the end of the pipeline, the assignment inherits it
  and `set -e` exits — with no message at all. A box whose `fleet.env` predated
  the Patch Tuesday lane stopped four lines after printing `✓ daemon-reload`,
  with 400 lines left to run. The wrapper, `/etc/cti-agent/version` and the
  entire verification block never executed, and the visible output was
  indistinguishable from a clean install. Config reads now go through a `sed`
  helper that returns empty for an absent key.
- **`check_path` could never report a missing path.** It read config the same
  way, so a missing key killed the script one line before the `"$1 is unset"`
  branch that exists to report missing keys.
- **`scrub-history.sh` aborted its verification when the scrub had worked.**
  `git grep -l` exits 1 on zero matches, and zero matches is the success case,
  so a fully scrubbed history stopped the loop instead of printing "clean".
- **`run-checkin` could die while explaining why it was holding.** `grep -v`
  exits 1 when it filters everything out, which is reachable whenever
  `cti-budget` prints a flag and no explanation.

### Added

- `internal/shellgate`: a test that fails the build on this pattern. It ran
  clean against all 11 fleet scripts and is checked against the three real
  lines that caused the bugs above, so a failure can be trusted.
- The installer now has an EXIT trap. Any end other than reaching the
  "Installed" banner prints the line number and says the box is partially
  installed. Deliberate exits — `--help`, a dry run, a failed verification —
  stay quiet.
- `task test:syntax` derives its script list from the directories instead of a
  hand-written one. It was checking 9 of 11 scripts; `run-mailbox-cleanup` and
  `compare-mailers.sh` had never been checked.

### Upgrade

Nothing. Pull and reinstall.

If an install ever stopped early on this box, re-running the installer is
sufficient — it is idempotent. Confirm with:

```bash
sudo cat /etc/cti-agent/version      # must exist
sudo cti-agent cti-mailer --check | head -2
```

---

## 1.0 — 2026-10-02

First tagged release. Everything below was already running; this marks the
point from which changes are tracked and a rollback target exists.

### Lanes

- **Daily and weekly digest** — reads the CTI mailbox over Graph, enriches
  against NVD, EPSS and CISA KEV, confirms presence against Qualys Host
  Detection, scores Sev5–Sev1 and emails the result.
- **Patch Tuesday** — monthly synopsis correlated against the estate, reported
  per QID. Holds its CVEs out of the daily so the same release is not reported
  twice.
- **KEV deadlines** — CISA remediation dates for CVEs confirmed present.
- **Mailbox cleanup** — archives advisories the agent has taken a CVE from,
  deletes header-confirmed auto-replies, leaves everything else for a human.
- **Orchestrator heartbeat** — a `/checkin` beat every two hours, rationed
  against the subscription by `cti-budget`.
- **Jira ticketing** — one ticket per confirmed KEV or Sev5 CVE, carrying every
  QID and host, updated in place as exposure changes.
- **Failure alerting** — `cti-alert` on unit failure, and as the orchestrator's
  only route to a human.

### Added in the run-up to this tag

- `cti-jira`: files and updates one Jira ticket per CVE, identified by a label
  on the ticket rather than a local database, so closing or moving a ticket in
  the UI cannot cause a duplicate. Host lists attach as CSV; the attachment is
  never truncated at any scale.
- `cti-mailer`: the Go port of `mailer.py`, verified byte-identical across a
  19-case comparison harness. **The runners still call `mailer.py`** — see
  RUNBOOK 11b to switch.
- `internal/triage`: deterministic extraction of CVEs, MITRE techniques and
  defanged indicators from advisories that carry no CVE at all. Nothing invokes
  it yet.
- `fleet-db note`: records that a finding has been handed to someone, so a
  ticketed CVE stops being reported as un-actioned.
- Version stamping: binaries carry their tag and commit, and the installer
  records what it built.

### Fixed

Six defects, five of which reported success while doing nothing:

- **The duplicate-send guard had never once fired.** `fleet-db sent` read the
  kind from the message-id's argument index, so every digest was stored under a
  Graph request id and `was-sent` could never match.
- **`findings --stale-days`** compared an ISO-8601 timestamp against SQLite's
  own format as raw strings, silently missing everything from the boundary day.
- **The cleanup archived mail the digest had not finished reading**, so CVEs
  reported only by those advisories dropped out of the next digest. The grace
  period must now be at least as long as the ingest window, enforced at startup.
- **`run-mailbox-cleanup` was never installed** — the copy step used a
  hand-written list while the verification step asserted the file existed.
- **Errored heartbeats consumed model quota**, so a crash-looping orchestrator
  rationed itself into a hold and reported a budget problem instead of a code
  one.
- **An escalation was presented as a crash**, titled "CTI fleet failure" with
  "systemd result: success" underneath.

### Known gaps

- The Graph app is **not scoped to one mailbox**. With `Mail.ReadWrite` and
  `Mail.Send` consented tenant-wide and no access policy, the credential on the
  fleet host can read, move and send as any mailbox in the tenant. Verified
  2026-10-01, accepted for now, recorded in SECURITY.md with the probe to
  re-check it.
- `/etc/cti-agent/ORG-PROFILE.md` is created unfilled. The triage lane stays
  dormant until it is written.
- The orchestrator cannot send mail by design. Escalation is `cti-alert` only,
  which has no `--to`.

### Upgrade

**From an untagged install:**

1. `MAILBOX_LOOKBACK_HOURS` and `MAILBOX_MIN_AGE_HOURS` are new, and the
   installer will refuse to start if the grace is shorter than
   `GRAPH_LOOKBACK_HOURS`. The defaults (72 and 48 against an ingest window of
   24) are consistent; you only need to act if you set them yourself.
2. For Jira ticketing, set `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`,
   `JIRA_PROJECT_KEY` and `JIRA_ISSUE_TYPE`. Nothing is filed until
   `JIRA_ALLOW_CREATE` also names the project — it fails closed.
3. `Mail.ReadWrite` is required only for the mailbox cleanup lane. Without it
   that lane 403s; everything else is unaffected.
4. Existing files in the state directory keep their old permissions:
   `sudo find /var/lib/cti-agent/state -type f ! -perm 600 -exec chmod 600 {} +`

Nothing else requires action.
