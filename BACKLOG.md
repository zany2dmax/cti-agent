# Backlog

Ideas not yet built. Nothing here is a commitment: ask before picking one up,
and expect each to be designed first. Interface work follows the rule in
[INTERFACES.md](INTERFACES.md): build an interface when a second implementation
is real, not before. Finished work moves out of this file into
[CHANGELOG.md](CHANGELOG.md).

## Hardening

- **Redaction of encoded sessions in the scanner's report** (from the review
  of the report staging change, 2026-11-25). Still passed through: a folded
  header continuation inside `<pre>`, a base64-encoded `Cookie` outside the
  verbose XML's own tags (in a `<pre>` or `<td>`), and a percent-encoded
  `Cookie%3A%20...` in plain text. What it covers today is in
  `internal/appscan/redact.go`. Also: a `TMPDIR` set in a settings file moves the
  runners' staging out of PrivateTmp, so the runners could ignore one from
  there.
- **Supplier lane: the technology-word check on the message text is dead at
  finish** (from the review of the Prime 14508220 fix, 2026-12-06). `judge`
  matches the tech terms against `in.Body`, but `Finish` rebuilds the Input
  from the stored request without the body, so in production only the
  subject and the form's name and notes are checked. Making it live as is
  would match `DefaultTechTerms` ("data", "systems", "computer", "app",
  "network") against signatures, disclaimers and quoted history and turn many
  real Nos into Unsure items. It needs a body with signatures and quoted
  history stripped, or a narrower word list for the body, and an eval run,
  before it is switched on.
- **One invented org in every example (3.0)** (from the test audit,
  2026-12-22). The examples don't agree on a made-up organization: some use
  `Example Industries` and `SEC-123`, others a two-letter org label and
  ticket keys with that prefix. Pick one invented org name and one ticket
  prefix and use them everywhere: the tests (Go and Python), comments in the
  code, the docs and man pages, and the example settings in
  `fleet-kit/fleet/fleet.d.example/`. Then add a rule to the hygiene test so
  the old label can't come back. Repo-wide and mechanical, with no change in
  behavior; it waits for 3.0 because it touches the shipped example
  settings and nearly every test file at once.

## Interfaces

The reasoning and the current gaps are in [INTERFACES.md](INTERFACES.md).
Build each when a second implementation is real.

- More scanner providers (Defender, Tenable, Rapid7) behind
  `vulnlookup.LookupProvider`.
- Finish `vulnlookup.LookupProvider`: `cti-patchtuesday` builds the Qualys
  client directly and ignores `LOOKUP_PROVIDER`. It needs the KB's
  CVE-to-QID map and host counts, which the interface cannot express yet. With
  it, a detection-mapping interface (`vulnlookup.DetectionMapper`, CVE to
  scanner detection IDs) for the Patch Tuesday correlation.
- A second registrar: `DOMAINS_REGISTRAR` knows `godaddy` and `none`.
- **Mail transport** (read, send, move), so a fleet on Google Workspace or
  SMTP/IMAP can run it. Microsoft Graph is used directly by five commands; the
  recipient allowlist stays above the interface in `cti-mailer`. The largest,
  and the most valuable for reuse.
- **A ticket tracker** (`tickets.Tracker`) so ServiceNow, Azure DevOps or
  GitHub Issues can replace Jira. Needs an answer for the state kept as a Jira
  issue property, and for the Jira wiki markup.
- **A notification channel** (`alert.Notifier`) for `cti-alert`: Teams,
  Slack, a pager. The smallest, a good first one.
- **An ownership source** (`appscan.OwnerSource`) so a CMDB or identity group
  can replace the owners list.
- **A network source** (`netmap.NetworkSource`, `Subnets(ctx)`) so the VM scan
  coverage check can read an IPAM (NetBox, phpIPAM, Infoblox) or a CSV/JSON
  export, not only the spreadsheet. `netmap.Check` is already source-neutral;
  `coverage()` in `cmd/cti-vmscan` picks the sheet directly, and the parser,
  the corp-row guess and `netrules.txt` assume its shape. Needs a
  source-neutral reference on a finding (today a row number) and a configured
  role in place of the corp-row guess, selected by a `SUBNET_SOURCE` setting.
  About a day: move the xlsx path behind the interface with no change in
  behaviour (the tests prove it), then add a CSV source. Write an IPAM adapter
  only against a real one.
- An advisory/exploit feed interface for new feeds (EPSS, vendor lists).

## The agent harness

The order and reasoning are in [HARNESS.md](HARNESS.md).

- **H2, evals.** Built, with a Sonnet baseline. Left: a Haiku comparison
  before any move to a cheaper model, and a scenario for each PrimeSec vector
  that touched the orchestrator.
- **H3, use the saved verdicts.** A lane-health line in the digest, and a
  trend of attention and degraded beats.
- **H4.** Decide whether the supplier lane's model calls count against
  `cti-budget`, like the heartbeat's.
- **H5 (optional).** Reproduce one beat with the Claude Agent SDK outside
  production, as a learning exercise, not a migration.
- **Heartbeat escalation to a stronger model.** Designed 2026-11-08 and not
  built, on purpose. The idea: a beat asks through one granted command
  (`fleet-deeper <kind> <subject> "<question>"`, `kind` from a fixed list);
  `run-checkin` gates the request in bash (budget, one per subject per day, a
  daily cap) and runs one stronger beat with exactly the beat's grants, which
  ends solved, needing a person, or not worth it. A beat steered by hostile
  mail gains nothing but wasted quota. A week of Sonnet beats (2026-11-08 to
  11-15: 82 beats, $13.35, all `ok`) found one case that would have used it,
  and it turned out to be a definition problem, fixed without a stronger
  model. Rerun that review on another week of traces; build it only if real
  cases keep appearing.

## Lanes

- **Supplier requests: the TPRM wording.** Waiting on the final question
  wording for the supplier request form (website, what is supplied, data and
  system access, security contact). Then the form reader learns those fields,
  a requester's Yes becomes a Yes, a blank becomes "still needed", and the
  website gives a safe starting point for a lookup done by code, not by the
  model. Add an eval case whenever a real request surprises us.
- **`cti-kev` over every stored finding, not one day's mail.** It reads the
  newest daily enriched file, so a present KEV CVE drops out the first day no
  email names it. Likely shape: `run-digest daily` writes a JSON snapshot of
  the stored PRESENT KEV findings (`fleet-db rollup`, a wider window), and
  `cti-kev` reads that. Decide the window (a stored row is re-confirmed only
  when mail names it again) and whether the daily's KEV banner moves to it.
- **VM lane: Jira tickets for out-of-SLA vulnerabilities.** Every detection
  past its remediation SLA, with its hosts. To brainstorm first: one ticket
  per QID, per host, per team or site, or a rollup per severity; where the SLA
  days come from; how a ticket follows later runs (hosts added or fixed,
  closed when none are left, reopened when one comes back); its project and
  assignee. A full preview and one labelled test ticket before any real
  filing, and no real host names in tracked files.
- **A certificate expiry lane**, behind a `certs.Source` interface from the
  start: a weekly email to IT of certificates about to expire, from Qualys
  Certificate View (the existing Qualys credentials reach it), grouped by days
  left, with host, issuer and owner, and changes since last week. Read-only,
  with its own recipient list that fails closed. Open: the CertView endpoints
  and fields (check against a live call), and whether IT wants a ticket per
  certificate.
- **A weekly design-review coverage report.** For the sprint's work items
  across the development projects in Jira, which got a PrimeSec design review,
  which did not, and the recorded reason for each that did not. Read-only
  against Jira and Prime. To decide first: the JQL (projects, which sprint,
  which issue types), how a review is tied to an issue (exactly, never by a
  guess), where the justification lives (something a person sets on
  purpose), what counts as reviewed, the audience, and a read-only Prime token
  stored with the other secrets. Issue keys and titles can name internal
  projects, so the report goes only to its configured audience.
- **The check-in calls a digest late before it is due.** In the eval's
  not-yet-due scenario (10:30, digest at 11:00) some beats, 8 of 27,
  escalate that today's digest was not sent. Give the beat each lane's next run
  time as a fact instead of leaving it to work that out.
- **The assess lane, the rest of it.** 2.3.0 mails the monthly
  compromise-assessment deck and checks its numbers against CrowdStrike, and
  the next release files its top 10. Next: tell a ticket whose action left the
  list, try a ticket Jira refused again before the next deck, a lane health report (decks not read in
  full, findings no source could check), prune old decks and findings, and try
  a failed summary-only send again. *Maybe:* read Identity Protection, which
  has no live source yet, and check the deck against what the fleet already
  knows (scan coverage, open exploited CVEs, domain and web findings). The
  email never names a host or a user, and the deck never goes in a tracked
  file.
- **Defender security alerts, the rest of the design.** 2.3.0 mails and
  tickets High alerts. Next: list the open Medium alerts in the Daily Brief,
  and archive Microsoft's own alert emails once each is matched to an alert
  read from Azure, telling the operator about one that matches none (a
  possible forgery). The archiving waits until the two weeks of comparing the
  lane with Microsoft's email are over.
- **Domains: what the mail gateway can't see.** A null MX on a domain whose MX
  is not on Proofpoint (Microsoft 365, GoDaddy, others) is still not checked,
  since its mail never passes the gateway: a Graph or Exchange message trace,
  or moving those domains' MX to PoD first, would close it. The `p=reject`
  evidence is a finding line, not a ticket action. Then `domains.txt` could
  need only `saas`, `legacy` and `unknown`.
- *Maybe:* **subdomain discovery** for the domains lane, from Certificate
  Transparency only (or the zone records, if the registrar token can read
  them). Report live hosts missing from `domains.txt`, dangling CNAMEs
  (takeover risk) and names new since last week. Not subfinder: its third-party
  sources and libraries would break the no-dependency rule and hand the domain
  list to outside services.
- *Maybe:* **CAA and DNSSEC checks** for the domains lane. First find out
  whether Qualys already reports them (look in the tenant, or ask the account
  manager). If not: the CAA lookup walking up the name, DS and DNSKEY presence,
  and the validating resolver's AD bit, in the standard library (2 to 3 days).
  Settle first whether a missing CAA record is a finding for every domain, and
  whether DNSSEC counts for a parked one. A security-ratings platform's API
  may beat building it, if one is already paid for.
- **Move Host Detection to the Qualys API 6.0 before June 2027**, when 4.0
  reaches end of life. Two callers: `internal/vulnlookup/qualys/client.go` and
  `internal/vmscan/slaprobe.go`. Compare a 4.0 and a 6.0 response for the same
  hosts first: a field that moved decodes as empty, not as an error. Have both,
  and the KnowledgeBase calls, log a retirement notice through
  `internal/qualysxml` at the same time.
- Qualys severity bands beside the QDS number, once the thresholds are checked
  against Qualys' own documentation rather than guessed.

## The platform

- **Settings files per system (a later 2.x).** Each unit loads exactly two files,
  `00-core.env` and its lane's, so a setting that two lanes read had to go in
  core: Microsoft Graph, the scanner (Qualys), Jira, and every lane's
  recipients (`cti-mailer` checks them all). 2.0's example core file leaves
  them commented out, so a new box sets none of them, but a box that runs one
  lane still keeps every shared setting in core and every lane sees it. Split
  them by system: `graph.env`, `qualys.env`, `jira.env` (and the metrics
  lane's TotalCloud, KnowBe4 and Nagomi) beside the lane files, each loaded
  only by the units of lanes that use that system (the lane manifests already
  say which, as `credentials.map` does), and each lane's recipients back in
  its own file. Touches the unit generator (`scripts/lanes`),
  `settings.manifest` placement and `fleet-config check`,
  `cti-agent-onboard`, and an installer step that moves settings out of an
  existing box's core file. About 2 to 3 days.
- **Settings readers by what is read, not what is named (a later 2.x).** The
  generator credits every command importing a Go package with each setting
  the package names, even in a comment or hint. 2.0.2 excepted one
  (`NAMES_ONLY` in `scripts/settings-manifest`); counting only real reads
  drops dozens of readers and moves 77 lines out of the example core file, so
  it needs an installer step that moves those settings on existing boxes.
- **Split the repo: a base fleet, and lanes you pick (2026-12-07).** One repo
  holds the base and all 14 lanes, so a box that wants one or two lanes
  downloads, builds and installs every lane's code, and each new lane makes
  that bigger. Instead: a base repo with the orchestrator, the wrappers,
  `cti-mailer`, the installer, doctor, onboard, `fleet-config`, the shared
  libraries and the generators, plus a repo (or directory) per lane holding
  its manifest, runner, Go commands, agent prompt, units and tests. Picking a
  lane downloads and enables only that lane: something like
  `sudo cti-agent-lane add mailbrief --dry-run` / `--for-real`, then onboard
  for its settings. What has to be solved first:
  - Go's `internal/` rule: a lane in another module can't import
    `cti-agent/internal/...`. The shared packages (graph, mailer, audit,
    modelcall, health, ...) need a public, versioned API, and lane-only
    packages (mailbrief, protonintake, supplier, ...) move out with their
    lane. The no-dependency rule (`scripts/sbom.py`) has to allow first-party
    lane modules.
  - The generated files (`lanes.list`, `settings.manifest`,
    `lane-settings.list`, `credentials.map`, the orchestrator notes in
    `fleet/CLAUDE.md`) are made from every lane at build time. They'd be made
    on the box from the lanes it has.
  - Supply chain: today the box builds one exact, pinned commit, offline, as
    root. Each lane needs the same: a pinned commit or signed tag, verified
    before it is built, root-owned once installed, and a statement of the
    base versions it works with.
  - Releases and tests: a base release needs every published lane tested
    against it, and the check-in eval needs the lanes a box runs. The company
    mirror and the Prime scan each cover more than one repo.
  - Upgrade: existing boxes move to the split layout with no change in which
    lanes run (`FLEET_LANES` already says which).
  Large, and a 3.0 (the upgrade needs the operator to act). The plan needs
  designing before any of it is built, and "Settings files per system"
  should land first: each lane then owns its own settings file.
- **A health report for every other lane (a later 2.x).** The contract shipped in
  2.0 (`internal/health`, the manifest's `[health]`, `fleet-health`, the org
  pack's `expected-gaps.txt`), and appscan has a report. The rest carry
  `health_exempt = "planned for a later 2.x release: ..."`, saying what each will report:
  - checkin: the credential checks, so `run-credcheck`'s report goes through
    the same delta, and the beat stops reading `credcheck.txt` itself
  - digest: the advisory mail read, and the CVEs the scanner couldn't map
  - scout: the feeds that have gone silent
  - patchtuesday: a month whose synopsis wasn't sent
  - domains: domains in `domains.txt` the weekly check couldn't reach
  - vmscan: scan schedules that didn't launch, networks no scan reaches
  - supplier: requests whose form couldn't be read
  - mailbox: mail left with no processing record
  - proton: Bridge unreachable, and Proton mail left out over `--max`
  - mailbrief: messages the model could not sort, and mail over
    `MAILBRIEF_MAX`
  - mailclean: messages kept back, and moves that failed

  Each one adds a `[health]` table in place of `health_exempt`, and
  a report written with `internal/health`. When a lane's report covers what
  its journal check did, that lane's row in the check-in skill's Scheduled
  work table can go.
- **Narrow each unit's secrets from "could read" to "does read."** The grants
  are generated from which programs a unit could run, so most lanes get more
  than they use (the check-in was narrowed by hand in 2.0). Do it one lane at
  a time, testing each with only its grants. The same per-function reads
  would shrink `00-core.env`, which holds anything a shared program names.
- **1Password as the source of truth for secrets**: one field per secret, a
  committed template of `op://` references rendered with `op inject` on
  the operator's Mac at setup or rotation, then stored on the box with
  `cti-agent-secrets set`. No 1Password token on the server.
- **Fleet housekeeping**: watch and trim the fleet's own data so the box never
  fills up quietly. That covers the board and its archive, `memory.db` (size,
  pruning, VACUUM), free disk with a warning before it is critical, journal
  and log rotation, and the dated reports, previews and KB cache in `state/`,
  reported through the alert path or the check-in. Not designed.
- **A container image** for deployment, after 2.0: the install layout is now
  set by `layout.env`, which is most of what an image needs.
- **Run a personal fleet on macOS.** A fleet for one person's own chores,
  run on their Mac, holding only their own credentials and mailing only
  them. The fleet assumes Fedora and systemd today. Two ways to get there,
  estimated 2026-12-04 for the operator and Claude working together. Not
  designed.
  - **Option A: a Fedora VM on the Mac (about 1 day; do this first).** A
    small Fedora VM (Lima, OrbStack or UTM) that starts at login, installed
    with `install-fedora.sh` as it is, with `FLEET_LANES` set to the
    personal lanes. No code changes. It keeps the whole security model:
    systemd credentials encrypted to the machine and granted per lane, the
    units' sandboxing, the guard, the audit trail and the update rollback.
    Costs 1 to 2 GB of memory and a VM to keep running. The work: pick the
    VM tool, write the start-at-login step and a short guide
    (`docs/guides/macos-vm.md`), and check that a timer missed while the
    laptop slept runs on wake (`Persistent=true`).
  - **Option B: a native macOS port (about 9 to 13 days, plus a week's
    soak).** Only if Option A proves the personal fleet is worth it. The Go
    builds for `darwin/arm64` unchanged, the runners use no bash 4
    features, and `internal/fleetenv` reads secrets from whatever folder
    `CREDENTIALS_DIRECTORY` names, so the work is the systemd layer:

    | Piece | Days |
    |---|---|
    | Design note: what macOS gives up, and a SECURITY.md section | 0.5 |
    | Secrets: a wrapper that copies a lane's own Keychain items into a private 0700 folder, sets `CREDENTIALS_DIRECTORY`, runs the lane and removes the folder; a Keychain backend for `cti-agent-secrets` | 1.5-2 |
    | Scheduling: launchd agents generated from the lane manifests by `scripts/lanes`, `on_calendar` translated to `StartCalendarInterval`, and a wrapper that calls `cti-alert` on failure (launchd has no `OnFailure=`) | 1.5-2 |
    | Logs: `cti-alert`'s `journalctl`/`systemctl` reads and the audit trail's journal fallback move to log files | 1 |
    | Linux-only shell: about 20 lines of `date -d`, `stat -c`, `sed -i`, `readlink -f`, `flock`, `/proc` | 0.5-1 |
    | `install-macos.sh`, update, rollback and doctor: no dnf, SELinux, service account or `systemd-run` | 2-3 |
    | The check-in: the guard's and the Read denies' paths, Claude Code's location | 0.5-1 |
    | Tests for the wrapper and the generator, and a macOS job in CI | 1 |
    | Docs: a macOS install guide, man pages | 1 |

    What it gives up, which is why it is for a personal fleet only and
    never one holding an organization's credentials: no per-lane sandbox
    (systemd's hardening has no macOS equivalent), secrets in one login
    Keychain that any process of the user's can read (the wrapper hands
    each lane only its own, but nothing below it enforces that), and jobs
    that run only while the user is logged in, with the Keychain unlocked.
