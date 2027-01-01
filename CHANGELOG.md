# Changelog

## How this is versioned

[Semantic Versioning 2.0.0](https://semver.org), from 2.1.0 on. Other teams run
this fleet and decide when to upgrade from the version number alone, so the
number is a promise about what an upgrade can break.

A version is `MAJOR.MINOR.PATCH`, always three numbers:

| Bump | When | What you do |
|---|---|---|
| Major: `3.0.0` | Something in the public interface below changed incompatibly or was removed | Read the entry before upgrading. Change your config, scripts or credentials as it says |
| Minor: `2.1.0` | New lanes, commands, flags, settings or output. Nothing in the public interface breaks | Upgrade. Read the entry if you want a new feature |
| Patch: `2.0.3` | Fixes only. Nothing new, nothing removed | Upgrade |

### The public interface

This is what a minor or patch release will not break:

- **Commands and flags** in `fleet-kit/fleet/commands.manifest`: their names,
  what they do, and the exit statuses scripts check.
- **Settings and secrets** in `fleet-kit/fleet/settings.manifest`: their names,
  what they mean, and their defaults. A new setting is optional and off, or
  its default keeps the old behaviour.
- **Files and records other tools read:** the enriched JSON, the ticket map,
  the fleet's Jira labels and the exposure state stored on tickets, the
  install paths under `/opt`, `/etc` and `/var/lib/cti-agent`, and the systemd
  unit and timer names.

The wording and layout of the emails and reports are not part of it. They
improve in minor releases, and the entry says how.

### Deprecation

A setting, flag or command is never removed or renamed without warning. It is
marked deprecated in a minor release, keeps working and logs a warning, and is
removed only in the next major release. The deprecation entry names what
replaces it.

### Pre-releases

A release candidate is the coming version plus `-rc.N`: `2.1.0-rc.1`, then
`2.1.0-rc.2`. The dot makes `rc.10` sort after `rc.9`. A candidate is marked
Pre-release on GitHub, is never Latest, and is never pushed to the company
mirror. Each candidate has its own CHANGELOG heading, as does the final.

### Every entry ends with **Upgrade**

Each entry says exactly what to do when upgrading. If it says "nothing", there
is nothing.

### Versions before 2.1.0

The tags up to 2.0.2 (`2.0`, `2.0-rc1` to `2.0-rc10`, and 1.x in
[docs/CHANGELOG-1.x.md](docs/CHANGELOG-1.x.md)) used a looser scheme that
predates this rule. They stay as they are, because a pushed tag never moves.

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

## Unreleased

### Added

- **Advisory triage reads PDF attachments.** Some threat-intel senders put the
  report, and every indicator in it, in a PDF and only a summary in the mail,
  so the fleet never looked those indicators up. Ingest now adds the text of
  the PDFs to the message: its CVEs go to the brief, and its indicators and
  products through Falcon, the same as the mail's own text.
  - **Only mail from an authenticated sender on `TRIAGE_SENDERS`** (default
    `MAILBOX_FEED_SENDERS`) has its PDFs opened, never the scanner's. Nobody
    else's attachments are fetched.
  - **Only PDFs are read**, up to 10 MB each, 3 per message and 40 per run.
    Any other file, and any PDF that can't be read (encrypted, a scan), is
    named in a `Note:` under that advisory.
  - A hash that a narrow table column wrapped is put back together.
  - There is nothing to set. `cti-triage --message` takes a PDF too.

### Fixed

- **A defanged file name is no longer looked up as a domain.** `b[.]php` in an
  advisory used up one of its 25 indicator lookups.

## 2.4.0 — 2027-01-01

A minor release: new settings and flags, off until you set them; indicator
sightings sorted and explained; and the fixes from a security review of everything added since 2.0.

**Don't rely on "not seen" in any advisory report before 2026-12-30.** Falcon
indicator lookups read zero hosts for everything until then (see Fixed).

### Added

- **The compromise-assessment brief also comes as a PDF.** Some people could
  not open the HTML attachment. `run-assess` now attaches
  `assessment-brief-YYYY-MM.pdf` beside `assessment-brief-YYYY-MM.html`. Both
  are written from the same content. The PDF is landscape Letter with page
  numbers, and each table's header repeats on every page. The summary-only
  audience (`ASSESS_SUMMARY_ONLY_TO`) still gets no attachment.
  `cti-assess --brief-pdf-out FILE` writes it, `internal/pdf` builds it with
  the standard library, and `cti-mailer` sends a `.pdf` as `application/pdf`.
  A PDF that cannot be made, or would make the email too large, is left out
  with a warning in the log; the email still goes.
- **Tickets for the compromise assessment's top list.** With `ASSESS_TICKETS=1`,
  `run-assess` files one ticket per action in `JIRA_PROJECT_KEY` before the
  email goes out, and the email and the brief show each key. A ticket says what
  to do and why, and lists the findings with the assessor's counts,
  CrowdStrike's count now and the assessor's advice. Host and user names are
  replaced where they are recognized; a plain name in letters only can pass.
  Each carries `cti-assess`, `cti-assess-<action>` and `Security-Remediation`.
  The next deck that lists the action again adds a comment, not a second
  ticket. The fleet never closes one. Open vulnerabilities get none: the CVE
  tickets cover them. A ticket failure never stops the email. The list
  made for a deck is kept, so a run repeated after a failed send files nothing
  extra. New flags:
  `cti-jira --assess-tickets`, and `cti-assess --tickets-out`, `--report-out`,
  `--report-in` and `--stamp-tickets`. The follow-up counts these tickets and
  the Daily Brief lists them under FLEET TICKETS. The unit may now run for 30
  minutes, not 20, and reads the Jira credentials.
- **A link to the assessor's deck.** The assessment email, the brief and each
  ticket link to the deck in SharePoint. It opens only for people who have
  access to that site.
- **Remediation tickets carry the label `Security-Remediation`.** The help desk
  filters a queue on it, so these tickets skip triage. It goes on every new CVE,
  AppSec, Defender (attack path and alert), compromise assessment and domains
  lock-down ticket. It does not go on supplier reviews, the network spreadsheet
  ticket or test tickets.
  The labels already on those tickets are unchanged.
- **A TLS grade for every website, from Qualys SSL Labs.** With
  `APPSCAN_SSLLABS_EMAIL` set, the Friday AppSec run grades every web app's host
  and every live website before the report: oldest grade first, at most three
  at a time, within `APPSCAN_SSLLABS_MINUTES` (30). The weekly report shows a
  `TLS:` line under each application, a TLS, OTHER WEBSITES section and the
  count below A in its opening line. Each owner's email shows its website's
  grade. Any A is fine; T and M count as below A. Grades link to SSL Labs's
  results page, are never published, and are kept in
  `state/appscan-ssllabs.json`. A name that resolves only to private
  addresses is never sent. No Jira tickets. The daily audit adds the health
  kinds `ssllabs_unavailable` and `ssllabs_stale`. New flags:
  `cti-appscan --ssllabs-grade`, `--ssllabs-register` (with `--ssllabs-first`,
  `--ssllabs-last`, `--ssllabs-org`), `--ssllabs-check`, and `--dry-run` /
  `--for-real` for the first two. New package `internal/ssllabs`.
- **A known-positive check on every Falcon indicator run.** Triage and
  `run-iocrecheck` first look up `TRIAGE_CANARY`. If Falcon says nobody
  contacted it, the re-check fails and alerts, and triage reports its
  lookups as failed instead of "not seen". Unset, each run warns that it can't
  tell. `cti-falcon --recheck --canary DOMAIN` is the flag behind it.
- **A sighting says what the advisory calls it.** The alert email and the
  brief show the advisory's own words for the indicator, such as the heading
  over the list it was in. The judge still never sees the advisory's text.
- **The judge also asks whether our people could meet the threat**, not only
  whether we run the software. A hacked shop checkout is `possible` even
  though no inventory will ever list it.
- A check-in eval scenario, `sighting-not-noise`.

### Changed

- **The re-check sorts its sightings.** Our own addresses and very busy sites
  (100 hosts or more at the first look) are listed once in the brief and not
  alerted. Everything else is alerted, and each one is named for as long as the
  email has room, not only the first three.
- **The orchestrator may not dismiss sightings as a batch.** It says what each
  one is, or "not explained", and leaves it open until the operator answers.
  In December it called a mixed batch noise; five of the fourteen were card
  skimmers on shopping sites employees had used.
- A count at Falcon's limit reads "100 or more", not "100".
- The re-check also looks up indicators that triage couldn't (a failed lookup,
  or over its limit).

### Security

From a security review of everything added since 2.0.

- **`cti-agent-update` runs the kit it checked.** It checked the kit's resolved
  path and then ran the path written at install time. A user who could write
  the folder holding the kit could change where that path led between the two,
  and have root run their script. It now runs the resolved path, and refuses a
  kit with any symbolic link in it.
- **Units import fewer secrets.** The Defender units no longer get the Claude
  token, the NVD key or the Qualys login, and the assess unit no longer gets
  the NVD key or the Qualys login. Seven other units lose the NVD key, and five
  of those the Claude token: `cti-mailer --check` only reported whether they
  were set, and no longer does. `cti-jira` no longer needs the Qualys login for
  `--defender-paths`, `--defender-alerts` and `--assess-tickets`.
- **A new sighting is recorded only when its email was sent.** `cti-alert` exits
  0 when the email fails, so `run-iocrecheck` recorded the sighting as reported
  and nobody was told. The run now fails and the next one reports it again.
- **Only an indicator's first host is alerted.** The re-check alerted on any
  rise in host count, so mail listing busy domains could raise an alert every 4
  hours. A larger count of an indicator already on our hosts is now printed as
  `RISE:` and listed in the brief. Indicators from `TRIAGE_SENDERS` are looked
  up first, so other mail cannot push them past the lookup cap.
- **A stricter filter on the brief's `Check:` lines.** It refuses anything
  shaped like a domain or a mail address, exclusions, detect-only modes,
  `Set-MpPreference` and `-Disable` switches, and requests to send a password
  or a configuration. The brief also defangs each check where it prints it. A
  check that names a dotted setting is refused as well.
- **Outside mail naming KEV CVEs no longer goes ahead of vendor mail.** CISA KEV
  now ranks a CVE for lookup only among CVEs from the same kind of sender.
- **Names in the assessment's trend tables are replaced too**, in the email, the
  brief, the tickets and what the model sees. IPv6 addresses and short host
  names such as `WEB01` are now recognized.
- **A crafted deck can no longer hold the assess lane at full CPU.** A paragraph
  (4 KB), a finding's text (16 KB) and a deck's text (4 MB) are capped, and
  anything cut is reported as unread.

### Fixed

- **Falcon indicator lookups read zero hosts for every indicator.** The answer
  lists the hosts and gives no total, and the code read only the total. The fix
  shipped in 2.3.0, without a note, as part of another change. It is now
  tested on its own.
- **A wrong `QUALYS_TAG_IDS` no longer tells IT to close every ticket.** When five
  or more re-checked tickets had hosts and none has any under the tag scope,
  the follow-up changes no ticket, `cti-jira` exits 3 and `run-digest` emails
  the operator. The digest still goes out.
- **A Defender alert ticket stays open until every alert on it is closed.** Past
  100 alerts in a group, the rest were not read. The ticket lists the first 100
  and says how many more there are.
- **One Defender ticket when the email fails across midnight UTC.** A new alert's
  ticket takes its day from the alert, not from the run. An alert that
  reopens still takes the day of the run.
- **An attack path with an unknown risk level is kept.** It was dropped and then
  reported as closed. It is now in the email and the tickets, and in the health
  report as `unreadable_row`.
- **Two assessment findings with the same words no longer stop the email.** Each
  gets its own ticket name, and a tickets file that cannot be written costs the
  tickets, not the email.
- **An assessment ticket is found again when its count is above twelve.**
  "Fourteen (14)" becoming "Fifteen (15)" filed a second ticket.
- **TLS grades survive a failed name lookup or an unreadable website list.** Both
  used to erase grades with nothing in the health report.
- **Apostrophes in the assessment email's notes on the top list.** The lines
  under the list were escaped twice, so "It's" could show as `It&#39;s`.

**Upgrade:** rerun the installer. Then, if you use advisory triage, set
`TRIAGE_CANARY` in `/etc/cti-agent/fleet.d/digest.env` to a domain your computers
contact every day, such as `login.microsoftonline.com`, and try
`sudo cti-agent run-iocrecheck --dry-run`.

Assessment tickets are off until you turn them
on: read the tickets in `sudo cti-agent run-assess --to-dev` with
`ASSESS_TICKETS=1` in `/etc/cti-agent/fleet.d/assess.env`, which files nothing.
The next real run then files them. A deck already mailed gets no tickets until
the next one. Tickets already open do not get `Security-Remediation` from the
fleet: add it to them once with a bulk change in Jira.

The installer rewrites the units and `cti-agent-update`; there is no setting to
change. If `sudo cti-agent-update --dry-run` then refuses the kit over a
symbolic link, look at where it leads and remove it. An open Defender ticket
with more than 100 alerts gets one comment. An assessment ticket whose finding
has a count word above twelve, or names a short host, is filed once more under
its new name: close the older one by hand.

TLS grades are off until you turn them on: set `APPSCAN_SSLLABS_EMAIL` in
`/etc/cti-agent/fleet.d/00-core.env` to a work address, then run
`sudo cti-agent cti-appscan --ssllabs-register --ssllabs-first NAME
--ssllabs-last NAME --dry-run` and again with `--for-real`, then
`--ssllabs-check` and `--ssllabs-grade --dry-run`. The next Friday run grades.

## 2.3.1 — 2026-12-31

Upgrade if you run the VM scan lane: on earlier versions its two Qualys calls
no longer work. There is no setting to change.

### Fixed

- **The VM scan report reads Qualys's scan list and scan schedules again.**
  Qualys refused both calls on 2026-12-31. Its API life cycle page gives
  December 2026 as end of life for the versions the lane used, so the scan
  list moves from 2.0 to 3.0 and the schedules from 2.0 to 5.0. Without them
  the report fell back to the results emails alone and could not tell which
  scheduled scans never ran.
- **A Qualys refusal says why.** Qualys sends some refusals with HTTP 200 and a
  different root element, and the scan list, scan schedule and Asset Group
  calls reported those as "did not parse", hiding the code and message. They
  now print both.
- **A retirement notice is not a truncated list.** Those three calls rejected a
  list carrying any warning. A notice that the API version is being retired is
  now logged and the list is used; any other warning is still refused.
- **A changed layout is an error, not a blank report.** If no scan in the list
  has a readable title and launch time, or no schedule a readable title and
  active flag, the call fails and says so. `cti-vmscan --check` also counts the
  scans that name their Asset Groups.

## 2.3.0 — 2026-12-30

### Added

- **Defender for Cloud security alerts** (`run-defender --alerts`,
  `cti-defender --alerts`, `cti-jira --defender-alerts`, the new
  `cti-agent-defender-alerts.timer`). The Defender lane read attack paths
  only, so a High alert ("Potential SQL Injection" on a SQL VM, 27 December)
  reached people only through Microsoft's email and a hand-forward to the help
  desk. Every 15 minutes the alert run now reads Defender's alerts from Azure
  Resource Graph with the same app, and mails `DEFENDER_TO` when an alert at
  `DEFENDER_ALERT_MIN_SEVERITY` (default High) is new, reopened, or closed in
  Defender. Each alert says whether its VM is on an open attack path, its OS
  and power state, what Microsoft says happened, its entities (addresses
  defanged), and Microsoft's remediation steps. One URGENT Jira ticket per
  resource per day; later alerts on it the same day are comments; the fleet
  closes the ticket when every alert on it is Resolved or Dismissed in
  Defender, if the project is in `JIRA_ALLOW_CLOSE` (all Dismissed can use its
  own transition: `JIRA_DEFENDER_DISMISS_TRANSITION`, `_RESOLUTION`). An alert
  is never closed because it stopped being returned. Its own lock and state
  (`state/defender-alerts.json`); the path run's health report adds
  `alerts_stale` and `alerts_unreadable`. `cti-defender --check` prints a
  second line counting the alerts the app can read, and how many Microsoft
  masks (Resource Graph returns an alert's sensitive details as `****` to a
  reader without access to them; the report says so and links to the
  portal). The query reads Resource Graph's PascalCase property names
  (`TimeGeneratedUtc`); the first build filtered on the REST API's camelCase,
  found nothing, and `--check` said 0 alerts on a tenant with 64.

  **Upgrade:** off until you turn it on. After the path timer works, run
  `sudo cti-agent cti-defender --check` (its new alerts line must say OK),
  read one `sudo cti-agent run-defender --alerts --dry-run`, then `sudo
  systemctl enable --now cti-agent-defender-alerts.timer`. To let the fleet
  close alert tickets, put the Defender project in `JIRA_ALLOW_CLOSE` and set
  `JIRA_CLOSE_TRANSITION`. New optional settings:
  `DEFENDER_ALERT_MIN_SEVERITY` and `DEFENDER_ALERTS_LOOKBACK_DAYS` in
  `defender.env`; `JIRA_DEFENDER_DISMISS_TRANSITION` and
  `JIRA_DEFENDER_DISMISS_RESOLUTION` in `00-core.env`. Keep Microsoft's email
  hand-forward going for two weeks and compare before stopping it.

- **The assess lane: the monthly compromise-assessment deck** (`run-assess`,
  `cti-assess`, the new `cti-agent-assess.timer`, daily). The assessor's
  monthly deck runs to about 60 slides; nobody read it end to end, and its
  numbers went unchecked. Each day the lane lists the assessor's SharePoint
  folder (read-only, the fleet's Graph app with Sites.Selected on that one
  site) and, when a final .pptx is new or changed (by content tag; a name starting
  DRAFT is left alone), mails `ASSESS_TO` one email: a one-screen executive
  summary as the body (risk level, open findings by severity against last
  month, the biggest better and worse trends, possible signs of compromise
  whatever their rating, a top-10 preview
  by a code score with related findings joined into one action, one coverage line
  and one deck-problems line) and the full brief attached (every finding, the
  trend tables, every problem). It parses the slide XML, not extracted text:
  trend tables are real rows, letters PowerPoint draws itself are counted out,
  and each text box goes to the finding heading above it, since one slide can
  hold several. Hidden slides are left out. It checks the
  deck against itself (a printed change that does not match its numbers, a
  number word that disagrees with its digits such as "Five (7)", a number of
  checks that disagrees with the findings listed) and lists what it could not
  read instead of guessing, including any area with no finding
  slide read, a trend row, a severity tag or a table it does not understand,
  and a slide the AI read only in part. A finding that covers two checks
  ("Inbound/Outbound Filters") is not a wrong total. **It sets every number
  beside what CrowdStrike says now** (cloud rules, SaaS checks, open
  vulnerabilities, managed hosts): the email says how many are unchanged,
  higher or lower, names the biggest moves and says where each top-10 action
  stands; the brief lists every number with the rule it was matched to.
  Findings are matched to rules by wording, never by the count, and one that
  fits no rule, or two alike, is "not matched". A stale check, a pass that
  looked at nothing and a rule that is no longer listed are "not measured" or
  "not matched", never fixed. CrowdStrike failing never stops the email. **The top 10 is
  chosen by AI, checked by code.** Points (severity, exposure, signs of
  compromise, known-exploited vulnerabilities) pick the 40 best actions; with
  `ASSESS_MODEL` set, a model with no tools chooses and orders the ten from
  counts alone, with a reason that must cite its facts. Code drops unknown
  picks and reasons whose numbers are not in those facts, and compromised
  passwords and suspicious inbox rules are always in. The email shows each
  action's place by points and what points alone would have had. With no
  model, or when it fails or refuses, the points' order stands and the email
  says so. An action CrowdStrike reads as fully clear is left out, and named.
  The same setting lets the model read a
  finding slide the parser could not, and only items
  whose text is in the slide are kept, marked "read by AI". Counts only:
  summaries replace quoted names and domain names. The deck and its parsed
  findings stay in `state/assess/` (0600). No tickets yet; the top 10 says
  "not filed". New: `DriveFolderChildren` in the Graph client, a folder
  listing that follows next links only to Graph.

  **Upgrade:** off until you add `assess` to `FLEET_LANES`. Grant the fleet's
  Graph app Sites.Selected read on the assessor's site, set `ASSESS_DRIVE_ID`,
  `ASSESS_FOLDER`, `ASSESS_TO` and `ASSESS_ALLOW_TO` in `assess.env`, run
  `sudo cti-agent cti-assess --check`, read one `sudo cti-agent run-assess
  --dry-run` (summary and brief), send one `--to-dev`, then enable
  `cti-agent-assess.timer`. For the CrowdStrike comparison, tick Read for
  Cloud Security API Detections, SaaS Security and Vulnerabilities on the
  API client `cti-falcon` uses (Assets is there already); `cti-assess --check`
  tries each and fails when one cannot be read. With no `FALCON_*` credentials
  stored, the email says the numbers were not checked. The first real run mails only the newest deck and
  records the older ones as the baseline. Optional: `ASSESS_ASSESSOR`,
  `ASSESS_TOP_N`, `ASSESS_MODEL`, and `ASSESS_SUMMARY_ONLY_TO` /
  `ASSESS_SUMMARY_ONLY_ALLOW_TO` for a second audience that gets the summary
  without the brief.

### Fixed

- **The check-in eval (`task eval:checkin`) failed beats for its own faults.**
  It dated its invented fleets yesterday when run outside 15:00 to 24:00 UTC,
  gave each one a path so long that the model mistyped it, and counted a call
  the guard refused twice. It now refuses to start when the dates would not
  match (`--any-hour` overrides), uses one short folder per fleet, and counts
  each refused call once. The 2.3.0 baseline is in HARNESS.md: 36 of 36.

  **Upgrade:** nothing. The eval runs on a development machine only.

### Security

- **A secret scan gate: `task secrets` (gitleaks), in `task check` and `task
  ship`.** The repository is public, so a secret in any commit is published
  at the push, and rewriting history does not take it back: the only fix is
  to rotate it. Until now no gate looked for secrets at all. The new step
  scans every commit on the branch, staged and unstaged changes, and new
  files git does not ignore; ignored files (`*.env`, `.logs/`) never leave
  the machine and are not scanned. A first scan of all 1,005 commits on
  2026-12-26 found no real secret: three false positives in tests (two
  public API hostnames and an invented JWT), now listed in `.gitleaksignore`
  or marked `gitleaks:allow` on the line.

  **Upgrade:** nothing on the box. To run the gates on a dev machine,
  install gitleaks (`brew install gitleaks`); `task secrets` says how if it
  is missing.

### Documentation

- **A guide for the assess lane** ([docs/lanes/assess.md](docs/lanes/assess.md),
  RUNBOOK 11t, in the manual), and
  [What's new in 2.3.0](docs/release-2.3-announcement.md). Every document that
  lists the lanes, the timers, the settings or the parts that use AI now has
  the assess lane and the Defender security alerts, and SECURITY.md covers
  both.

  **Upgrade:** nothing.

## 2.2.0 — 2026-12-22

### Added

- **A Defender for Cloud lane** (`@defender`, `run-defender`, `cti-defender`).
  Every 4 hours it reads Microsoft Defender for Cloud's attack paths from Azure
  Resource Graph, read-only, as its own app registration with the Reader role,
  and mails `DEFENDER_TO` only when a path is new, reopened, worse or closed.
  Each path leads with its exposure ("RDP 3389/TCP open to any address"),
  then the VM, its resource group, subscription, public IP, OS, power state
  and owner tag, then one line per vulnerable package (CVE count, max CVSS,
  CVEs on CISA KEV, fixed version). "Worse" means a higher risk, a CVE now on
  KEV or a newly vulnerable package, never a higher CVE count. Azure gives a
  path no timestamps, so the lane keeps its own first seen in
  `state/defender-paths.json`. Its health report lists subscriptions without
  Defender CSPM, where no attack path can show. New settings in
  `defender.env`: `DEFENDER_TO`, `DEFENDER_ALLOW_TO` (no fallback),
  `DEFENDER_SUBSCRIPTIONS`, `DEFENDER_MIN_RISK`; new credentials
  `DEFENDER_CLIENT_ID` and `DEFENDER_CLIENT_SECRET`. Off until `FLEET_LANES`
  names it and both credentials are stored.
  Each open path at `DEFENDER_MIN_RISK` or above also gets ONE Jira ticket
  (`cti-jira --defender-paths`), unassigned, labelled `cti-defender-<path ID>`:
  filed URGENT (label `cti-defender-urgent`) when a CVE on the path is on
  CISA KEV, commented when the path gets worse, and commented, never closed,
  when the path drops out (a deallocated VM drops its path too). At most 20
  new tickets a run. Each path's Ticket line in the email says what happened,
  and the morning follow-up lists the tickets under FLEET TICKETS. Optional
  `JIRA_DEFENDER_PROJECT_KEY` and `JIRA_DEFENDER_ISSUE_TYPE` (else the
  fleet's project), which must be in `JIRA_ALLOW_CREATE`. The Defender unit
  now also imports the Jira credentials. Not yet: the Qualys and Falcon
  cross-checks, and archiving Defender's own notification emails.

  **Upgrade:** off until you turn it on. Register an Entra app with Reader on
  the management group (or the subscriptions), then
  `sudo cti-agent-secrets set DEFENDER_CLIENT_ID` and
  `sudo cti-agent-secrets set DEFENDER_CLIENT_SECRET`; set `DEFENDER_TO` and
  `DEFENDER_ALLOW_TO` in `fleet.d/defender.env`; run
  `sudo cti-agent cti-defender --check`, one `run-defender --dry-run` and one
  `--to-dev`; then add `defender` to `FLEET_LANES`
  ([docs/lanes/defender.md](docs/lanes/defender.md)).

- **Triage recommendations use the advisory's own guidance.** The reader now
  copies out, word for word, what each advisory says to do (`mitigations`)
  and what to look for (`detection`), up to three each per item. Code
  removes any passage not in the advisory, or under 10 characters, like
  quotes. The judge sees those passages (still inside the untrusted fence,
  still never the advisory itself) and turns them into checks tied to our
  facts: "patch the 9 hosts below 131.0.6778.86; until then, the advisory's
  workaround is to disable the JIT compiler". The reader's answer is now
  `cti-subjects/3`; the reader's instructions ship with it. A saved `/2`
  answer given to `--subjects-file` is refused; read the advisory again.

  Because an advisory is mail anyone can send, code holds those passages and
  every check to what a person can safely act on: a whole passage (not cut
  mid-word, nor from a sentence that negates it), no link, domain or IP
  address, nothing that would switch off or get past a defence ("disable the
  sensor", "allow traffic from"), and no check that says whether we are
  affected.

  **Upgrade:** nothing, unless you keep saved reader answers to replay with
  `--subjects-file`: those are `/2` and are refused, so read the advisory
  again to get a `/3` answer.

- **Up to five checks per verdict, 300 characters each** (were three and 200),
  and the brief shows all five. A verdict still `unlikely` after code raised
  what it knows keeps one check, for what Falcon can't see ("confirm the
  sites without a sensor don't run it"); code removes the rest, which the
  judge's instructions always asked for but code didn't enforce.

  **Upgrade:** nothing.

- **What's new in 2.1.0**
  ([docs/release-2.1-announcement.md](docs/release-2.1-announcement.md)): the
  release announcement, written after the 2.1.0 tag. `task docs:pdf` builds
  its PDF.

  **Upgrade:** nothing.

- **What's new in 2.2.0**
  ([docs/release-2.2-announcement.md](docs/release-2.2-announcement.md)): the
  release announcement, with the upgrade steps from 2.1.0 in one place.
  `task docs:pdf` builds its PDF.

  **Upgrade:** nothing.

- **The indicator re-check: advisories' indicators are looked up again every
  4 hours.** Advisory triage looked each indicator in the threat-intel mail
  (a domain, IP or hash from a threat-intel feed) up in Falcon once,
  when the advisory arrived. A host that met it on a later day was never
  found. The daily triage report now keeps every indicator it looked up
  (`indicators_checked`, new in `cti-advisories/1`). The new
  `run-iocrecheck` (`cti-agent-iocrecheck.timer`, every 4 hours at :45, in
  the digest lane) runs the new `cti-falcon --recheck` over the last
  `TRIAGE_RECHECK_DAYS` days of them (new setting, default 30). An indicator
  now seen on more hosts than before:
  - is mailed to the operator at once through `cti-alert` (`ESCALATION`),
    defanged;
  - heads the next daily brief's FLEET ADVISORIES as `SEEN SINCE TRIAGE`
    (new `cti-brief --ioc-recheck`);
  - is recorded in `state/ioc-recheck.json` once the alert has gone out, so
    it's reported once, and again only if it spreads further.

  Indicators the run could not look up (over its 500-lookup cap, or a
  failed lookup) are noted in the brief.

  It only reads Falcon, and its unit holds the Falcon and Graph credentials,
  not the model's.

  **Upgrade:** off until you turn it on. After triage has run for a week:
  `sudo cti-agent run-iocrecheck --dry-run`, then
  `sudo systemctl enable --now cti-agent-iocrecheck.timer`
  ([docs/lanes/triage.md](docs/lanes/triage.md#looking-indicators-up-again-run-iocrecheck)).
  The window fills up over its first 30 days: older reports kept only the
  indicators already seen.

- **CVE tickets say how to fix the problem.** A new "How to fix" section,
  after the field table, has one block per QID detected on our hosts (most
  hosts first, five in full, the rest one line each):
  - the QID's title from the Qualys KnowledgeBase, and a "No vendor patch:
    mitigate or retire" line when Qualys says there is no patch;
  - **the update each host is missing**, from what the scanner found on it:
    for Windows and .NET a table of KB, host count and an example of found
    and required versions ("KB5143583, 9 hosts, iisutil.dll 10.0.19041.5737
    -> 10.0.19041.7943"); for other software the versions it found;
  - the vendor's references as links (the VMware advisory, the MSRC page, the
    Oracle alert), which are the fix documents;
  - Qualys's own solution text, word for word;
  - on a KEV ticket, CISA's required action.

  Nothing in the section is written by the fleet: the text is Qualys's and the
  vendor's. When the KnowledgeBase can't be read, the ticket says so and is
  filed as before. The host CSV is now one row per host and QID:
  `hostname,cve,qid,qid_title,missing_kb,evidence`, with the scanner's
  evidence cleaned and cut to 400 characters, and any cell that starts like a
  spreadsheet formula prefixed with `'`. A follow-up comment about a newly
  detected QID carries that QID's fix block.

  For this, `cti-jira` asks Host List Detection for each detection's
  `RESULTS` (`show_results=1`) and reads the KnowledgeBase record of each
  detected QID once per run. Other lanes' detection calls are unchanged. The
  exposure state stored on a ticket gains `fix_steps_at`.

- **`cti-jira --post-fix-steps`**: gives each open CVE ticket filed before
  fix steps the same steps, once, as a comment with today's host CSV, and
  records it on the ticket so it is never posted twice. Closed tickets and
  tickets with no detections left are skipped. The dry run prints each
  comment.

  **Upgrade:** after installing, preview and then post the fix steps on the
  open tickets:
  `sudo cti-agent cti-jira --post-fix-steps --dry-run`, then
  `--for-real`. New tickets need nothing.

- **Jira priority follows the finding.** Every fleet ticket used to land on
  the project's default priority ("Normal (Low)" in CR), a CVE on CISA KEV
  included. Now each ticket gets one of four tiers, and new settings in
  `00-core.env` name the project's priority for each: `JIRA_PRIORITY_CRITICAL`,
  `JIRA_PRIORITY_HIGH`, `JIRA_PRIORITY_MEDIUM`, `JIRA_PRIORITY_LOW`. CVE
  tickets are critical on KEV, at CVSS 9.0+ or at QDS 90+; high at CVSS 7.0+,
  QDS 70+ or Qualys severity 5; medium at CVSS 4.0+ or QDS 40+. AppSec
  tickets follow the worst confirmed finding (Urgent critical, Critical high,
  Serious medium), and a potential-only finding counts a tier lower. Defender
  tickets follow the path's risk, and are critical when a CVE on the path is on
  KEV. The domains lock-down ticket is medium, the VM scan spreadsheet ticket
  low; supplier items get none. A tier left unset is filed without a priority,
  as before. A priority Jira refuses never costs a ticket: it is filed again
  without one, and the log says why.

  When an open ticket's finding gets worse (a CVE goes onto KEV, a Defender
  path is rated higher, an application's worst finding gets worse), the fleet
  raises the priority it set, with a comment saying why. It never lowers a
  priority, and never changes one a person set: it says once, in a comment,
  what it would choose. `JIRA_PRIORITY_RAISE=0` turns raising off (default 1).
  The priority the fleet set is kept on the ticket as the issue property
  `cti-priority`; tickets filed before this have none and are left alone.
  `cti-jira --check` now lists, for every project the fleet files into,
  whether its create screen has a priority and whether it offers each name.

  **Upgrade:** set the four names in `00-core.env` (for CR: `Critical`,
  `High`, `Medium`, `"Normal (Low)"`), run `sudo cti-agent cti-jira --check`
  and look for `<-` on the priority lines, then file one
  `cti-jira --test-ticket --for-real` and check its priority in Jira (it is
  filed at the low tier). Until the names are set, nothing changes.

### Changed

- **CVE tickets name only the QIDs found on our hosts.** The ticket's QID row
  listed every QID in the Qualys KnowledgeBase that mentions the CVE: every
  Linux distribution, appliance and old Windows build. One host with a kernel
  bug got about 250 (CR-26369), the VMware Tools ticket 52 for 24 hosts
  (CR-27009). The row is now **Detected QIDs**, only those with a detection,
  and the console query uses the same list. The host CSV's `qids` column is
  each host's own QIDs, where every row used to carry the whole list, so IT
  can sort by what a machine needs. This is the groundwork for fix steps on
  the ticket, which will come from these QIDs.

  The exposure state stored on each ticket gains `qids_detected`. When it is
  set, `qids` holds detected QIDs only. State without it still holds the full
  mapping; the follow-up doesn't compare the two kinds, so the open tickets
  aren't told dozens of QIDs are "no longer detected". Each ticket's state
  switches at its next comment. A newly detected QID still earns a comment,
  as a new mapped QID did; it now means a new detection on our hosts, not a
  new KnowledgeBase entry.

  **Upgrade:** nothing. Open tickets keep their old QID row until they're
  next commented on, and new tickets use the new one.

- **Tests cover the code a mutation audit found unprotected.** New tests for
  the Defender lane (path build order, parse bounds, the email), Azure retry
  and backoff, the Qualys rate limiter's edge cases and the Jira priority
  tiers. Seven tests that pinned whole email sentences now check the facts
  and the style tokens, so rewording an email no longer fails a test. Tests
  that passed a relative output path write to a temporary folder, so a
  broken refusal can't write into the source tree. Two duplicate tests are
  merged. No product code changed.

  **Upgrade:** nothing.

### Fixed

- **Advisory triage's indicator cap counted candidates, not lookups.** The
  25-lookup cap per advisory counted every candidate, including values
  that aren't a domain, IP or hash and are never looked up (a defanged
  address like `192[.]0[.]2[.]300`, say). An advisory with 25 of those ahead
  of its real indicators had none of them looked up, and said nothing. The
  cap now counts lookups made.

  **Upgrade:** nothing.

- **An advisory that hits a lookup cap says so in the brief.** When an
  advisory had more than 25 indicators, 10 techniques or 5 products, the
  rest were silently not looked up: the report didn't record it, and
  nothing said so. The advisory now carries a `Note:` line, such as
  `3 indicator(s) not looked up: over the cap of 25 per advisory`.

  **Upgrade:** nothing.

### Security

- **`cti-agent-update` refuses a kit that anyone but root could change
  (Prime threat 15934896).** The updater runs `update-fedora.sh` from the kit
  it was installed from, as root, and never checked who owned that checkout.
  A user who could write to it could replace the script and have the next
  `sudo cti-agent-update` run their code as root. Before it runs anything,
  the updater now checks that every file and folder in the kit, and every
  folder above it, is root's and writable by no one else (a sticky folder
  such as `/tmp` aside). If not, it refuses and prints the fix.

  **Upgrade:** `sudo cti-agent-update --for-real` installs the new updater;
  the check runs from the update after that. If the kit is not root's alone,
  that later update refuses: run
  `sudo chown -R root:root <kit> && sudo chmod -R go-w <kit>` (the message
  names the folder), or clone the kit to a folder only root can write, such
  as `/root/cti-agent-kit`, and install from there.

- **`install-fedora.sh --purge` says when it could not remove the fleet's
  account (Prime guardrail 15202779).** A failed `userdel`, for instance
  while the account still had processes running, was swallowed, and the
  purge reported the account removed while it, and its access, stayed. The
  purge now prints the error and how to finish (`pkill -u`, then `userdel`),
  and exits 1.

  **Upgrade:** nothing.

- **A forged staff address no longer jumps the supplier queue (Prime threat
  15934966).** When there are more supplier requests than one run takes,
  requests from staff go first. "Staff" was any From at a domain in the
  internal list, which anyone can write. A request now counts as staff only
  when the receiving mail server vouched for the sender. One that claims a
  staff domain without that waits with the first-time outside senders, and
  all such addresses at one domain share one per-sender cap, so changing the
  name before the @ gets no more threads.

  **Upgrade:** nothing.

- **Outside mail can no longer use up the digest's lookup budget ahead of
  vendor mail (Prime threat 15934914).** The digest looks up at most 1,500
  CVEs a run. After the trusted feeds' and colleagues' CVEs, the rest went
  oldest year first, so a few messages of old CVE IDs from anyone used the
  budget and current CVEs from vendor mail were reported "not looked up". The
  order is now: trusted feeds and colleagues' asks; CVEs on CISA KEV; CVEs
  named by mail from an authenticated sender; then the rest, newest year
  first in each group.

  **Upgrade:** nothing.

## 2.1.0 — 2026-12-15

### Added

- **`cti-vmscan --sla-probe`, groundwork for out-of-SLA tickets.** Read-only.
  It counts every confirmed open detection by severity and by days since
  first found, again with Qualys's superseded-QID filter, and looks up the
  most widespread QIDs in the KnowledgeBase to show which fields could group
  QIDs that one patch fixes. It prints QIDs and titles, never a host.
  `--sla-severities` (default 3,4,5) and `--sla-kb` (default 25) shape it.
  `VMSCAN_SLA_TAGS_INCLUDE` / `VMSCAN_SLA_TAGS_EXCLUDE` (vmscan.env) limit it
  to the assets your VMDR dashboard counts, for example the agent tag, so an
  asset seen by both a scan and its agent is not counted twice.
  Nothing files tickets yet; the probe's output decides how they are grouped.

  **Upgrade:** set `VMSCAN_SLA_TAGS_INCLUDE` (and `_EXCLUDE` if your
  dashboard excludes a tag) in `/etc/cti-agent/fleet.d/vmscan.env`, then run
  `sudo cti-agent cti-vmscan --sla-probe` once and keep the output.

- **`cti-vmscan --sla-explain`: the overdue fixes, grouped.** Read-only, step
  2 of the out-of-SLA tickets. It judges every confirmed open detection against
  the SLA in vmscan.env (`VMSCAN_SLA_DAYS_SEV5`, `_SEV4`, `_SEV3`), groups the
  overdue ones into fixes, and lists every group, the ones past
  `VMSCAN_TICKET_AFTER_SEV<N>` (the ones a ticket would be filed for) first.
  Ages come from the read without Qualys's superseded-QID filter, as the VMDR
  dashboard counts; the filtered read marks the current fix. Grouping: the
  optional `/etc/cti-agent/vmsla-groups.txt` (`VMSCAN_SLA_GROUPS_FILE`) first,
  then the software the KnowledgeBase names (one group per product's
  releases; for Windows only the KB-numbered monthly updates group), else the
  QID alone. It prints host counts, never a host, and prints HOLD and exits 1
  when any read is incomplete. Nothing files tickets yet.

  **Upgrade:** in `/etc/cti-agent/fleet.d/vmscan.env`, set the SLA
  (`VMSCAN_SLA_DAYS_SEV5=14`, `VMSCAN_SLA_DAYS_SEV4=30`,
  `VMSCAN_SLA_DAYS_SEV3=30` for example) and the first ticket age
  (`VMSCAN_TICKET_AFTER_SEV5=180`), then run
  `sudo cti-agent cti-vmscan --sla-explain` and keep the output.

- **`run-digest --no-ai`: rehearse the daily without the model.** It skips
  the advisory triage (the reader, the judge and the Falcon lookups between
  them), so a `--dry-run` or `--to-dev` costs no model usage and finishes in
  minutes. The rehearsal leaves FLEET ADVISORIES out and says so; everything
  else runs as usual, including the Jira preview. It is refused with
  `--for-real` (exit status 2), because a real brief without its advisories
  would read as a quiet day. The weekly calls no model, so on the weekly it
  changes nothing.

  **Upgrade:** nothing.

### Changed

- **Versions follow Semantic Versioning from 2.1.0.** Versions always have
  three numbers, and the bump is decided by a written public interface:
  commands and flags, settings and secrets, and the files and records other
  tools read. A setting, flag or command is deprecated in a minor release and
  removed only in the next major. Release candidates are `2.1.0-rc.1`; the
  release workflow and `scripts/release-notes.sh` accept that form and still
  read the older `2.0-rc1` tags. See "How this is versioned" at the top of this
  file.

  **Upgrade:** nothing.

- **Counting only Cloud Agent hosts: `QUALYS_TAG_IDS`.** A new fleet-wide
  setting of Qualys asset tag IDs, comma-separated. When set, every host
  detection lookup asks only for hosts with at least one of those tags
  (`use_tags=1`, `tag_set_by=id`, `tag_include_selector=any`,
  `tag_set_include`). That covers the daily and weekly brief, Patch Tuesday,
  and the Jira tickets IT gets: a CVE that only network scans see is "not
  detected", so it gets no ticket. Scan-only results are unreliable while
  authenticated scanning is immature, and one machine often shows up as two.
  A tag name in place of an ID is refused at start-up. When the setting is
  unset, every host counts, as before, and the log says so on each run.
  `QUALYS_TAG_LABEL` (e.g. `Cloud Agent`) names the scope in tickets.
  - **New tickets** carry a "Hosts counted" row naming the scope.
  - **Open tickets** record the scope they were counted under. The first run
    after the scope changes tells each open ticket once:
    - Cloud Agent hosts still left: a recount comment ("Recounted on hosts
      tagged Cloud Agent in Qualys only: 37 host(s) (was 52)"), the corrected
      host CSV attached and the title's count updated. IT works from that
      list, not the old one.
    - None left: a comment saying this is a change of scope, not a fix, and
      that IT can close the ticket. It never says "No detections remain".
      The fleet does not close it.

  **Upgrade:** in Qualys, find the Cloud Agent tag's ID (Asset Management >
  Tags). Then set `QUALYS_TAG_IDS=<id>` and `QUALYS_TAG_LABEL="Cloud Agent"` in
  `/etc/cti-agent/fleet.d/00-core.env`. To check, run
  `sudo cti-agent run-digest daily --dry-run` and look for the log line
  "Qualys host scope: hosts tagged Cloud Agent in Qualys".

### Fixed

- **`fleet-config check` names a settings file that no unit loads.** On one
  box, `fleet.d/mailbried.env` (a typo for `mailbrief.env`) was loaded by
  nothing, so none of its settings were set. `check` showed that only
  indirectly, listing each setting as IN THE WRONG FILE. It now says so once,
  by name: `mailbried.env: no unit loads it (did you mean mailbrief.env?)`.
  It counts this as a problem, and leaves the file's settings out of the
  check, so a required one shows as missing. The list of loaded files comes
  from the units' `EnvironmentFile=` lines, not a hand-kept list.

  **Upgrade:** nothing. Run `sudo cti-agent fleet-config check` once.

- **`fleet-config check` flags a value with an unquoted space.** A line like
  `MAILBRIEF_INTERESTS=board games,crowdfunding` made bash, sourcing the file,
  run `games,crowdfunding` as a command ("command not found"). systemd reads
  the whole line, so the unit and the runner saw different values, and
  `check` said nothing. It now reports the key and line as a problem, with
  the fix: quote the whole value. As always, it never prints the value.

  **Upgrade:** nothing. Run `sudo cti-agent fleet-config check` once.

- **INSTALL says which lanes need Claude Code.** Step 7 said only the
  check-in calls Claude and could be skipped without it, so a box running
  only the Proton lanes had no `claude`, and its first rollup listed every
  message as Not sorted. The supplier and mailbrief lanes call it too, and
  so does the digest when `TRIAGE_ENABLED=1`.
- **The installer checks outbound connectivity only for the lanes this box
  runs.** It dialled Microsoft, NVD, FIRST, CISA, MSRC and the two Patch
  Tuesday write-ups on every box, and Qualys, Jira, CrowdStrike, GoDaddy and
  Proofpoint whenever a setting named them, whatever `FLEET_LANES` said, so a
  box running only the Proton lanes got warnings for hosts it never uses, and
  a "QUALYS_BASE_URL is neither set nor stored" it did not need. Each host is
  now checked only when a lane in `FLEET_LANES` reads the setting that uses
  it (`lane-settings.list`), and the Patch Tuesday hosts only with that lane;
  a box with no lanes dials nothing and says so. The port 25 note is shown
  only with the domains lane. Tested in `fleet-kit/tests/test_fleet_lanes.py`,
  with the dial stubbed so nothing leaves the machine.

- **Mailbrief stops calling the model after a refused login.** With a
  revoked or expired Claude token, every message of a run was sent to the
  model and refused in turn, logging the same 401 once per message. The
  first refusal now ends the calls for that run: the rest of the mail is
  listed as Not sorted, the log says once how to renew the token, and the
  rollup says the login was refused. `internal/modelcall` reports a refused
  login as its own error (`ErrCredential`), so other model lanes can do the
  same.
- **`cti-mailbrief --check` tests the Claude login.** It only checked that
  a credential was set, so a revoked token passed the daily credential
  check and then failed every message of the next run. It now makes one
  short test call (billed like any other) and fails with the fix when the
  login is refused. The check resolves the `claude` binary with the same
  rules as `run-mailbrief`: on Linux only a root-owned copy in `/usr/bin` or
  `/usr/local/bin`, or `CLAUDE_BIN`, never one found earlier on the PATH
  (`modelcall.FindTrusted`).

**Upgrade:** `sudo cti-agent-update --for-real`. Nothing else is required.

### Security

- **No hostnames in the daily or weekly brief.** Emails are forwarded, and a
  machine name beside a CVE tells whoever reads it what to attack.
  - The brief's "Hosts" line now gives a count only. It used to name up to six
    machines.
  - The raw report attached to both emails is written with
    `REPORT_HOSTNAMES=count`. `run-digest` sets this itself, so no setting in
    the env can put names back in a mailed report.
  - The names are still in the Jira ticket's host CSV and the Qualys console.
  - `cti-kev --hosts` now shows no names either, because it reads the same
    report.

  **Upgrade:** nothing.

## 2.0.2 — 2026-12-07

### Fixed

- **`fleet-config check` no longer calls Graph and scanner settings missing
  on a box whose lanes do not use them.** A core setting marked required
  (`CLIENT_ID`, `CLIENT_SECRET`, `TENANT_ID`, `GRAPH_MAILBOX`, the Qualys
  three) counted as required as soon as `FLEET_LANES` named any lane, so a
  box running only proton, mailbrief and mailclean got 7 problems and a
  doctor FAIL. It is now required only when a lane in `FLEET_LANES` reads it,
  as `lane-settings.list` says. That list had the Proton lanes reading
  `GRAPH_MAILBOX` because they import `internal/graph` for its message type,
  and that package names the setting in an error hint; `scripts/settings-manifest`
  no longer counts that mention as a read (only that one: a wider rule would
  move settings between files on every box), so `cti-agent-onboard` no longer
  asks for it either. Tested in `fleet-kit/tests/test_lanes.py`.

**Upgrade:** `sudo cti-agent-update --for-real`. Nothing else is required. A box
that runs only the Proton lanes stops getting a doctor FAIL for settings it
does not use.

## 2.0.1 — 2026-12-07

### Changed

- **The documents now describe 2.0 as released.** 2.0 shipped with documents
  written for 2.0-rc10. They now cover opt-in lanes (`FLEET_LANES` unset or
  empty runs none, and a new box needs no settings until it picks lanes), the
  six-setting core file, the proton, mailbrief and mailclean lanes, and the
  2.0 PrimeSec fixes. Updated: the 2.0 brochure and announcement, README,
  INSTALL, CHEATSHEET, MANUAL, FORKING, SECURITY, ARCHITECTURE, HARNESS,
  LANES, INTERFACES, CONTRIBUTING, AGENT-FLEET-PATTERN, the guides, the lane
  guides, docs/lane-manifest.md, docs/org-pack.md, fleet-kit/README.md, the
  repository skills and the cti-checkin-verdict, fleet-board and cti-agent man
  pages. The 2.0 notes said the manual's Part I includes the 2.0 brochure; it
  does not, and has not since 2026-11-30, on purpose.
- **The analyst knows the three new lanes.** `fleet-kit/fleet/CLAUDE.md` has
  "What to know about each" notes for proton, mailbrief and mailclean (a
  personal mailbox's content never goes on the board; mailclean never
  deletes), their commands in the operator table and their board handles. The
  check-in skill says the proton and mailbrief rows apply only when those lanes
  are in `FLEET_LANES`, as the mailclean row already did.
- **The example core file's section headings say who needs them.** Microsoft
  Graph and the send gate are "required by the lanes that" use them, not on
  every box; the Proton Mail Bridge section names all three lanes that read it;
  and the personal mail sender lists no longer reuse section 12's number.

### Fixed

- **A GitHub Release is made again.** The Release workflow builds and tests
  the tag before it publishes (since 2.0-rc8), and on its Linux runner 12
  supplier-lane tests failed: their stub `claude` is owned by the runner's
  account, and on Linux the lane runs only a root-owned one. On a Mac that
  rule does not apply, so every local gate passed. 2.0-rc8 to 2.0 got no
  Release, and the Releases page still showed 2.0-rc7. The tests now give the
  lane a `uname` that says Darwin, as on a developer's checkout; the Linux
  refusal keeps its own test. Tested by running them with `uname` saying
  Linux (the same 12 fail) and Darwin (all pass).
- **The heartbeat is told which lanes the box does not run.** The verdict
  must give every lane outside `FLEET_LANES` state off, and the beat learned
  which only from the end of `fleet-timers --all`, which it can skip. In the
  check-in eval 2 beats of 36 did, reported proton, mailbrief and mailclean as
  unknown, and ended with an invalid verdict; a box upgraded to 2.0 runs none
  of the three, so the same could happen there. `run-checkin` now adds a
  `LANES OFF ON PURPOSE (not in FLEET_LANES): ...` line to the beat's prompt,
  naming each off lane's units from the installed `lanes.list`, by the same
  rule as `fleet-timers`. Tested in `fleet-kit/tests/test_lanes.py`.
- **The check-in eval measures 2.0 again.** Since opt-in lanes its invented
  box set no `FLEET_LANES`, so every beat that reported a lane as running had
  an invalid verdict, and the seeded lane-health state was never saved, so
  known gaps looked new; and its clock was the scenario's time today, so a run
  in the US evening dated every seeded report hours in the future. The 2.0
  baseline (36 of 36) ran in the afternoon and did not hit the first either,
  so it was most likely built from a checkout before opt-in lanes; this one
  replaces it. The invented box now runs the security lanes an upgraded box
  runs, its `fleet-timers` lists the rest as off on purpose, it has the lane
  list, its clock is never ahead of the real one, and its last Monday weekly
  is recorded as sent, so a run on a Monday afternoon no longer sees a weekly
  that ran today and never went out.

## 2.0 — 2026-12-06

### Added

- **The proton lane: Proton Mail as a second mailbox for the digest.**
  `cti-proton` reads one folder of a Proton Mail mailbox through Proton Mail
  Bridge on the box, daily at 05:45 (`cti-agent-proton.timer`), and saves
  the mail as text in `state/proton-latest.json`. The digest reads it beside
  the Graph mailbox (`cti-agent --proton-in`, passed by run-digest when the
  file exists) through every check Graph mail goes through; a sender counts
  as authenticated only by the Authentication-Results headers Proton itself
  added. Read-only by construction (IMAP EXAMINE and BODY.PEEK, a
  standard-library client in `internal/imapread` with no command that
  changes a mailbox), loopback only, and only when Bridge presents the
  certificate pinned in `PROTON_BRIDGE_CERT`. Its login
  (`PROTON_BRIDGE_USER`, `PROTON_BRIDGE_PASSWORD`) is imported only by its
  own unit and the credential check: the digest never holds it. Proton mail
  never goes in the processed-message log, so the mailbox cleanup can't act
  on it. A missing or stale file (over 26 hours) is a warning in the digest,
  never a failed brief. `cti-proton --check` runs in run-credcheck. Guide:
  [docs/lanes/proton.md](docs/lanes/proton.md); controls: SECURITY.md,
  "Proton Mail Bridge". Nothing to do on upgrade: the lane is off until
  `proton` is in `FLEET_LANES` and Bridge is set up on the box.

- **The personal mail lanes: the fleet as a personal mail assistant.**
  `run-mailbrief` (daily 07:00) reads a personal Proton mailbox through
  Bridge, sorts each new message into Needs you, Needs a reply, Worth a look,
  Routine or Junk, and mails the owner one rollup through Bridge's SMTP
  server. The model reads one message at a time with no tools: Claude with
  the owner's own login (the default, `MAILBRIEF_PROVIDER=claude`, model
  `haiku`), or a local Ollama model so mail never leaves the box. Code checks
  every answer and can only make it more careful; the owner's lists
  (`MAILBRIEF_VIP`, `MAILBRIEF_KNOWN`) overrule it, and a message it could not
  sort is never Junk. `cti-mailclean` (daily 06:30, its own lane, off until
  `mailclean` is in `FLEET_LANES`) moves what a rollup listed as Junk a day
  earlier into one folder with IMAP UID MOVE, and never deletes; the next
  rollup lists every move. New packages: `internal/smtpsend` (loopback,
  pinned certificate), `internal/mailbrief`, `internal/modelcall` (triage's
  model call, moved so a second lane can use it without triage's settings);
  `internal/imapread/move.go` is the one code path that can change Proton
  mail. The Proton settings now live in `00-core.env`, because three lanes
  read them. Guide: [docs/lanes/mailbrief.md](docs/lanes/mailbrief.md);
  controls: SECURITY.md, "Personal mail". Nothing to do on upgrade: both
  lanes are off until named in `FLEET_LANES`.

- **The 2.0 brochure and the What's new in 2.0 announcement**
  ([docs/fleet-brochure-2.0.md](docs/fleet-brochure-2.0.md),
  [docs/release-2.0-announcement.md](docs/release-2.0-announcement.md)). The
  brochure adds what rc7 to rc10 brought to the rc6 one: the analyst's guard
  failing closed, the supplier and flood limits, the offline build of the
  exact commit, the brief's contents line and ADV mark, and the lanes that say
  what they missed. The announcement covers everything since 1.7.2 and ends
  with the upgrade from 1.x. They replace the 2.0-rc1 and 2.0-rc6 brochures and
  the 2.0-rc1 announcement, which are removed; the manual's Part I now
  includes the 2.0 brochure.

### Changed

- **A new box's core settings file sets only what every box needs.** The
  example `00-core.env` set 52 settings, most of them for one system or one
  lane (Microsoft Graph, the scanner, Jira, recipients, timer times), on a box
  that runs no lane. It now sets six (the fleet's paths, `FLEET_ORG` and
  `FLEET_USER_AGENT`) and leaves the rest commented out with their defaults;
  `cti-agent-onboard` uncomments and fills in what the chosen lanes need.
  `QUALYS_KB_CACHE`, unset, now defaults to `$FLEET_HOME/state/` rather than
  the directory a command ran from. A box's existing file is not changed.
  Splitting the shared settings into a file per system is planned for 2.1.
- **Lanes are opt-in: `FLEET_LANES` unset or empty now means no lanes.** It
  used to mean every lane, so a new box that was not a full InfoSec
  deployment failed `cti-agent-doctor` straight away: the Microsoft Graph
  settings were missing and twelve timers were off. Now a fresh install
  writes only `fleet.d/00-core.env` and runs nothing. Doctor is all OK until
  lanes are picked: a box with no lanes needs no setting, and the timer,
  credential and lane health checks skip lanes it does not run.
  `cti-agent-onboard` asks for lanes with `none` as its default, always writes
  the list out, and copies each chosen lane's settings file in from
  `/opt/cti-agent/share/fleet.d.example`. The installer, `fleet-config`,
  `fleet-timers`, `run-credcheck`, the check-in verdict and `fleet-health`
  all read the new rule.
- **Upgrading keeps every lane a box ran.** On a box set up before opt-in
  lanes, if `FLEET_LANES` is unset or empty, the installer writes the lanes
  of the box's old lane list into `00-core.env`, once, with a dated comment.
  If the old list is missing, it writes the lanes whose units are installed.
  It then records `/etc/cti-agent/lanes-opt-in`. Under the old rule the
  written list means the same thing, so a rollback changes nothing. A lane a
  release adds is never added to it. A lane a release removes is dropped
  from `FLEET_LANES` with a warning, instead of stopping the install; a name
  that was never a lane still stops it. A box that never ran a lane (no lane
  timer is enabled, such as a test machine installed before opt-in, which
  got every lane's settings file) keeps `FLEET_LANES` empty instead, so no
  lane's settings become required on a box that runs nothing. Tested in
  `fleet-kit/tests/test_fleet_lanes.py` against the installer's own code.
- **CHANGELOG.md starts at 2.0.** The 1.x releases (1.0 to 1.7.2) moved to
  [docs/CHANGELOG-1.x.md](docs/CHANGELOG-1.x.md), linked from the end of this
  file. A backfilled GitHub Release for a 1.x tag takes its notes from there;
  `docs:pdf` leaves the file out.

### Security

Fixed issues found by PrimeSec AI:

- **`cti-agent-update --rollback` no longer restores through a symbolic link,
  and refuses a test root when run as root (Prime threat 14508222).** The
  restore paths came from `CTI_UPDATE_ROOT`, a test hook, and the only check
  was that the code directory was not `/`, so a symlink at the code, config or
  unit directory let root's `tar -xzf` write a snapshot wherever the link
  pointed. A root run now refuses `CTI_UPDATE_ROOT` outright (checked on bash's
  own EUID), and every restore checks that the code, config and unit
  directories (and the database's folder when the database is put back) are
  real directories before anything is reset or extracted.
- **The installer quotes the kit's path in `cti-agent-update` and refuses a kit
  path with shell characters (Prime threat 14508221).** The path was written
  unescaped inside a double-quoted `exec` line in the root-owned wrapper, so a
  directory named with `$(...)` or a backtick would have run as root on the
  next update. It is now written with `printf %q`, and the installer will not
  start from a path with characters other than letters, digits and
  `. _ - / + @`.
- **A supplier's reply or a forged staff address can no longer get a request
  marked Not critical (Prime threat 14508220).** A supplier replying on a
  staff-started thread put its own words in front of the model; if the model
  answered no, quoted that reply and did not flag it, no review item was
  filed. Staff status was also decided by the From address alone. A Not
  critical (or a set-aside) is now accepted only when the thread starter and
  every reply the model saw are at an internal domain and the receiving server
  vouches for them (Exchange took the message from a signed-in sender, or it
  passed DMARC). Anything else is Unsure and gets a review item, never a drop.
- **One message's attachment list can no longer stop the supplier run (Prime
  threat 14508216).** The listing followed Graph's next-page links with no
  limit, and any listing failure ended the whole collect, so no digest and no
  seen state, run after run. A listing now stops at 5 pages, 200 attachments
  and 4 MiB a page, and at most 10 messages per thread are listed; a thread
  past that is reported with its form unreadable, as an Unsure for a person,
  and the rest of the window is judged as usual. Throttling, server errors and
  timeouts still fail the run, so the thread is tried again next run.
- **Look-alike characters no longer hide a tax or bank file name (Prime threat
  14508214).** The name filter matched ASCII words only, so a Unicode hyphen in
  "W-9" or fullwidth letters slipped past it. Names are folded first: Unicode
  dashes and spaces become ASCII, invisible characters and combining accents
  are removed, and fullwidth and accented Latin letters become their base
  letters, so an accented supplier name still reads while an accent cannot
  hide "bank". A name with letters that cannot be folded (Cyrillic, Greek,
  mathematical letters) is not opened.
- **The supplier lane no longer drops mail on its From address alone (Prime
  threat 14508219).** Mail from the mailbox's own address, or from the
  quarantine digest sender with a digest subject, was skipped on the From
  header alone. It is now skipped only when it carries the fleet's signed
  header, Exchange took it from a signed-in sender, or it passed DMARC. A
  digest from a domain in `FLEET_UNAUTHENTICATED_SENDERS` (a gateway that hides
  the real sender) is also skipped, with an audit line as in the other lanes.
  Anything else is judged like any other message.
- **A huge form cell can no longer flood the Jira board (Prime threat
  14508217).** Every form answer is now cut at 1000 characters when the form is
  read, with a marker, and an item or comment is capped at twice Jira's text
  limit, so it is a few writes at most.
- **A flood that cuts the mailbox read short no longer drops trusted
  advisories silently (Prime threat 14508218).** The digest reads newest first
  and stops at 5,000 messages, so a flood of newer mail pushed an older trusted
  advisory out of the read with only a WARNING in the journal, and the next
  daily's window had already moved past it. The brief still goes out from what
  was read, but says PARTIAL WINDOW at the top of the email with the count,
  run-digest posts an ERROR to the board, and a partial run does not move the
  daily's read start, so the next daily reads back over the same window until
  its read is whole. The cleanup lane leaves mail no lane owns, so a person
  moves a flood of ordinary mail out of the folder. Nothing to configure.
- **Every HTTP response the shared clients read has a size cap (Prime threats
  14508212, 14508213).** The Graph token and sendMail responses, and every
  Qualys API response, were read whole. They now go through one helper,
  `httpx.ReadBody`: 64 KiB for the token and sendMail answers, 1 GiB for a
  Qualys response.
- **A failed Qualys response can no longer forge log lines (Prime threat
  14508209).** Only 64 KiB of a failed response is read, and the error keeps
  300 characters with control characters replaced, before `cti-patchtuesday`
  prints or stores it.
- **The Patch Tuesday source report prints one line per source (Prime threat
  14508208).** The BleepingComputer article match now accepts only URL path
  characters, and source names, errors and URLs are cleaned before printing.
- **An unmatched closing tag in a feed is a parse failure, not a crash (Prime
  threat 14508210).** `cti-scout` reports PARSE FAIL for that feed and goes on
  to the others.
- **The brief's footer escapes the novelty counts (Prime threat 14508223).**
  They were written into the HTML unescaped; the "Since" time is now also cut
  before it is escaped, so an entity cannot be split.
- **The daily's ADV mark matches by message, not by subject and minute (Prime
  threat 14508211).** The raw report's "Emails read this run" table has a Ref
  column (a short hash of the Graph message id), and the brief marks a row ADV
  when its Ref matches a triage result's message id; subject and minute are
  used only for a result with no id.
- **The check-in guard's per-beat counter is never opened through a link
  (Prime threat 14508207).** It is opened with O_NOFOLLOW, must be a regular
  file with one link in a directory that is not a link, and beat ids must start
  with a letter or digit; any refusal fails the call closed.
- **The check-in guard caps the hook input it reads at 1 MiB (Prime threat
  14508206)** and refuses a larger call.
- **A supplier form with duplicate or hidden form sheets is unreadable (Prime
  threat 11583475).** The form reader picked the first worksheet named like
  the form, but the workbook reader read the last one whose name matched once
  trimmed and case-folded, so a crafted workbook could feed the judge and the
  Jira item a sheet other than the one a reviewer sees. Excel will not save
  two sheets whose names differ only in case or spacing, or two sheets on one
  file, so the workbook reader now refuses such a workbook everywhere (the VM
  scan lane's workbooks included). A form sheet hidden from Excel's tabs is
  refused too, rather than skipped, so a visible decoy behind it is not read
  either. The lane reports these forms as unreadable, as it does any form it
  cannot read.
- **A rotating-sender flood no longer delays known supplier requests (Prime
  threat 14508215).** The per-sender cap is keyed on the From address, which
  an outside sender chooses, so a sender using a new address per thread was
  bounded only by the per-run cap, and real requests queued behind the flood
  until they left the window. Replies on a request already reported, and
  requests from staff (`SUPPLIER_INTERNAL_DOMAINS`), are now taken before
  first-time senders, oldest first in each group, so a flood can delay only
  other first-time senders. A deferred request on its last run inside the
  window is tagged `LAST-CHANCE` and named first in the operator's alert,
  which says to forward it today. Nothing to configure.

### Fixed

- **The check-in eval runs again on a Mac, and has a 2.0 baseline.** Since
  the deny rules of 30 November every scenario was scored against a broken
  fleet: the harness put the settings folder inside the fleet's home, so the
  beat was refused `reports/credcheck.txt`, and on macOS the beat named its
  commands by the `/private/var` spelling the guard does not grant. The
  harness now keeps the settings folder apart and resolves its temp root. The
  new baseline (Sonnet, 12 scenarios, 3 runs each) is 36 of 36 musts with no
  critical failure at about $0.14 a beat; it is in HARNESS.md and the 2.0
  brochure. Production was not affected.
- **`cti-appreport --owner-report` gave the covering email no severity
  counts.** The preview has no scan notice behind it, but it was built as if
  it had one, so the email showed "none" while the attached report listed
  every finding. It now counts them from the report's findings, as the daily
  run does for a scan with no notice, and says the scanner sent no summary
  of the scan itself.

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

- **The 2.0-rc6 brochure** (`docs/fleet-brochure-2.0-rc6.md`, since
  replaced by [docs/fleet-brochure-2.0.md](docs/fleet-brochure-2.0.md)), as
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

For every 1.x release, 1.0 to 1.7.2, see [docs/CHANGELOG-1.x.md](docs/CHANGELOG-1.x.md).
