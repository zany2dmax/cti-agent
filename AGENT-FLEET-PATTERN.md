# The Agent Fleet Pattern

**How a handful of boring parts, composed carefully, becomes something that
does a job rather than runs a task.**

---

## Credit where it's due

The pattern described here — an **orchestrator**, **executor lanes**, a
**heartbeat**, an **append-only message board**, and **persistent memory** — is
not mine. It comes from [Build Your Own Claude Code Agent
Fleet](https://www.limitededitionjonathan.com/docs/build-your-own-agent-fleet)
by **Limited Edition Jonathan**, who worked it out for a personal-assistant
workload.

What follows is that pattern applied to a security team's recurring chores —
starting with cyber threat intelligence, which is where this fleet began — plus
what we learned deploying it to a real production server and getting it wrong several
times along the way. The structure is his. The bruises are ours.

If you only read one thing, read his guide first. This document assumes it.

---

## The claim

You can build something that behaves like a junior-to-mid-level InfoSec analyst
out of parts that are individually unremarkable: a systemd timer, a markdown
file, a SQLite database, four hundred lines of Python, and a language model
called once every two hours.

The interesting part is not the model. It's **where you put the model**, and
what you refuse to let it do.

---

## The five primitives

| Primitive | In this fleet | Why it exists |
|---|---|---|
| **Orchestrator** | `/checkin`, a Claude session every 2h | Judgment. Decides what matters, what to chase, what to say nothing about |
| **Executor lanes** | `cti-enrich`, `cti-brief`, `cti-scout`, the Go agent | Deterministic work. Each does one thing and cannot talk to a human |
| **Heartbeat** | `cti-agent-checkin.timer` | Turns a program into a presence. It wakes up whether or not you asked |
| **Message board** | `board.md`, append-only, lock-safe | How parts that never run at the same time talk to each other |
| **Persistent memory** | `state/memory.db` (SQLite) | Continuity. Without it, every beat is a stranger starting over |

Every one of these is boring on its own. A timer is boring. A text file is
boring. That's the point: each part can be understood, tested, and repaired by
someone who has never read the others.

---

## Why security chores fit this shape

Most of a security team's routine work is a batch problem pretending to be a
real-time one. Threat intel, the first lane here, shows it most clearly.

Vendor advisories, CVE mailing lists, and CERT bulletins arrive continuously
and matter occasionally. The work is not reacting in seconds — it's making sure
that out of the fifty things that arrived overnight, the four that affect
machines you actually run reach a human who can act, and the forty-six that
don't stay out of their way.

That is a filtering and correlation problem with a daily rhythm. It has a clear
deliverable (a brief), a clear rhythm (mornings), and a clear failure mode
(something important got buried). All three suit a fleet. So do the other
chores the fleet now carries — Patch Tuesday monthly; the application scans,
the domain portfolio and the scan coverage weekly; the ticket follow-up, the
owner reports and the supplier requests every morning, and, since 2.0, one
person's own mail sorted into a rollup: each has a deliverable, a rhythm, and
a way of quietly going wrong when nobody does it.

---

## The lanes, and what each one adds

This is the part worth understanding, because the lanes are not a pipeline of
steps. Each one adds **an independent axis of judgment**, and the value
compounds rather than accumulating.

### Axis 1 — signal: *what is being talked about?*

`@ingest` — the Go agent. Reads a shared CTI mailbox over Microsoft Graph,
extracts CVE identifiers, writes markdown.

On its own this is a regex with a mail client. It tells you what arrived. It
tells you nothing about whether any of it matters.

### Axis 2 — presence: *do we actually have it?*

The vulnerability scanner, via the same lane. For each CVE: is this present in
our estate, on how many hosts, and when was it last seen?

This is the axis most intel programs skip, and skipping it is why so many
security teams drown. An advisory about a product you don't run is not a
finding. It's noise wearing a finding's clothes.

**Presence is never inferred.** Only the scanner decides. Advisory text,
vendor bulletins and feed items give you urgency and context — never proof of
exposure. When the scanner says `UNKNOWN`, the report says `UNKNOWN`, because
"we didn't look" and "we're clean" are opposite facts and collapsing them is
the failure that shows up in a post-incident review.

### Axis 3 — exploitability: *is the world attacking this?*

`@enrich` — adds NVD CVSS, FIRST EPSS (probability of exploitation in the next
30 days), and CISA KEV membership.

Now something appears that neither axis had alone. Cross **exploitability** with
**presence** and you get a priority that means something:

| Band | Exploitability × presence | What it means |
|---|---|---|
| **Sev5** | exploited **and** confirmed present | Today |
| **Sev4** | confirmed present, nobody exploiting it | This patch cycle |
| **Sev3** | exploited, **coverage unverified** | We cannot say whether we are exposed |
| **Sev2** | exploited but confirmed absent, or unverified critical | Check the scanner reaches it |
| **Sev1** | everything else | Awareness |

Five bands rather than four because the earlier version put "confirmed
present" and "we cannot tell" in the same band, which forced the digest
heading to claim presence the scanner had never established. Splitting them
lets every label be true on its own — and gives `Sev3` a home in the middle
of the scale, where a coverage gap on an actively-exploited CVE gets read
instead of filed with the awareness items.

The scale is deliberately **not** P1–P4: that is the incident-reporting scale
in this organisation, and a CTI digest labelled "P1" reads as a live incident
to anyone on the rota. Different scale, different meaning, no collision.

That two-by-two is the whole argument for this system. CVSS answers "how bad is
this in the abstract," which is close to useless on a Tuesday. A CVE present on
305 hosts with a CVSS of 6.5 outranks a container escape scoring 8.8 that you
don't run — and sorting by severity buries the first behind the second.

Two axes already beat the industry default. That's the compounding.

### Axis 4 — aperture: *what didn't arrive in the mailbox?*

`@scout` — polls vendor advisory feeds and RSS for CVEs the mailbox never
carried, then routes them through the *same* presence check.

The mailbox is reactive: it tells you what a vendor decided to tell you, when
they got around to it. This lane widens the input without widening the trust
boundary, because scout findings still have to pass the scanner to become
findings at all.

`proton` widens it the same way: a second mailbox, one Proton Mail folder read
through Proton Mail Bridge, read-only, which the digest reads beside the
first. Its mail goes through the same sender and triage checks.

### Axis 5 — obligation: *has someone external set a deadline?*

`cti-kev` — CISA publishes a remediation due date with every KEV entry under
BOD 22-01.

This is a different kind of fact from the other four. CVSS, EPSS and host
counts are all *our* assessment of *our* risk. A due date is **somebody else's
deadline**, which makes it the most persuasive thing in the entire system.
"This is severity 9.1" invites debate. "This was due three weeks ago and it's
on 12 of our machines" ends it.

Notably, this axis costs nothing new: the catalogue was already being downloaded
for the KEV flag, and the due date was sitting unused in the enriched output for
months.

### Axis 6 — translation: *what does a human do with this?*

`@brief` — renders the enriched findings as an HTML digest: Sev5 at the top, host
counts visible, deadlines banner-ed, Sev1 suppressed from the daily and saved for
the weekly.

This lane does no analysis. It exists because analysis nobody reads is
indistinguishable from analysis nobody did. The digest is written for someone
reading on a phone before they're fully awake.

### Axis 7 — the vendor's clock: *what did this release land on us?*

`cti-patchtuesday` — once a month, on the morning after Microsoft's Patch
Tuesday, reads Microsoft's own release data (the Security Update Guide API),
cross-checks it against a public write-up, and adds the one thing neither can
provide: how much of that release is on our machines, according to the
scanner, with the exact query to see it yourself.

For now it is the one lane a person starts. Both article sites put a bot check
in front of the server, so the operator saves the articles in a browser, drops
them in the release's inbox folder and runs the lane by hand; the timer stays
off. That is the pattern bending rather than breaking: the deterministic lane
still does all the work, and a human supplies one input the box cannot fetch.

This axis is different in kind from the others. Axes 1–4 are continuous: mail
arrives, feeds update, scores move. This one is a **cadence** — a vendor
publishes on a fixed schedule, and the interesting work is aligning to
someone else's calendar rather than watching a stream.

It is also the clearest example of the compounding. The public article says
"966 flaws fixed". Crossed with axis 2 it becomes "and 14 of them are on 777
of our hosts". Crossed with the scanner's own identifiers it becomes a query
the patching team can paste into a console. Same article, three levels of
usefulness, and only the third one gets acted on.

The scheduling turned out to be the subtle part. "The second Wednesday of the
month" is how everyone describes the day after Patch Tuesday, and it is wrong
in roughly one month in seven: when the 1st falls on a Wednesday, the second
Wednesday arrives six days *before* the second Tuesday. A lane on that
schedule wakes up before the thing it summarises exists. The correct
expression is the Wednesday after the second Tuesday, which is always the
9th–15th.

The correlation had a subtlety of its own, and it is a good illustration of
reading a source properly. The obvious route from an article to our estate is
CVE → QID via the scanner's KnowledgeBase, and on the morning after a release
that mapping is at its least complete — precisely when the email goes out. But
the Qualys review *publishes the release's QIDs itself*, inside the QQL it
prints for readers to paste. Those QIDs are a vendor-curated statement of what
this release introduced, available on day one, and the lane parses them back
out of the published query and asks the scanner about them alongside the
mapping. The first version used only the mapping, so it announced "exposure is
not yet measurable" in one paragraph while printing fifteen perfectly usable
QIDs in the next. The source was telling us the answer in a format we were
treating as decoration.

### Axis 8 — the other estate: *are the applications we write exposed?*

`cti-appscan` — weekly, from the web application scanner's own scan-completion
mail plus its API. Every other axis is about software somebody else wrote and
we run; this one is about code our own developers wrote, so it goes to **them**,
on its own recipient list, enforced in code. The patching team and the
application team receiving each other's mail is how both learn to skim.

It is the first lane that is **push-shaped**. A vulnerability lookup is a
question — "is CVE-X on our hosts?" — so its provider interface is a query. A
DAST scanner finishes and tells you, so the primitive here is "recognise and
parse a completion notification". That turned out to make a second scanner
cheap in a way the VM boundary is not: parsing an email needs no credentials,
so a new provider is useful the day its mail arrives, and an API is an
optional extra rather than a prerequisite.

Its first real send taught the lesson of [Silence has to mean
something](#2-silence-has-to-mean-something) from the other side. The report
opened with a section headed *coverage gaps*, listing every scan that had not
logged in. Three of them were public sites with no login at all — there was
nothing missing and nothing to do, and the loudest section of the report was a
standing complaint about applications for being what they are. A permanent
alarm is read as no alarm. The fix was to separate a **label** from a
**fault**: every count says whether its scan logged in, because a zero from a
scan that only saw the public pages is a different number; but only a
credential that *was* configured and *failed* is a fault, and that goes to the
operator rather than to the developers, who cannot fix it.

A second lane grew from the same input. Many application owners are outside the
company and have no Jira login, so a ticket would track work nobody could
update. `run-appowners` therefore emails each application's owner (and
watchers) the scanner's own report of what is open on their application, daily,
with the scan account's session removed from it. What it will not send is as
much of the design as what it will: a scan that did not finish, whose login
failed or that reached no host is held back and the operator is told, and an
application with nobody on file is a hold, not a guess. Who may receive it is
decided in the mailer from the owners list and an allowed-domain list, so
nothing the runner passes can add a recipient.

### Axis 9 — the name itself: *can somebody be us?*

`cti-domains` — weekly, no model. Every other axis asks about software; this
one asks about the names that software answers to. A domain that lapses, loses
its transfer lock, or has a CNAME pointing at a deleted cloud app can be taken;
a domain with no DMARC can be sent as. The input is a list the operator keeps
**outside** the repository, each entry marked with its role in the security
team's decision chart - sends, receives, both, a SaaS service sends as it,
senders unknown, or no mail at all - because the right answers are opposite: a
sender needs SPF, DKIM and an enforcing DMARC, a domain with no mail must
publish that it sends and receives nothing - and a non-sender that turns out
to authorise senders is a question about the inventory, not just a record to
fix. The difference between each role and the live DNS becomes exact records
for IT, filed as one Jira lock-down ticket per run rather than a card per
domain.

Two rules carried over from the rest of the fleet. A failed lookup is *not
checked*, never *missing*: a resolver timeout must not become a High finding
about a domain that is fine. And the week-over-week diff skips what churns
(address records behind a CDN) so the section that reports a nameserver swap
is still being read when one happens.

### Axis 10 — the scanner's own reach: *are the scans looking everywhere?*

`cti-vmscan` — weekly, no model. Every other lane takes the scanner's coverage
as given: a CVE the scanner does not report is read as "not here". That is only
true for the networks the scanner is told to scan. This lane asks the question
the others assume away. It asks Qualys which scans ran in the week and which
should have, from every active scan schedule, so a schedule that quietly stopped
launching is named by the report rather than noticed by nobody. Then it compares
the network team's spreadsheet of subnets with the Qualys Asset Groups the scans
targeted and lists the networks no scan reaches.

Five decisions are worth copying.

- **Ask the system what should have happened, not a list you keep.** The first
  version expected the scans named in a setting. When the scans were renamed in
  Qualys, the real scan was filed as "other" and the coverage check compared 65
  locations against nothing: "0 covered, 65 gaps". Expectations now come from
  Qualys's own schedules, and which scans ran from its own scan list, so a scan
  whose results email was lost in an outage is still reported and still counts.

- **Compare by address, not by name.** The scans call a place "North Site 5
  (Building 2)" and the spreadsheet calls it "North Springfield - ST". Names were
  never going to match, so the check merges address ranges and asks whether each
  corporate network is inside the scanned ones. Names are only for display.
- **Say "not scanned" and nothing more.** Why a network is unscanned differs from
  place to place (not set up, not reachable, no architecture yet) and the lane
  has no way to check, so it records the fact, keeps repeating it, and gives the
  teams a blank column to say why. A recorded reason that cannot be verified
  would only make the list quieter, not truer.
- **Be a consumer of someone else's data, out loud.** The spreadsheet belongs to
  the network team. Where it is wrong or unclear (a blank network, one that is
  not a valid CIDR, one outside its location's own block, an overlap, a
  misspelled DECOMMISSIONED) the lane lists it by sheet row, in the report and
  in one help-desk ticket for the network team that is updated only when the
  list changes, and does not check that location until they fix it. Which row is
  a location's corporate network follows a written rule (its 10.X.30 network
  inside its own block, whatever the row is labelled) and an operator's rules
  file, never a guess, and nothing is escalated to the operator, who is not the
  one to fix it.
- **A check that did not run says so.** If the spreadsheet or the Asset Groups
  cannot be read, the report states that, and a truncated list of groups is
  refused rather than used, because a partial list would report locations as
  missing that merely were not returned.

It also carries no vulnerability counts. Its audience does not act on severities
from this email, and the scans overlap, so summing them would mislead.

### Axis 11 — the advisory with no CVE: *does this concern us at all?*

`cti-triage` — inside the daily digest, behind `TRIAGE_ENABLED`. Axis 2 can
only answer for a CVE: the scanner is keyed on them. A great deal of threat
intelligence has none — a campaign against a product, a set of indicators, a
technique being used against our industry — and until this lane those
advisories reached the brief as text, with no answer to the only question
anyone asks of them.

The lane answers with a second witness, CrowdStrike Falcon, and keeps the model
on a short leash at both ends:

- **A reader that sees only the advisory.** A model with no tools lists the
  vendors, products, versions and ATT&CK techniques the advisory names. Code
  then removes every claim the advisory does not support, so a hallucinated
  product never reaches a lookup.
- **Lookups that are code, not model.** Falcon is asked which of those products
  are installed and roughly how many hosts are below the fixed version, which
  hosts saw the advisory's indicators, and which alerts named its techniques in
  the last 30 days. Each input is re-checked for its exact shape before it goes
  into a query, because it came from an advisory.
- **A judge that never sees the advisory.** A second no-tools model gets the
  lookups as numbered facts and says likely, possible, unlikely or unknown for
  each subject, citing the facts it used. Text planted in an advisory cannot
  steer a verdict on a page the judge never reads. Code then drops any fact the
  judge invented, turns a "likely" with no affected host into "possible", never
  lets installed software that is not known to be fixed fall below "possible",
  and turns "unlikely" into "unknown" when the lookup failed.
- **Sightings come from code.** A host that saw one of the advisory's
  indicators is listed first, by code, whatever the judge said and even when it
  failed. A model that is down or fooled can cost the FLEET ADVISORIES section;
  it cannot hide a sighting.

This does not break the rule that presence is never inferred. Triage never
marks anything `PRESENT`, and an advisory that names a CVE is left to the
scanner and the CVE report. What it adds is a different kind of fact, from a
different system, labelled as what it is: *likely*, with the evidence, is a
reason for a person to look, not a finding.

### Axis 12 — the front door: *who are we about to let in?*

`cti-supplier` — daily. Every other axis looks at the estate we already have.
This one looks at what is about to join it. A request to set up a new supplier
is a third-party risk decision disguised as accounts-payable paperwork: a
supplier that will touch company data, systems or networks, or provide
technology, needs a third-party risk review before it is set up, and the
request is the last cheap moment to notice.

This is the first lane where the model's judgement *is* the deliverable, so it
is built so that the model can only make more work for a person, never less:

- **It reads the form, never the money.** The supplier request form and the
  message text are read; the W-9 and bank attachments are never opened, and
  what reaches the model has the bank, tax and card numbers redacted and the
  sender reduced to a domain.
- **Unsure is a verdict, and it is treated as Yes.** Yes and Unsure each get an
  item on the security team's board; only No is digest-only. A missing, failed
  or unusable answer, and an answer whose quotes are not in the request, are
  Unsure.
- **Code can only move an answer toward Unsure.** Rules that use the sender and
  the form's structure run in code, and nothing the model says can turn a code
  Unsure into a No.
- **It never talks to the requester.** Each item says what is still needed; when
  the requester answers in the same thread, the request is judged again and the
  item gets a comment. The lane never closes or reopens one.

So a model that is down sends every request to a person, and a model that is
fooled sends one to a person it did not need to. Neither waves a supplier
through.

### Axis 13 — self-knowledge: *is the fleet itself healthy, honest and affordable?*

The lanes and tools that watch the fleet rather than the estate:

- `cti-alert` — systemd fires it on any unit failure. Makes a broken pipeline
  loud on two channels (the board, and email), and always exits 0 so it never
  becomes the thing that looks broken.
- `cti-budget` — rations the orchestrator's share of a shared Claude
  subscription: a ceiling per rolling window, a ceiling per day, exponential
  backoff after a rate limit.
- `cti-checkin-verdict` — every heartbeat ends with a structured verdict (its
  status, every lane's state, the alerts it sent, whether it saw injected
  instructions), checked against counts the command guard kept, which the model
  cannot touch. If the heartbeat says it sent one escalation, the guard must
  have seen exactly one.
- `fleet-trace` and `task eval:checkin` — a trace of what each beat did (its
  decisions, not a copy of what it read), and evals that run the real heartbeat
  against invented fleets, prompt injection included, before a change to its
  instructions, grants or model ships. [HARNESS.md](HARNESS.md) is the detail.
- `cti-audit` — every mail sent or moved, every Jira write and every owners
  change as one RFC 5424 syslog line, kept 120 days, forwardable to a SIEM. The
  heartbeat cannot write to or delete the trail it is accountable to.
- `run-credcheck` — every in-use lane's `--check`, daily at 05:30 in its own
  unit, written to `reports/credcheck.txt`. The heartbeat reads the report
  rather than running the checks, so the unit that reads untrusted mail never
  holds the lanes' secrets.

These feel like plumbing. They're the difference between a demo and something
you leave running: a fleet that can say what it did, prove the AI part told
the truth about it, and show it to an auditor.

### Axis 14 -- one person's inbox: *what in my own mail needs me?*

`mailbrief` and `mailclean` -- the same pattern pointed at one person's own
Proton mailbox. Each morning a model with no tools sorts the new mail into
Needs you, Needs a reply, Worth a look, Routine and Junk, code checks each
answer, and the owner gets one rollup. A day later the cleanup moves what the
rollup called Junk into one folder; it never deletes. Off until a box names
them in `FLEET_LANES`.

---

## The two decisions that make it survivable

Everything above is composition. These two are load-bearing.

### 1. Delivery is deterministic. Judgment is not.

**No lane's report goes through the model.** The threat-intel lane's morning
digest is the clearest case:

`cti-agent-digest.timer` runs a shell script that ingests, enriches, renders and
sends. No language model is involved. If the model is slow, rate-limited,
having an off day, or refuses for reasons nobody can reproduce, **the brief
still lands at 06:00.**

The orchestrator's heartbeat does the work that actually needs judgment:
chasing an `UNKNOWN` nobody resolved, noticing a Sev5 that's been open eleven
days, correlating scout backlog, spotting that a timer got disabled.

Four lanes now ask a model for a judgement inside their report: the supplier
lane (is this supplier critical?), advisory triage (does this advisory
concern us?), the personal mail rollup (which of these needs me?) and the
assess lane (which ten findings come first?). None
breaks the rule, because in each the model's absence has a defined, safe
result and the report goes out without it. A supplier digest
with the model down marks every request Unsure and sends them all to a person;
a Daily Brief with triage down says FLEET ADVISORIES did not run and carries
everything else; a rollup with the model down lists every message as Not
sorted and still goes out; an assessment with the model down ranks its top 10
by points and says so. The model can add to a report. It can never be the reason one
does not arrive.

This split is the single most important thing in the architecture, and it is a
general principle: **put the model where being wrong is recoverable, and keep it
out of the path where being absent is unacceptable.** A fleet that routes its
guaranteed deliverable through a probabilistic component has a probabilistic
deliverable.

### 2. Silence has to mean something

The fleet's premise is that a quiet inbox means a quiet day. That premise is
only true if a broken fleet is loud — otherwise "no email" means both "nothing
to report" and "the pipeline died three weeks ago," and you cannot tell which.

Nearly every bug we hit during deployment was a variant of this:

| What we found | Why it was invisible |
|---|---|
| A permissions check comparing an octal mode as a decimal integer | `0604` sorted below `640` and passed. The check ran, reported success, and protected nothing |
| The pipeline worked by hand and every timer failed | `sudo -u` uses plain file permissions; systemd reads the same file as `init_t`. SELinux denies only the second. We tested the easy subject |
| An installer reported three wrong paths, then printed "Installed" | Path errors were warnings. The next command failed on the first of them |
| The alert unit never started | Its template was the one unit `systemd-analyze verify` never checked — because a template needs an instance name. The one unit whose job is reporting failure was the one nobody verified |
| The first automated digest arrived at 2am | `OnCalendar=` uses the *system* timezone, and servers are UTC. A "morning" brief landed in the middle of the night |
| A test of the alert path posted `ERROR: digest failed (result=success exit=0)` | Testing the alerting manufactured the incident it was testing for. The orchestrator reads the board and would have opened a case for it |
| A count matched a pattern written for raw HTML but run against stripped text | The pattern required a literal `<`, so it could never match. Both figures read "not stated in the sources" in every email, which looks like a publisher who did not say |
| A headline count of 400 where the primary source says 421 | The page separates the number from the word with a non-breaking space, and Go's `\s` is ASCII-only. The pattern failed, the parse fell through to the *other* publisher, and produced a number that was plausible, sourced, and wrong |
| "Exposure is not yet measurable — the KnowledgeBase has no QID mapping" printed above fifteen usable QIDs | Correlation had failed outright, leaving a zero-value struct whose zero state was indistinguishable from a real measurement. The report diagnosed a system it had never contacted |
| A product list published as "Windows HTTP, and more." | The sentence was terminated at the first `.`, which fell inside `HTTP.sys`. Truncation at a plausible point reads as a short list, not as a bug |
| A verification script that printed "ALL CHECKS PASS" with a field extracted as empty | It counted the failures it had been taught to count. An empty result was not one of them |
| Every host count in a report divisible by ten | The scanner client capped its host *name* list at ten per detection as a display sample. Callers kept using it as data, so the column was reporting a buffer size. Ten and twenty look like host counts; nothing about them looks like a bug |
| The same machines counted once per detection ID | `HostCount += d.HostCount` across a CVE's QIDs. Microsoft CVEs routinely map to several QIDs for one cumulative update, so ten machines became twenty — in the *daily* digest, for months, where it also fed the host-count tiebreak in the severity bands |
| A severity column containing `?` in all 353 rows | Nothing in that lane ever set it. The column could not hold a value, and a placeholder made "not wired up" look like "unknown for this CVE" |
| "353 of this release's CVEs are present in our environment" | True, and useless: Qualys maps every CVE in a monthly rollup to one QID, so twelve missing updates read as 353 independent findings. Technically-correct inflation is the hardest kind to notice, because nothing is wrong with any single row |
| A new attribution check that flagged 30 of 422 CVEs as suspicious | It asked "is there a Microsoft keyword near this CVE?" — and real product names contain no keyword any list would hold: `Storvsp.sys Driver`, `Kernel Streaming WOW Thunk`, `Routing and Remote Access Service`. **Absence of a keyword is not evidence.** A check that cries wolf thirty times is worse than no check, because it is still in the code to be pointed at afterwards. Rewritten to fire only on positive evidence of another vendor, which took it from 30 findings to 1 |
| A CVE ID pattern bounded at seven digits | The ID syntax has a four-digit *minimum* and no maximum. `CVE-2026-12345678` matched as `CVE-2026-1234567` — a well-formed identifier for a **different vulnerability**, which then found no scanner mapping and was reported as coverage-unverified. A bound that truncates is worse than one that rejects |
| My own reasoning: "a four-digit CVE suffix is suspicious" | Sequence numbers reflect when a CNA reserved the block, nothing else. I called a legitimate `Windows TPM` CVE anomalous on the strength of a digit count, and two of my three supporting "tells" were equally empty. The operator corrected it. Pattern-matching on incidental structure feels like evidence and is not |

None of these were logic errors. Every one was a **check that ran and had no
effect**, or a **failure with no observable difference from success**. If you
build one of these fleets, budget more time for making failure visible than for
making success work. Success is easy — you can see it.

Two corollaries earned the hard way, both about the tools rather than the
system:

**A fixture written in clean ASCII cannot test a publisher's typography.** The
parser fixtures were hand-written to look like the real pages and passed
completely while two patterns could not match the actual HTML at all. Fixtures
now carry the published bytes — the curly apostrophe, the non-breaking space,
the wrapped paragraph, and a slab of the site's own navigation — because those
are the things that break parsers, and a tidy fixture is a test of your
assumptions rather than of the page.

**Validating in the wrong language validates nothing.** A regex was checked by
compiling it as a Python pattern. Python accepts backreferences; Go's RE2 does
not, and because the pattern was a package-level `MustCompile` it panicked
during `init()` — so the package failed to load and the test binary died
before running a single test. "It compiles in Python" had stood in for "it
compiles." Where a toolchain is genuinely unavailable, a simulation is worth
running only if it is forced into the target's semantics (here, Python's
`re.ASCII`, because the ASCII-vs-Unicode `\s` difference *was* the bug) and
only if it is honest that it cannot catch a compile error at all.

---

## What emerges

Here is a junior-to-mid InfoSec analyst's actual job description, in the words
a hiring manager would use. Against each, the part of the fleet that does it:

| The job | The fleet |
|---|---|
| Monitor the threat-intel inbox and vendor advisories daily | `@ingest` + `@scout`, every day and every four hours |
| Write up Patch Tuesday for the patching team each month | `cti-patchtuesday`, from Microsoft's own release data, with our own exposure and the scanner query (run by hand for now) |
| Report web application scan results to the developers who own the code | `cti-appscan`, weekly, on its own recipient list, with a broken scanner login escalated to us rather than to them |
| Send each application's owner their own scan results | `run-appowners`, daily, by email because most owners have no Jira login, with the scan account's session removed and a failed scan held back |
| Confirm the vulnerability scans actually cover every network we have | `cti-vmscan`, weekly: every scheduled scan that ran or should have, from Qualys's own schedules, and the network team's subnet spreadsheet checked against the Qualys Asset Groups by address, so a location nobody scans shows up |
| Read the advisories that name no CVE and say whether they concern us | `cti-triage`, in the daily: products and techniques checked against CrowdStrike Falcon, a likely/possible verdict with its evidence, and any host that saw an indicator listed first |
| Screen new suppliers for third-party risk | `cti-supplier`, daily: each request judged, and every Yes or Unsure on the board for a person, never a supplier waved through by a failure |
| Keep the domain portfolio registered, un-hijackable and un-spoofable | `cti-domains`, weekly: registrar state, websites, DNS, certificates and mail records by role, with changes since last week and one Jira ticket of DNS changes for IT |
| Cross-reference advisories against our asset inventory | The scanner presence check, never inferred |
| Prioritize findings for the patching team | The Sev5–Sev1 matrix: exploitability × presence, host count as tiebreak |
| Track known-exploited vulnerabilities and compliance deadlines | `cti-kev`, against CISA's published due dates |
| Produce a daily brief for the security team | `@brief` → Graph sendMail, 06:00 local |
| Produce a weekly summary including lower-severity items | The Monday weekly, where suppressed Sev1s surface |
| Follow up on items nobody has actioned | The heartbeat's quiet-beat work: stale Sev5 nudges, unresolved `UNKNOWN`s |
| Escalate what's urgent; don't escalate what isn't | The autonomy gate: scheduled sends pre-approved, everything else drafted and held |
| Flag gaps in scan coverage | `UNKNOWN` never sinks to Sev1; `coverage UNVERIFIED` is reported as its own count |
| Keep notes so context isn't lost between shifts | `memory.db` — findings, decisions, what was sent, what was deferred and why |
| Say when you're stuck instead of guessing | It has. Its first-ever beat found no config and escalated: *"I am not fabricating these without a real source."* |
| Be able to show what you did, and when | `cti-audit`: every mail, ticket and owners change as a syslog line a SIEM can read |

Read that table again and notice what it isn't: it isn't a pile of scripts. It's
one set of behaviours with a rhythm, a memory, and a sense of what it's
responsible for.

The thing that makes it feel like a colleague rather than a cron job is
**continuity**. A cron job emails you a report. This remembers it told you
about CVE-2026-1234 on Tuesday, notices on Friday that nobody has marked it
remediated, and nudges — once, on the board, escalating only if it keeps being
ignored. That behaviour is not intelligence. It's memory plus a heartbeat plus
the discipline to stay quiet the other eleven times.

### What it is not

Being clear-eyed about this matters more than the pitch.

**It has no judgment about consequence.** It knows a CVE is on 305 hosts. It
does not know that 4 of them are the ERP system and 301 are conference room
displays. A mid-level analyst knows the estate; this knows the inventory. Those
are different things, and the gap is exactly where a human's value is.

**It cannot accept a risk.** Deciding that a finding is tolerable because of a
compensating control, a business deadline, or a vendor's roadmap is a decision
with accountability attached. The fleet can record that you made it. It cannot
make it.

**It does not do incident response.** Everything here is about the period before
something happens. The moment an incident starts, the cadence, the authority
model, and the tolerance for a wrong answer all change completely.

**It has no political awareness.** A real analyst knows which findings to raise
in which meeting and which to walk over and mention quietly. This one has one
channel and one tone.

**It holds credentials and it costs money.** A service account with Graph
access, scanner credentials, and a model token, running unattended on a VM.
That is a real attack surface and a real bill, and both need someone's name
against them.

So: a capable junior who never forgets, never gets bored, works weekends, and
needs a senior to tell them what actually matters. Which — to be fair — is a
useful thing to have.

---

## Adding a lane

The pattern's real payoff is that extension is cheap and bounded. In this
repository a lane starts as one manifest, `fleet-kit/lanes/<lane>.toml`, and
`task lane:write` generates its systemd units, its row in the orchestrator's
lane table and its place in the verdict's lane list. Nobody writes a unit by
hand; the timer is the one file you write, and `task lane:check` holds it to
the manifest. [docs/lane-manifest.md](docs/lane-manifest.md) has the schema,
and the `/add-lane` Claude Code skill (`.claude/skills/add-lane`) walks a fork
through every step, including the parts no generator writes. The decisions
are the same whatever writes the files:

1. **Name the axis.** What question does this answer that no existing lane can?
   If it doesn't add an axis, it's a feature on an existing lane, not a new one.
2. **Write it as a script that cannot talk to a human.** Input from files or an
   API, output to a file and the board. No mail, no chat, no exceptions.
3. **Decide the cadence honestly.** Some signals are daily. Some are
   incidents. Do not put an incident on a daily timer.
4. **Decide who reads it, and enforce that in code.** A lane with a different
   audience gets its own recipient list that fails closed — not a section in
   someone else's email, and not a fallback to the default list when its own
   is unset.
5. **Give it a failure mode that is loud.** `OnFailure=cti-agent-alert@%n`,
   which every generated unit carries. Give it a `--check` too, listed in the
   manifest's `credential_checks`, so a broken login shows up in the next
   morning's credential report rather than at the lane's next run.
6. **Tell the orchestrator it exists.** The manifest generates its lane-table
   row; the notes on what to watch for are still written by hand. `CLAUDE.md`
   and the skills are the agent's actual instructions. A tool the orchestrator doesn't know about is a
   tool that never gets used — and stale instructions produce wrong decisions,
   not just bad documentation.
7. **Write the test before the integration.** Stub the network. The lane tests
   here run offline and deterministically, which is why they can be trusted to
   fail for real reasons.

A new lane is off until a box names it in `FLEET_LANES`, and an upgrade never
adds it, so shipping one changes nothing on a box that didn't ask for it.

A worked example of step 3, from this fleet's own backlog: Proofpoint TAP
exposes both a *Very Attacked People* list and *clicks permitted* events. The
first is slow-moving and belongs in the weekly. The second means somebody
clicked a malicious link and it went through — an incident in progress. Putting
both on the daily digest would mean routinely learning about a compromise twelve
hours late. Same vendor, same API, two different lanes with two different
cadences. That distinction is the design work; the code is the easy part.

---

## The transferable lesson

If you take one idea from this, it shouldn't be about threat intelligence, or
any other single chore.

**The pattern is not about AI. It's about where you put the AI.**

This fleet is mostly deterministic Go, shell and Python. The language model is
invoked in four places — a heartbeat that does judgment work, the supplier
judgement, advisory triage's reader and judge, and the personal mail rollup's
sorter (Claude or a local Ollama model) — the last three with no tools at all,
and code checking every answer. Everything with a guaranteed
deliverable is written so it works when the model doesn't. Around that, five boring primitives do the structural work: something
to wake it up, something to remember, something to pass messages, something to
do the work, and something to shout when the work fails.

Compose those carefully and you get a system that does a job. Skip the boring
parts and route the deliverable through the clever part, and you get a demo.

---

## Sources

- **[Build Your Own Claude Code Agent
  Fleet](https://www.limitededitionjonathan.com/docs/build-your-own-agent-fleet)**
  — Limited Edition Jonathan. The original pattern: orchestrator, executors,
  heartbeat, board, memory. Everything structural here is his idea.
- [CISA Known Exploited Vulnerabilities
  Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) — BOD
  22-01, and the remediation due dates that make axis 5 work.
- [FIRST EPSS](https://www.first.org/epss/) — exploitation probability.
- [NVD 2.0 API](https://nvd.nist.gov/developers/vulnerabilities) — CVSS and the
  `cisaExploitAdd` KEV flag.
- [CrowdStrike Falcon APIs](https://developer.crowdstrike.com/) — Discover,
  Hosts, IOC Management and Alerts, read-only, for advisory triage (axis 11);
  Cloud Security, SaaS Security and Vulnerabilities, read-only, for the assess
  lane's comparison.
- [Microsoft Graph application
  permissions](https://learn.microsoft.com/en-us/graph/permissions-reference) —
  `Mail.Read` and `Mail.Send` as application permissions, plus an Exchange
  Application Access Policy to scope them to one mailbox.

Implementation details, install instructions and the full configuration
reference live in [`fleet-kit/README.md`](fleet-kit/README.md).
