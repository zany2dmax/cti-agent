# The assess lane

The monthly compromise-assessment deck, read from SharePoint, checked against
CrowdStrike, and mailed as one page with the full brief attached.

- [11t. The assess lane](#11t-the-assess-lane)

---

## 11t. The assess lane

An outside assessor delivers a compromise assessment as a slide deck, about 60
slides, once a month. `run-assess` looks for it every day at 09:10
(`cti-agent-assess.timer`) and sends **one email per final deck** to
`ASSESS_TO`. On every other day it finds nothing new, sends nothing, and says
so in the journal.

It only reads SharePoint and CrowdStrike. It writes its own state, sends mail
and, when you turn it on, files [a ticket for each action](#tickets-for-the-top-10).

### Which deck it reads

The lane lists one folder of one SharePoint library (`ASSESS_DRIVE_ID`,
`ASSESS_FOLDER`). A **final deck** is a `.pptx` there whose name does not
start with `DRAFT`. It reads the newest one that is new, or whose content
changed since it was last mailed. A rename alone does not send it again.

The first real run mails only the newest deck and records the older ones as
the baseline.

### What the email says

The body is an executive summary, about one screen:

- the assessor's risk level, and the open findings by severity against last
  month;
- what got better and what got worse;
- possible signs of compromise, whatever severity the assessor gave them;
- **the top 10**: what to do first ([below](#how-the-top-10-is-chosen));
- one line on how the deck's numbers compare with CrowdStrike now;
- one line on problems found in the deck itself;
- a link to the deck in SharePoint, for people with access to that site.

The attachment, `assessment-brief-YYYY-MM.html`, has everything: every
finding, the trend tables, each number beside CrowdStrike's, and every
problem. `assessment-brief-YYYY-MM.pdf` is the same brief as a PDF, for anyone
whose mail or phone won't open an HTML file. If the PDF can't be made, or would
make the email too large to send, the HTML goes alone and the log says so. A `?`
in the PDF can stand for a character its fonts don't have.

**The email and both files carry counts only.** Quoted names and domain names in a finding are
replaced. The deck itself is confidential: it stays in `state/assess/decks/`
(mode 0600) and is never attached, only linked.

### Checking the deck against itself

The lane reads the slides' own XML, so a trend table is real rows and numbers.
It reports, and never corrects:

- a printed change that does not match its two numbers;
- a number word that disagrees with its digits, such as "Five (7)";
- a number of checks that disagrees with the findings listed;
- anything it could not read: an area with no finding slide, a row, a
  severity tag or a table it does not understand.

With `ASSESS_MODEL` set, a finding slide the parser could not read goes to the
model. Only items whose text really is on the slide are kept, marked "read by
AI" in the brief.

### Checking the numbers against CrowdStrike

When the fleet's CrowdStrike API client is stored, each number is set beside
what CrowdStrike says now: cloud rules, SaaS checks, open vulnerabilities and
managed hosts. The deck gives no rule IDs, so a finding is matched to a rule by
its wording, never by its count.

| The brief says | It means |
|---|---|
| unchanged, higher or lower | matched, and CrowdStrike's count now |
| approximate | a host count; the assessor may filter hosts differently |
| not matched | no rule fits the wording, or two fit equally well |
| not measured | the check is stale, cannot run, or looked at nothing |

**"Not matched" and "not measured" never mean fixed.** They mean nobody
knows. Identity Protection, external exposure and device control have no live
source yet. If CrowdStrike fails, or takes more than 5 minutes, the email goes
out without the comparison and says so.

### How the top 10 is chosen

Findings that one piece of work would fix are joined into one action. Then:

1. **Code scores every action:** severity, exposure to the internet or the
   whole tenant, signs of compromise, and known-exploited vulnerabilities.
2. **An action CrowdStrike reads as fully clear is left out,** and named.
3. **With `ASSESS_MODEL` set, a model picks and orders the ten** from the 40
   actions with the most points, with a reason for each. It has no tools. It
   sees counts, severities and short summaries, but not the points, and in an
   unrelated order.
4. **Code checks the answer.** It drops a pick it does not know, and removes a
   reason that cites none of its facts, holds a number that is not in them, or
   gives a verdict.
5. **Compromised passwords and suspicious inbox rules are always in the list**
   while they are open.

The email shows each action's place by points, and what points alone would
have chosen. With no model set, or when it fails or refuses, the order by
points stands and the email says why.

`ASSESS_TOP_N` changes the length of the list. Until tickets are on, the list
is a preview and says "not filed".

### Tickets for the top 10

With `ASSESS_TICKETS=1`, a real run files one Jira ticket per action before the
email goes out, with no approval step. The email and the brief show each key.

- **Where:** `JIRA_PROJECT_KEY`, type `JIRA_ISSUE_TYPE`, unassigned.
  `JIRA_ALLOW_CREATE` must hold the project.
- **What it says:** what to do and why, the findings with the assessor's counts
  and CrowdStrike's count now, the assessor's advice, and a link to the deck.
  Counts only: the hosts and accounts are in the CrowdStrike console.
- **Priority:** the worst severity among its findings. A possible sign of
  compromise is at least high. A finding with no severity is medium.
- **Labels:** `cti-agent`, `cti-assess`, `cti-assess-<action>` and
  `Security-Remediation`, the help desk's remediation queue.
- **Open vulnerabilities get no ticket here.** The CVE tickets cover them, and
  the list says so, so ten actions can mean nine tickets.

| The ticket is | What a run does |
|---|---|
| not there | files it |
| open, and this deck is new to it | adds one comment with the new counts |
| open, and this deck is already on it | nothing |
| closed since this deck came out | nothing |
| closed, and a later deck lists the action again | files a new one, linked to the old |

**The fleet never closes these tickets.** People do. An action that leaves the
list was outranked, not fixed, so its ticket is not commented on.

The list made for a deck is kept (`state/assess/choice-<item>.json`), so a run
repeated after a failed send uses the same one and files nothing extra. A test
send or dry run makes its own, so with a model set its order can differ from
the real run's.

If Jira fails, the email still goes and says "status unavailable" beside the
action. The deck then counts as mailed, so a ticket that failed is not tried
again until the next deck.

### Turning it on

**1. Let the fleet read the folder.** The lane uses the fleet's own Graph app.
Add the `Sites.Selected` application permission if the app does not have it,
with admin consent, then have a SharePoint administrator give the app **read**
on the assessor's site. That grant covers the whole site, so ask for a site
that holds little else.

**2. Let it read CrowdStrike (optional).** On the API client that `cti-falcon`
uses, tick **Read** for Cloud Security API Detections, SaaS Security and
Vulnerabilities. Assets is already ticked for triage
([11j](triage.md#11j-the-crowdstrike-api-client)). Without the client, the
email says the numbers were not checked.

**3. Settings,** in `/etc/cti-agent/fleet.d/assess.env`:

```
ASSESS_DRIVE_ID=b!exampleDriveId
ASSESS_FOLDER="Security/Monthly Assessments"
ASSESS_TO=security-team@example.com
ASSESS_ALLOW_TO=security-team@example.com
# optional
ASSESS_ASSESSOR="Example Assessors"
ASSESS_TOP_N=10
ASSESS_MODEL=sonnet
ASSESS_TICKETS=1
```

`ASSESS_FOLDER` is the path from the library's root, without the library's own
name. `ASSESS_TO` and `ASSESS_ALLOW_TO` have no fallback: unset, the mailer
refuses.

`ASSESS_MODEL` needs Claude Code on the box and a Claude credential, the same
one the check-in uses. It is one short model call per deck for the list, and
one for each slide the parser could not read.

**4. Check, rehearse, test-send.**

```bash
sudo cti-agent cti-assess --check
```

`--check` lists the folder, says which deck a run would read and whether a
model would rank the list, and tries each CrowdStrike read.

```bash
sudo cti-agent run-assess --dry-run
```

Read the summary and the brief under `/var/lib/cti-agent/dryrun/assess/`. Then
one test send to `FLEET_DEV_EMAIL`:

```bash
sudo cti-agent run-assess --to-dev
```

With `ASSESS_TICKETS=1` both print every ticket a real run would file, and file
none. Read them first.

**5. Turn it on.** Add `assess` to `FLEET_LANES` in `00-core.env`, then:

```bash
sudo systemctl enable --now cti-agent-assess.timer
```

### A second audience

`ASSESS_SUMMARY_ONLY_TO`, with its own `ASSESS_SUMMARY_ONLY_ALLOW_TO`, sends
the same email **without the brief** to people who need only the summary. If
that second send fails, it is logged and the deck still counts as mailed.

### When something is wrong

| What you see | What to do |
|---|---|
| the unit fails: the folder could not be listed | the `Sites.Selected` grant on the site, `ASSESS_DRIVE_ID`, `ASSESS_FOLDER`; then `cti-assess --check` |
| `--check` fails on a CrowdStrike read | tick that scope on the API client |
| the unit fails: the record is damaged | `state/assess/processed.json`. The lane stops rather than guess, because a guess would mail old decks again |
| `the email went out but the deck was not recorded` | the next run will mail that deck again; look at the disk and at `state/assess/` |
| a deck is there and nothing was sent | its name starts with `DRAFT`, it is not a `.pptx`, or it was already mailed |
| the email says "status unavailable" beside an action | the `cti-jira` lines in the journal: the Jira credentials, or a refused ticket |
| the email says the list is by points | the reason is in the email: no model is set, or the model failed or refused |

```bash
sudo journalctl -u cti-agent-assess.service --since today
```

### Not yet

- A ticket whose action left the list is not told so.
- A lane health report: decks not read in full, and findings no source could
  check.
- Old decks and findings are never deleted from `state/assess/`.
- A failed summary-only send is not tried again.

See [cti-assess(1)](../../man/man1/cti-assess.1) and
[run-assess(1)](../../man/man1/run-assess.1) for every flag and exit status.
