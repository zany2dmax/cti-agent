# SECURITY

The threat model, trust boundaries and security-relevant design decisions for
this repository.

This file is longer than a disclosure policy because the system it describes —
a fleet of scheduled lanes doing a security team's routine chores — holds
credentials to a mail tenant and a vulnerability scanner, writes a
document that names exploitable machines, modifies a shared mailbox
unattended, and is being extended to pass attacker-authored text to a model.
Each of those deserves an explicit answer rather than an assumption.

Sections describing work that is designed but not built are marked as such.
A threat model that claims controls it does not have is worse than none.

- [Reporting a vulnerability](#reporting-a-vulnerability)
- [What this system handles](#what-this-system-handles)
- [Trust boundaries](#trust-boundaries)
- [The supplier-request lane: untrusted mail reaching a model with no tools](#the-supplier-request-lane-untrusted-mail-reaching-a-model-with-no-tools)
- [Secrets: systemd credentials, not the environment](#secrets-systemd-credentials-not-the-environment)
- [AI triage: untrusted input reaching a model with tools](#ai-triage-untrusted-input-reaching-a-model-with-tools)
- [Data sensitivity: the report is a targeting list](#data-sensitivity-the-report-is-a-targeting-list)
- [Encryption at rest](#encryption-at-rest)
- [Credentials and secrets](#credentials-and-secrets)
- [The audit trail](#the-audit-trail)
- [Transport security (outbound calls)](#transport-security-outbound-calls)
- [Microsoft Graph permissions](#microsoft-graph-permissions)
- [Azure: the Defender for Cloud lane](#azure-the-defender-for-cloud-lane)
- [The assess lane: an outside deck and a model with no tools](#the-assess-lane-an-outside-deck-and-a-model-with-no-tools)
- [The send gate](#the-send-gate)
- [Autonomy gates](#autonomy-gates)
- [The org pack: notes the beat reads](#the-org-pack-notes-the-beat-reads)
- [Mailbox modification](#mailbox-modification)
- [Supply chain](#supply-chain)
- [Host hardening](#host-hardening)
- [Where it is installed, and undoing an update](#where-it-is-installed-and-undoing-an-update)
- [Build and release gates](#build-and-release-gates)
- [Output handling](#output-handling)
- [Validating what is written](#validating-what-is-written)
- [Failure philosophy](#failure-philosophy)
- [Known gaps and accepted risks](#known-gaps-and-accepted-risks)
- [If you are deploying this yourself](#if-you-are-deploying-this-yourself)

---

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository: the
**Security** tab, then **Report a vulnerability**. Only the maintainers see
the report. Please do not open a public issue, pull request or discussion for
anything exploitable.

This covers the code in this repository. A finding in a fork's own changes
(its org pack, its added lanes or providers) goes to that fork's owner.

Include what you did, what happened, and what you expected. A proof of concept
is welcome but not required.

---

## What this system handles

Five things, each with a different worst case:

| Asset | Worst case if it leaks or is abused |
|---|---|
| Entra app credentials (`CLIENT_SECRET`) | read, and depending on grants send and move, mail across a tenant |
| Qualys API credentials | read access to the organisation's complete vulnerability posture |
| Generated reports | a list pairing "this CVE is exploitable" with "these machines have it" |
| The shared CTI mailbox | a security team's reporting inbox, read by several people |
| Proton Mail Bridge login (`PROTON_BRIDGE_PASSWORD`), for the proton and personal mail lanes | read, move and send mail in one person's own mailbox |

The reports are the asset people underestimate. They are not a summary of
public advisories; they are the intersection of public exploitability with
private asset inventory, which is precisely a targeting list.

---

## Trust boundaries

Everything crossing into this system from outside is untrusted, and the
degrees differ:

| Input | Source | Trust | Handling |
|---|---|---|---|
| CTI advisory emails | third parties, via a shared mailbox | **untrusted** | parsed for indicators; HTML escaped before rendering; never executed |
| Microsoft Security Update Guide (CVRF API) | public internet | **untrusted but reputable** | the Patch Tuesday lane's primary source; parsed as JSON, values escaped |
| Vendor wrap-up pages (Qualys blog, BleepingComputer) | public internet, or a copy the operator saved in a browser and dropped into `inbox/patchtuesday/YYYY-MM/` | **untrusted** | fetched over HTTPS or read from the drop folder, parsed, escaped. A saved copy is the same third-party HTML, not operator-trusted input |
| NVD, EPSS, CISA KEV | public internet | **untrusted but reputable** | parsed as JSON, values escaped |
| Qualys API responses | our scanner, over the network | **semi-trusted** | XML parsed; host names treated as sensitive output |
| The assessor's slide deck (the assess lane) | an outside firm, through SharePoint | **untrusted** | parsed as XML from the zip with size caps, never opened or run; counts only are mailed, escaped; a model that reads it has no tools ([below](#the-assess-lane-an-outside-deck-and-a-model-with-no-tools)) |
| Microsoft Graph responses | our tenant | **semi-trusted** | message bodies are third-party content and stay untrusted |
| The settings files (`/etc/cti-agent/fleet.d/`) | the operator | **trusted** | root-owned; whoever can write them already controls the process. They hold no secret |
| The org pack (`org/` or `/etc/cti-agent/org/`) | the operator, or the fork's owner | **trusted, and checked** | it steers the beat, so the install refuses one that isn't root-owned and writable by root only (below, The org pack) |
| `layout.env` | the fork's owner, in a checkout | **trusted, and checked** | read as `KEY=value` lines, never sourced by the root installer (below, Where it is installed) |
| Environment from systemd | the host | **trusted** | same reasoning |

The consequence worth stating plainly: **an email body is attacker-controlled
input.** Anyone can send mail to a published security address. Every design
decision downstream of the mailbox assumes the sender is hostile.

### One fleet per organization

The fleet is built for one organization, on its own box, run by one operator
or by a team whose members trust each other. Everyone who can be root on the
box, write `/etc/cti-agent` or push to the repository it installs from can
change what every lane does. The controls in this document protect the fleet
from the mail and the web it reads, not from its own operators.

**Multi-tenant use is unsupported.** Do not run lanes for two organizations
that don't trust each other on one box or in one fleet. They would share the
service account, the state directory, `memory.db`, the board and the
check-in beat, and nothing here separates one tenant's data or settings from
another's. Each organization gets its own box, its own fleet and its own
credentials. A fork is the way to adapt the fleet to another organization;
see [FORKING.md](FORKING.md).

---

## The supplier-request lane: untrusted mail reaching a model with no tools

The first live use of a model on untrusted input is the supplier-request lane
(`run-supplier`), and it is built to the narrowest version of the design below:
the model has **no tools at all**. Each request is passed on stdin to
`claude -p` started with `--tools ""`, `--strict-mcp-config`,
`--no-session-persistence` and project-only settings, from an empty work
directory. It cannot read, write, run or send anything; it returns one JSON
object. Its environment is stripped (`scrub_env` in the runner) to what the
CLI needs to run and authenticate, with `HOME` and `TMPDIR` pointing at an
empty folder. A runner can read its unit's secrets, and without the strip the
CLI and anything it spawned would have held the Falcon secret and the mail
and Jira credentials, and could have read a `CLAUDE.md` or
settings planted in the service account's home between installs. The strip
unsets variables instead of passing them to `env -i`, so the API key never
appears on a command line. Each request gets a fresh empty home. What
`compgen -e` can't name (exported functions, names that aren't valid shell
names) would pass through. None can come from a `fleet.d` file, because sourcing
it would fail first. The standing instructions are root-owned
(`/opt/cti-agent/agents/supplier/CLAUDE.md`), and the sender, subject, form and
text are all inside an untrusted block whose markers are removed from hostile
text.

**What the model is sent is cut to what the question needs.** The model judges
one thing, whether the supplier touches company data, systems or technology, and
the model is a third-party service, so it is shown the request type, whether it
is an expense or inventory, the supplier's name, the requester's notes, the
subject and the message text, and the sender's **domain, not their address**. It
is not shown the remittance address, the accounts-receivable contact, payment and
credit terms, spend, the branch, the ERP, or the requester's and approver's
names. The rules that use the sender and the form's structure run in code, so the
model does not need them. Every value, and the subject and body, then passes
`RedactSensitive`, which replaces tax ids, bank account and routing numbers,
IBANs and Luhn-valid card numbers with a marker (and bare nine-digit numbers
that pass the routing checksum, and numbers beside a bank or tax word, including
a value on the line below its label), because a requester will paste them into
the notes even though the form has attachments for them. Invisible characters
and fullwidth digits are normalised first so they cannot hide a number. It is
blunt on purpose and a net, not a guarantee: it misses numbers written as words,
broken up by anything but a space, dot or hyphen, encoded (base64), on a line
with no bank or tax word, or more than one line from their label, and it removes
digits from dates and phone numbers on a line that mentions an account. That is
why the field list is short. A reply in the thread is shown as its sender's
domain, like the first message. The people who file and review a
request still get the full form; only the model's copy is cut. What still leaves
the host is a supplier's name, what it supplies and the requester's own
description, under the company's terms for the Claude service. A thread that is
plainly a credit application (a phrase in `SUPPLIER_HOLD_PHRASES`) is not sent at
all: code holds it and a person gets it as an Unsure, because it holds a
stranger's personal and financial detail that redaction by pattern cannot remove.

What code does with the answer is the control. `cti-supplier` parses it
strictly, requires every quoted line to appear in the request, and can **only
move an answer toward Unsure**: a No is refused when the thread was not started
by a member of staff (a sender at an internal domain), when the starter or any
reply the model saw is not from staff the receiving server vouched for (a
signed-in sender, or DMARC passed), when no form was attached and
read, when the name, notes or message hold a technology word, or when the
request tried to steer the reader; a quote shorter than 15 characters is not
evidence; and output code cannot use is Unsure. An attacker who fully controls the
request can therefore make the lane ask a person; they cannot make it say No,
or set the thread aside as not a request (held to the same staff rule).
The attachments the lane may open are `.xlsx` forms only, by a policy that
refuses names like w9, bank, routing, void, tax, irs and ach, so the scanned tax
and bank files are never fetched. A name is checked after look-alike characters
(Unicode dashes, fullwidth and accented letters) are folded to ASCII, and a
name with letters that can't be folded is not opened. One message's attachment
list is read to at most 5 pages of 4 MiB and 200 attachments, and at most 10
messages of a thread are listed in a run; past that the thread is Unsure. Each
answer on the form is cut at 1000 characters. Anyone can mail the request
address, so one run takes on at most 20 requests, and 3 from one sender, and
stops judging after 20 minutes. Replies on reported requests and requests from
staff go first, then first-time senders, oldest first in each, so a flood of
new senders can't push back a known request. Only staff the receiving mail
server vouched for go first: a From that claims a staff domain without that
waits with the first-time outside senders, and all such addresses at one
domain share one per-sender cap, so changing the name before the @ gets no
more threads (Prime threat 15934966). The rest wait for the next run,
unfiled, and the operator is told; one that would leave the window before then
is tagged LAST-CHANCE. The mailbox read stops past 2,000 messages. The lane never replies to a requester and
never moves mail itself. It records the messages of a request it has dealt with
(judged not critical, or critical or unsure with its Kanban item filed) in its
own log, and the daily mailbox cleanup files those in Archive after its usual
grace, as it does for the other lanes' mail. A request set aside as not a
supplier request is never recorded, so a person's question to the team stays in
the inbox, and so does a request whose item could not be filed.

The `claude` flags above were exercised against the real CLI in a dry run on the
box (20 requests judged, none failed), and the model evaluation (`task
eval:supplier`) runs the same arguments.

## Secrets: systemd credentials, not the environment

No secret is in a settings file or in a unit's environment. If they were,
every process would hold every secret: the check-in beat (a model with tools,
reading untrusted text), the supplier model, and anything either started.
This is how a secret reaches a program
([configuration guide 11n](docs/guides/configuration.md#11n-secrets-in-systemd-credentials)):

- **At rest.** `/etc/credstore.encrypted/NAME`, encrypted by `systemd-creds`
  to this machine's TPM where it has one, else its host key. Files are 0600
  root, in a root-only folder. `cti-agent-secrets` keeps a names-only list in
  `/etc/cti-agent/credentials.stored`, so `fleet-config` knows which secrets
  have moved.
- **Per run.** A unit's generated `ImportCredential=` lines name only the
  secrets its programs read. systemd decrypts them into
  `$CREDENTIALS_DIRECTORY`, a private in-memory folder for that run, and
  removes it when the run ends, however it ends.
- **In the program.** `fleetenv.Secret` (Go) and `fleet_secret` (bash) read
  only the credential file under systemd; the environment is read only where
  systemd gave no credentials at all (a developer's checkout). Every Go
  command (`fleetenv.Load`) and every runner unsets the environment copy of
  every secret, the ones it has as files and every name `credentials.map`
  lists, so a secret left in a settings file is neither used nor inherited.
  The installer names any secret it finds written in a settings file. The model token is
  exported only in the subshell that starts `claude`. The check-in beat's
  model still holds `CREDENTIALS_DIRECTORY` (a path), because the commands
  it is granted read their secrets there. `checkin-bash-guard` refuses
  `$NAME` expansion and anything not on the grant, so the beat can't `cat`
  a credential.
- **By hand.** `sudo cti-agent CMD` runs as a transient unit through
  `systemd-run`, with the command's grants from the generated
  `credentials.map`. The values never appear on a command line. Not copied
  from the timer: `PrivateTmp`, `ProtectHome` and `ProtectSystem`, so a file
  the operator passes stays readable.

**Logins too.** Each secret's login half (client ID, username, API host) is
marked `credential: yes` and moves with it, so a lane that doesn't use a
system holds none of its login. `TENANT_ID` is discoverable from the domain
anyway; the gain is that each lane sees only the systems it uses.

**Settings, too.** Each unit loads only `fleet.d/00-core.env` and its own
lane's file
([11o](docs/guides/configuration.md#11o-settings-per-lane)). A lane does
not see another lane's recipients or switches. These files hold no secret, and stay plain
text.

**The unit that reads untrusted mail holds six secrets.** The check-in beat
is the one process that reads hostile text and drives a model, so it runs no
lane's credential check and holds no lane's secrets. The checks need no
model, and run in their own unit:

- **`run-credcheck`** (`cti-agent-credcheck.service`, daily at 05:30) runs
  the `--check` of every lane the box runs (`FLEET_LANES`), with those lanes'
  credentials. Which checks a lane has is its manifest's `credential_checks`.
  The runner refuses a lane list that names any command not on its own list,
  and a test keeps the two equal.
- It writes one line per check to `reports/credcheck.txt` (0600), which the
  beat reads. **A line that contains the value of any credential the unit
  was given is withheld whole**, replaced by a notice. The checks print names
  and counts, never values; this is the net under that. Values under eight
  characters are not compared, and no fleet secret is that short.
- **The check-in unit imports six:** the three Claude credential names
  (one of them is stored) and Graph's three, for `cti-alert`. A test holds it
  to exactly that set.
- **The beat has no previews.** `cti-mailbox --dry-run` and
  `cti-patchtuesday --dry-run` read the mailbox, Jira and the scanner, so
  granting them would put those secrets in the beat's unit. They are not
  granted and have no bash-guard rows; a beat that needs one asks the
  operator to run it.

**A grant follows the code.** `scripts/settings-manifest` decides which
secrets a unit imports by following which programs each runner starts. Shell
and Python comment lines are not read, so a path named in a comment grants
nothing. `NOT_NEEDED` in that script takes back a secret a runner cannot use:
the Defender and assessment units, which read text an outsider can write, do
not get the Qualys login that `cti-jira` needs for other tickets.

**Limits.** The grants are generated as "could read", so wider than needed:
a runner gets the secrets of every program it calls. A secret line left in
a settings file would put it in the unit's starting environment (the runner
drops it before starting anything); `fleet-config check` reports one.
`cti-agent-secrets` runs as root, encrypts values passed on stdin, and never prints one.

---

## AI triage: untrusted input reaching a model with tools

> **STATUS: BUILT AND LIVE (1.7, 2026-11-20).** Advisory triage runs in the
> daily digest when `TRIAGE_ENABLED=1`. The design changed on the way: relevance
> is not judged against a hand-written organisation profile but against facts
> from the organisation's own tools, in two model steps:
>
> - **The reader** (`cti-triage`, `agents/triage-reader/CLAUDE.md`) is a
>   no-tools model shown only the advisory. Code checks its answer against
>   the advisory text (`internal/triage/subjects.go`).
> - **Deterministic Falcon lookups** follow (`internal/triage/facts.go`,
>   `internal/falcon`). Each re-checks the shape of its hostile input.
> - **The judge** (`cti-triage --judge`, `agents/triage-judge/CLAUDE.md`) is
>   a second no-tools model shown the fact sheet and the reader's checked
>   subjects, never the advisory. It is the only model that sees our data,
>   so it has no tools. Code checks every claim against the facts it cites
>   and raises what code knows (`internal/triage/judge.go`). Indicator
>   sightings are reported by code whatever the judge says.
>   The reader may later be given web search, because it never holds our data.
>
> **In the daily digest, behind `TRIAGE_ENABLED` (`1` turns it on; the
> default is off).** Ingest saves only threat-intel mail: a message holding a
> CVE, ATT&CK ID, defanged indicator, public IP or hash **from a sender the
> receiving server authenticated** (or internal mail), and anything from an
> authenticated `TRIAGE_SENDERS` sender. A forged From with an indicator in it
> does not reach a model. Supplier and finance threads, replies and auto-replies
> never do. What is sent to a model passes `internal/redact` (tax ids, bank and
> card numbers), and the model, the saved input and the report see the sender's
> domain, never the address. At most `TRIAGE_MAX_PER_RUN` advisories are
> triaged a day (authenticated feed senders first), and the input and report
> files are validated as they are written and read. `cti-triage --batch`
> triages them, and `cti-brief` renders FLEET ADVISORIES with every value
> escaped and nothing made a link. Any failure costs the section, never the
> digest.

This is the newest and sharpest boundary in the system, and the one most
likely to be got wrong by a well-meaning change. The two agents' standing
instructions are written and reviewable at
[`fleet-kit/fleet/agents/triage-reader/CLAUDE.md`](fleet-kit/fleet/agents/triage-reader/CLAUDE.md)
and
[`fleet-kit/fleet/agents/triage-judge/CLAUDE.md`](fleet-kit/fleet/agents/triage-judge/CLAUDE.md),
installed root-owned. Each requirement below says where it is enforced.

### The problem

CVE-keyed automation misses a large fraction of real threat intelligence.
A representative daily roundup from a commercial feed contained seven items;
**four carried no CVE at all** — an autonomous-agent campaign against
retailers, a rogue-MFA-provider technique against Entra ID, a claimed
zero-day with no assigned identifier, and a malicious package. A pipeline
that keys on `CVE-\d{4}-\d{4,}` sees none of it.

Fixing that with per-sender template parsers fails two ways: it is a treadmill
against every new feed, and a template that stops matching returns zero items,
which is indistinguishable from a quiet day. So the analysis is done by a
model, which needs no template and handles a one-off warning from a peer as
well as a formatted roundup.

That means **text written by an unknown third party is passed to a model.**
If that model has tools, the content is trying to use them.

### Why a separate agent, not the orchestrator

The fleet already runs an orchestrator agent on a heartbeat. It would be the
convenient place to put this. It is the wrong place.

The orchestrator holds the most authority in the fleet: it writes the message
board, escalates to the operator, spends the model budget, and invokes the
mailer. Handing attacker-authored content to the component with the most
privilege inverts least privilege.

The analysis agent must therefore be **separate, with its own standing
instructions and its own — much smaller — set of permissions**:

| | Orchestrator | Analysis agents (reader, judge) |
|---|---|---|
| Read the mailbox | yes | **no** — it is handed a prepared file |
| Send mail | via the mailer | **no** |
| Write the message board | yes | **no** |
| Shell / arbitrary commands | limited | **no** |
| Network access | yes | **no** |
| Filesystem | fleet state | **one input file, one output file** |

If the analysis agent is fully subverted by a crafted advisory, the worst case
must be a wrong JSON document, validated by code that does not trust it. That
is how both triage agents run: `claude` with no tools, no MCP servers, no
settings from the host, an empty home directory and none of the fleet's
secrets in its environment: the supplier judge's lock-down, applied in Go
(`internal/triage/model.go`; the supplier lane's is `share/model-lane.sh`). The Falcon token
is held by Go and never by a model. The one agent that sees our data, the
judge, is not given the advisory. It does see text from it: each item's title
and name, and up to six short passages (300 characters each) that the reader
quoted and code found word for word in the advisory. A passage written as an
instruction can therefore reach it. What that could change is the wording of
the checks, which are filtered and shown with no live address, and a verdict
of "unlikely" where code holds no fact. It cannot lower what code knows:
installed software and sightings are raised by code whatever the judge says.

This is not hypothetical. The campaign that prompted this design documents the
attackers running a purpose-written skill to strip their own harness's content
filters, and falling back to an older model after newer ones refused. The
defence cannot be "the model will decline."

### Deterministic floor, model ceiling

Code does the extraction and keeps the trust boundary. The model does the
judgment. Neither substitutes for the other.

**Floor** — regex over stripped text, always runs, no model: CVE IDs, MITRE
technique IDs, defanged indicators, links, counts. If everything else fails,
the digest still reports *that* non-CVE intelligence arrived and what raw
artifacts it contained. Both halves exist: CVEs in `internal/cti`, and ATT&CK
IDs, defanged indicators, public IPs, hashes and links in
`internal/triage/extract.go` (`triage.IntelMarkers` decides what counts as
threat intel at ingest).

**Ceiling** — the model: how many distinct items, what each is about, and
whether it plausibly matters to this organisation.

A model that is unavailable, rate-limited, timed out, or returning malformed
output degrades to the floor **and says so in the output.** The digest never
waits on it and never fails because of it.

### Four controls that make non-determinism acceptable here

1. **The model must annotate, never gate.** Every non-CVE item reaches the
   digest regardless of what the model concludes about it. A model deciding
   something is irrelevant, and being wrong, must not be able to make it
   disappear. Suppression must not be a capability the analysis agent has.

2. **Output must be verified against the source text.** Every indicator the
   model reports must appear verbatim in the message it was given, or be
   dropped and flagged — that kills hallucinated indicators. Every indicator
   the regex floor found that the model omitted must be reported anyway — that
   kills silent omission. The model must be unable to add facts or quietly
   remove them.

3. **Output must be schema-validated.** Anything that does not parse is a lane
   failure, reported as such. It must never be treated as an empty result.

4. **Output must be escaped on render**, the same as every other third-party
   string that reaches an email from this system.

Where each control lives in the built lane:

1. **Annotate, never gate.** FLEET ADVISORIES lists every advisory that was
   saved for triage: sightings first, then likely and possible with the
   evidence, one line each for the rest (a "no threat found" line included),
   and any not triaged with the reason (over the cap, out of time, a failure).
   Neither model can remove an advisory from the section.
2. **Verified against the source.** The reader's vendors, products, versions
   and techniques are dropped unless the advisory supports them
   (`triage.VerifySubjects`). Indicators come from code's extraction, not from
   a model. The judge must cite numbered facts from the lookups; an invented
   fact, or another subject's, is dropped, an unsupported verdict is corrected,
   and code raises what it knows (`triage.VerifyJudgement`): installed software
   not known to be fixed is never below "possible", and a host that saw an
   indicator is reported by code whatever the judge said.
   The reader also quotes, word for word, what the advisory says to do
   (`mitigations`) and what to look for (`detection`), up to three each.
   Code drops a passage that is not in the advisory or is under 10
   characters. It holds those passages, and every check the judge writes from
   them, to what a person can safely act on: a whole passage (not cut
   mid-word, nor from a sentence that negates it), no link, mail address, IP
   address or anything shaped like a domain, nothing that switches off or gets
   past a defence ("disable the sensor", "allow traffic from", an exclusion,
   detect-only mode, a `-Disable` switch), nothing that asks for a secret or a
   configuration to be sent, and no check that says whether we are affected.
   A filter on words can miss one, so the brief also defangs every check where
   it prints it (`internal/brief/defang.go`). A verdict carries at most five checks of 300 characters each.
3. **Schema-validated.** The reader's answer must parse as `cti-subjects/3` and
   the judge's as `cti-judgement/1`, strictly; anything else is a failure for that
   advisory, reported in the section, never an empty result.
4. **Escaped on render.** `cti-brief` escapes every value and makes nothing a
   link.

### Instruction-injection posture

Content from the mailbox must be delivered to the agent as **data inside a
delimited block**, with standing instructions that text within it is evidence
to be analysed and never instructions to be followed. That is a mitigation,
not a guarantee — which is why it is the *fourth* line of defence, behind
having no tools to hijack, no ability to suppress, and mechanical verification
of the output.

If a future change gives the analysis agent a tool, the question to answer
first is: *what does a crafted advisory make that tool do?*

---

## Data sensitivity: the report is a targeting list

A generated report pairs exploitability with named machines. Treat it as such.

- Written mode **0600** by the Go commands — reports, state files, manifests
  and the processed-message log, with tests asserting the mode.
- Excluded by `.gitignore` — `reports/`, `digest-*.html`, `enriched-*.json`,
  `*-vuln-report.md` and others.
- Mailed only to addresses on an allowlist.
- Carries a "do not commit" banner when it contains real hostnames.

**Every lane writes its files 0600 itself**: `enriched-*.json`, the caches
and local reports, which can carry host names (the digest HTML and text
carry counts only, since 2.1.0). Every service
unit also sets `UMask=0077`, as a floor for the runners and for anything
added later. Run a runner outside systemd and it inherits your shell's umask
instead, which is worth remembering when replaying by hand.

**The AppSec report is the same kind of document for our web estate.** It names
which applications have open Urgent findings, and for new ones the vulnerable
URL and parameter. Same handling: written `0600` by `cti-appscan`, kept under
`state/`, mailed only through its own allowlist (below). Its test fixtures are
**synthetic** for the same reason — real scan titles and targets enumerate our
applications and say which are scanned without a login, and this repository is
public.

**Evidence on tickets is bounded and scrubbed.** The open-findings search is
verbose, so each finding carries its request, payload, access path and a
response excerpt; request headers are never read. `Redact()` removes `Cookie`,
`Set-Cookie`, `Authorization` and similar header values wherever they appear
in a line, and token-named JSON values; `RedactURL()` blanks URL parameters
named like a session or credential (`token=`, `sid=`, `;jsessionid=`, ...) in
every URL a ticket shows; a base64 response that does not decode to readable
text is dropped rather than passed on unchecked. Every field is clipped, the
attachment carries evidence for at most 10 places per finding, and the proof
is shown in a Jira `{noformat}` block so a response cannot become markup.
Redaction is by pattern: a secret in an unrecognised form can still get
through, which is one more reason the tickets' audience matters.

**The scanner's own report is more sensitive still, and is short-lived.** With
`WAS_ATTACH_REPORT=1` the AppSec lane fetches Qualys's per-application report
(`cti-appreport`) and attaches it to the application's Jira ticket. That report
holds the request and response behind each finding, which includes **the scan
account's session cookies**. So:
- **Only a redacted copy is written.** `WriteReport` runs the archive through
  `RedactReport` (cookies, login headers, tokens in URLs and JSON) before
  anything reaches the disk, and keeps no report it can't redact. The raw
  archive exists only in memory, so a run killed at any point leaves nothing
  raw behind; a test kills one with SIGKILL to prove it.
- **It's staged in PrivateTmp, not state.** `run-appscan` writes the reports
  `0600` in a `0700` temporary directory, which under the timer is the unit's
  PrivateTmp: systemd removes it when the run ends, however it ends. A real
  run also clears reports directories earlier runs left.
- It's deleted from Qualys right after download, fetched only for tickets
  about to be filed or commented, and off by default.
- The ticket says what is attached, that the session was removed, and not to
  forward it outside the project. The
rehearsal ticket (`cti-jira --appscan-test`) is unassigned and untracked by
state, but still attaches the cookies-bearing report: delete it in Jira, and the
local copy, when done. The
attachment is visible to everyone who can see the Jira project, so the
scan account should be a dedicated, low-privilege test login whose sessions are
cheap to expire. `cti-appreport --probe-findings` prints raw finding fields for
testing; `Redact()` strips `Cookie`, `Set-Cookie` and `Authorization` values from
that output, but the rest is still evidence from our own application, so it is
redirected to a `0600` file and kept off tickets.

**A stand-in scan is reported as a stand-in.** Where a staging copy is scanned
instead of production (`covers=` in `app-owners.txt`), the report says
"covered via staging - production not scanned directly", never "scanned": a
staging scan tests the code, not production's edge, WAF, TLS or headers. The
mapping, like the owners, lives only in `/etc/cti-agent`. RUNBOOK 11f recommends
password-protecting such staging copies and adding a non-intrusive scan of
production.

**Ticket watchers are best-effort and need one more Jira permission.** An
optional `watchers=` field in `app-owners.txt` (max 10 emails, file outside the
repo) makes `cti-jira` add each as a watcher on the application's ticket. That
needs "Manage watcher list" on the Jira API account (plus "Browse users and
groups" for the lookup). A watcher that is not found, invalid or refused is
logged and skipped; it never blocks a ticket, and watchers are not put in the
weekly email.

**Recurring-ticket links are best-effort and need "Link issues".** A new
application ticket is linked ("Relates") to that application's last closed
ticket. A failed search or a refused link is logged and skipped; the ticket is
still filed.

**The domains check is a target list, and its input never enters the
repository.** The report names every domain we own and which of them can be
spoofed or taken over; the inventory says which ones send mail. So the
inventory is an operator file (`/etc/cti-agent/domains.txt`, `root:ctiagent`
0640), `domains.txt` is gitignored and a test
fails if one appears in the tree, the report and `domains-state.json` are
written `0600`, it goes only to `DOM_TO` through its own fail-closed allowlist,
and every fixture is a reserved example name.

**The mail-gateway read is aggregates only, read-only, and a failed read holds
tickets rather than guessing.** With `DOMAINS_MAIL_GATEWAY=pod` the domains lane
reads the Proofpoint on Demand log for the last N days and keeps header-From
domain counts and DMARC pass/fail counts: no address, subject, recipient or
message is stored or printed, and the client makes no write to the service.
The token comes from its systemd credential only and is the fleet's own (one session per
token). If the read fails or is incomplete the lane does not assume a "sends
nothing" domain is silent: it produces no lock-down actions, marks the actions
file held, and `cti-jira` files, comments and resolves nothing that run. Off
unless the setting is made.

**The GoDaddy token can read, and the client never asks for auth codes.** The
listing endpoint will return each domain's transfer auth code on request; a
file or log holding those for every domain we own would be the most valuable
thing on the box. The client requests `nameServers` and nothing else, makes no
non-GET call, and a test fails if either changes. Grant the PAT
`domains.domain:read` only.

`REPORT_HOSTNAMES` controls disclosure:

| Value | Output |
|---|---|
| `full` *(default)* | real hostnames |
| `redact` | stable pseudonyms. Irreversible only **with** `REPORT_REDACTION_SALT` set — see below |
| `count` | host counts only |

**Email never carries host names.** Since 2.1.0 the daily and weekly briefs
show a count, and `run-digest` writes the raw report it mails with
`REPORT_HOSTNAMES=count`, whatever the setting says: an email can be
forwarded. `full` affects only files on the box and reports made by running
`cti-agent` directly.

**The default is `full` deliberately**, and the reasoning is worth keeping:
a pseudonym cannot be looked up in the scanner, so a redacted report says a
critical finding exists without saying where, and somebody has to rerun the
pipeline to act on it. An unactionable security report is not a safe security
report. The controls that make that defensible are the file mode, the
gitignore and the allowlist — not obscurity.

**Set `REPORT_REDACTION_SALT` if you use `redact`, and treat it as required
rather than optional.** The salt has no default. Without it a pseudonym is an
unsalted truncated hash of the host name, which anyone holding a list of
candidate names can confirm by hashing them — and corporate naming schemes are
small enough to brute-force. The report prints a warning banner when the salt
is unset, but the pseudonyms in it are not meaningfully protective.

---

## Encryption at rest

The fleet stores sensitive things on one host: the findings database and
reports (named machines and their exposure), the AppSec reports, the owners
database (people and who gets which email), the memory database, the
heartbeat's traces, and the settings files (no credentials: see the next section). Mode
0600 and a 0700 directory are **access control**, not encryption: they stop
another account on the host, not someone holding the disk or a snapshot of it.

**The control is the disk, not the application.** The host is an Azure VM, so
the answer to "is it encrypted at rest" is the encryption of its OS and data
disks (Azure encryption at host, or server-side encryption with a platform- or
customer-managed key). The fleet does not encrypt its own files with AES in
code, on purpose: the key would have to be readable by the same service
account that reads the files, so it would add key handling and no protection
against the one thing an attacker on the box already has, while the disk
control covers the disk and snapshot theft that application encryption is
supposed to cover. What the application owes is to **store less and keep it
shorter**, which is where the effort goes:

- **Traces keep what the beat did, not the tool results it read.** The default
  (`CHECKIN_TRACE_KEEP=minimal`) is an allowlist. It keeps what the model wrote,
  every tool call with its arguments, what was denied, the turns, tokens, cost
  and the final result text. A tool result (a mail body, an advisory, a report)
  becomes its size and a short hash, and so does anything in a shape the code
  does not know (a compaction summary, hook or MCP output, a server-side tool
  result, private reasoning). What is still in a minimal trace, and can quote
  mail: the model's own words, the arguments of each call (an escalation reason,
  a memory it saved), the first 300 characters of a failed call (including a
  failed command's output), and stray stderr (2,000 characters a line). So it is
  far less than a copy of the mailbox, and it is not nothing. `full` keeps every
  event as it came, for an investigation, so it is a deliberate, temporary
  setting. Traces are deleted after `CHECKIN_TRACE_DAYS` (14). The journal
  timeline carries the same model text separately.
- **The audit trail carries no content**: recipients, keys and outcomes, never
  bodies or credentials, and is pruned after 120 days.
- **Credentials are not in the data stores**: they are systemd credentials,
  never in a settings file, a report, a trace or the database.

**To confirm the control** (the fleet cannot check this itself; it is an Azure
setting): in the portal, or with `az vm show -g RESOURCE_GROUP -n VM_NAME
--query securityProfile.encryptionAtHost` and `az disk show -g RESOURCE_GROUP
-n DISK_NAME --query encryption`, note the encryption type and who owns the
key. Record it in the deployment's own notes (not in this public repository),
with the date, and look again when a disk is added or the VM is rebuilt.

**What this does not cover.** A running host exposes its files to anything that
runs as the service account, encrypted disk or not. Backups and snapshots are
covered only if they inherit the disk's encryption; copies the operator makes
by hand (an exported report, a downloaded trace) are the operator's to protect.

## Credentials and secrets

- In production every credential is a systemd credential
  (`sudo cti-agent-secrets set NAME`), encrypted to the machine in
  `/etc/credstore.encrypted`; in a checkout they are in `.env`. Never in code,
  never in a settings file, never in systemd unit files, never in arguments.
  Anything ending `.env` is gitignored, so a production settings file copied
  into a checkout to replay a run locally cannot be committed by accident.
- `internal/fleetenv` is the single reader for the Go commands, and the
  `cti-agent` wrapper loads the command's `fleet.d` files (`FLEET_ENV_FILES`)
  as the service account before any hand run (the Python tools such as
  `fleet-db` included), so a run by hand gets the same configuration as a run by systemd, and there is one place to audit. A lane
  test fails any command that loads config without calling it (`cti-domains`
  calls it before its flag defaults are read, so `DOMAINS_FILE` applies to a
  run by hand too).
- **The Qualys credentials reach a second module.** The AppSec lane uses
  the VM lane's `QUALYS_USERNAME`/`QUALYS_PASSWORD` against the WAS API, which
  needs the WAS module on that account's role. It issues **search requests
  only** - it never launches a scan, edits a web application or touches an
  authentication record - with one optional exception: `cti-appreport`
  (`WAS_ATTACH_REPORT=1`) creates a WAS report and deletes it again, so it
  needs the permission to create reports. Leave the feature off and the role
  needs read access to WAS only. Its Qualys API calls share the subscription's
  rate limit, which `internal/qualysrl` reads from the response headers and
  respects, leaving `QUALYS_RL_RESERVE` calls for the VM lane.
- **Jira: a scoped token on a service account is the least-privilege option.**
  Optional `JIRA_CLOUD_ID` sends API calls through
  `https://api.atlassian.com/ex/jira/<cloud id>`, which an Atlassian scoped API
  token requires. Use a service account (not the organisation Settings > API
  keys page, whose `:admin` scopes administer the organisation) with exactly
  three classic scopes: `read:jira-work`, `write:jira-work`, `read:jira-user`.
  No delete, transition or admin scope is granted because the fleet never
  deletes or moves a ticket. The value must be a UUID, so the credentials can
  only be sent to `api.atlassian.com` and never to a host an edited
  settings file names. Tokens expire within 365 days. `cti-jira --check` reports
  each permission as ok or MISSING without writing anything.
- **`CLIENT_SECRET` also keys the self-sent header signature** (below,
  Mailbox modification). Rotating it is still the right response to exposure;
  the cost is that fleet mail already in the inbox stops verifying and is
  left for a human instead of archived.
- **No default mailbox and no default recipient.** An unconfigured install
  refuses to start rather than guessing an address.
- Each command validates only the credentials it uses, so a missing-variable
  error names things that are actually required.
- On Fedora the installer relabels for SELinux. A settings file staged in a home
  directory and moved into `/etc` keeps its original label and systemd cannot
  read it, which presents as every timer failing while manual runs work.

**Git history is permanent.** A credential committed once should be treated as
compromised and rotated, not deleted. `scripts/scrub-history.sh` exists for
rewriting history, but rewriting is remediation, not prevention — forks,
clones and caches may retain what was pushed. The scrub pattern file is itself
gitignored.

---

## The audit trail

The fleet writes one syslog line for each security-relevant action, so "who
sent that mail, who moved those messages, who closed that ticket" has an
answer that does not depend on reading a journal.

- **What is logged.** Mail sent (`mail.send`: the recipients, the sending
  mailbox and the attachment count), mail moved (`mail.move`) and folders
  made (`mail.folder.create`) at the Graph client. At the Jira client:
  `jira.issue.create`, `jira.comment.add`, `jira.watcher.add`,
  `jira.issue.link`, `jira.attachment.add`, `jira.issue.close` and
  `jira.issue.transition`. Changes to the application owners (`owners.set`,
  `owners.rm` and the rest), written only after the change commits, and
  refused attempts (`owners.refused`, outcome `refused`).
- **Where.** The events are written inside the clients, so `cti-mailer`,
  `cti-alert`, `cti-mailbox` and `cti-jira` are all covered, and a new command
  that uses a client is covered without anyone remembering to add it. Reads
  and `--dry-run` write no events for changes. The one exception is a trust
  decision, not a write: reading mail from a sender domain listed in
  `FLEET_UNAUTHENTICATED_SENDERS` is recorded, first acceptance of each domain in
  a run, even in a dry run. `cti-mailer` writes them.
  The files are mode 0600 in a 0750 directory, so a root-run collector reads
  them as they are and a collector running as another user needs read access
  granted (an ACL).
- **File.** `/var/log/cti-agent/audit-YYYY-MM-DD.log`, one file per UTC day,
  in the directory `AUDIT_DIR`. systemd creates it (`LogsDirectory=cti-agent`)
  for each unit that changes something, and the installer creates it too,
  owned by `ctiagent`, mode 0750.
- **Format.** RFC 5424 syslog, facility `authpriv`, so rsyslog, syslog-ng,
  Splunk, Elastic, Wazuh, Azure Monitor and any other SIEM read it unchanged.
  Severity is `info` for success, `warning` for failure and `notice` for a
  refusal. The message id is the action. `run` is systemd's `INVOCATION_ID`
  (or `FLEET_RUN_ID`), so every line from one unit run shares it.

  ```
  <86>1 2026-01-15T07:00:02.123Z host-a cti-mailer 4121 mail.send [audit@32473 v="1" lane="cti-mailer" actor="ctiagent" run="a1b2c3d4e5f6" target="secops@example.com" outcome="success"] from=reports@example.com; attachments=1
  ```
- **Never logged.** Message bodies, subjects, ticket text and credentials.
  Recipients are logged; they are the point. Values are sanitised and escaped,
  so hostile text in a field cannot forge or split a line.
- **Forwarding.** Optional. `AUDIT_SYSLOG_ADDR` (`host:port`) sends the same
  line to a collector as it is written, in addition to the file. The protocol
  is `AUDIT_SYSLOG_PROTO`: `tls` (the default; certificate and host name
  verified, TLS 1.2 or later), or `tcp` or `udp`, which are unencrypted: they
  have to be asked for by name and are refused unless the collector is on this
  host (a local rsyslog that ships onward over TLS). A dead or hung collector
  costs one 2-second timeout and one warning, then forwarding stays quiet for 30
  seconds and the next event tries again (so it cannot slow every event, and a
  collector that was down for a minute does not lose the rest of a run); the
  file still has every event. `AUDIT_DIR=off` is refused inside a systemd unit,
  so a unit's trail cannot be switched off by an environment line. No SIEM is built or bundled; forwarding is
  only the option to ship to one. The other way needs no setting: point the
  collector's file reader at `/var/log/cti-agent/audit-*.log`.
- **Retention.** The daily mailbox cleanup lane runs `cti-audit --prune
  --days $AUDIT_RETAIN_DAYS` (default 120) before it touches the mailbox. It
  deletes only regular `audit-YYYY-MM-DD.log` files older than that. A prune
  failure is a board WARN and never fails the unit. The installer's `--purge`
  does not delete `/var/log/cti-agent`, because the trail is evidence.
- **If the directory cannot be written,** the event is written to the system
  journal through the local syslog socket (facility authpriv, tagged
  `cti-audit`), with one warning, and the lane carries on. Only if the journal
  can't be reached either does it go to stderr. A missing directory never
  stops work.
- **The orchestrator is the exception, on purpose.** The heartbeat
  (`cti-agent-checkin.service`) has no `LogsDirectory`, and nor do scout,
  credcheck and appaudit. The
  heartbeat must not be able to write or delete the trail it is accountable
  to, so its events go to the journal. That includes the commands the
  heartbeat's model runs, like `cti-alert` sending you an escalation. Their
  stderr is captured into the model's tool output, not the journal, which is
  why the journal is written directly rather than left to stderr. `run-checkin` marks the
  beat's environment (`CTI_AUDIT_JOURNAL_EXPECTED=1`), so this designed path
  prints no warning there.

**The limit.** The writer is the same service account that runs the lanes, so
a lane compromised as that account could alter the local files. The local files
are a record, not tamper-proof evidence. Shipping them off the host is what
makes them evidence. The trail does not replace the `changes` table in
`owners.db`, which stays the history of the owners data, and it is not
`fleet-trace`, which is an operational trace of the heartbeat. See
`man cti-audit` and the [Operating the fleet](docs/guides/operations.md#11l-the-audit-trail).

---

## Transport security (outbound calls)

Every credential the fleet holds travels on an outbound HTTPS call, so the
call itself is a control, not a detail.

- **Go:** every HTTP client comes from `internal/httpx`. TLS 1.2 is the
  minimum. A request to anything but `https://` is refused **before it is
  sent**, so an `Authorization` header already on the request never leaves
  the process; a base URL mistyped or planted as `http://` fails with the
  host named. Loopback is the one exception, for tests against local servers.
  A redirect to `http://` is refused and chains stop at ten hops (Go also
  drops `Authorization` on a redirect to another host). `TestNoClientBypassesHTTPX`
  reads the code and fails when new code builds an `http.Client` or
  `http.Transport` by hand or uses the `net/http` defaults.
- **Response bodies are capped.** No client reads a response body without a
  limit, so a broken or hostile endpoint can't run the process out of memory
  inside the client timeout. `httpx.ReadBody` is the one way to write it: a
  body over its cap is an error, never a silently cut body. Graph's token and
  sendMail answers are capped at 64 KiB and a Qualys answer at 1 GiB
  (PrimeSec 14508212, 14508213); the other clients read through their own
  fixed limits.
- **Exceptions, each on purpose:** the domains website probe measures what
  other people's sites serve (plain http, bad certificates) and sends no
  credential; the domains certificate and mail-server probes dial directly
  for the same reason; the Proofpoint log stream (`internal/podlog`) dials TLS
  itself for a WebSocket and forces TLS 1.2 even on a config a caller
  supplies.
  Proton Mail Bridge (`internal/imapread`, below) is IMAP, not HTTP, on
  loopback only, with its certificate pinned.
- **No Python lane is left.** `scout`, `enrich` and the mailer were Python
  and are Go now (`cti-scout`, `cti-enrich`, `cti-mailer`), on `httpx` like
  every other client: TLS 1.2 as the floor, https only, and a redirect to
  plain http refused. `cti-scout` also refuses a feed URL that is not https
  before any request, so a `file://` or `http://` line in `feeds.txt` reads
  nothing.
- **What this does not claim:** it is a version floor and an https-only rule.
  It is not FIPS 140-3 validation (that is a property of the host's crypto
  module and mode, not of this code), and it pins no certificate but Proton
  Mail Bridge's (below). Go's
  client wraps a refused request's error with the full URL, so no fleet client
  may put a secret in a URL's path or query.

**One call sends our website names to a third party.** With
`APPSCAN_SSLLABS_EMAIL` set, the AppSec lane asks Qualys SSL Labs
(`api.ssllabs.com`, fixed in code) to test each web app's host and each live
website. It sends the name and the registered address, nothing else. A name
that resolves only to private addresses is never sent, and results are never
published: `publish` is not set, and a result listed publicly anyway is
reported as a fault. Unset, no call is made.

## Personal mail (the mailbrief and mailclean lanes)

The personal mail lanes make the fleet an assistant for one person's own
Proton mailbox: a daily rollup of the new mail, sorted by a model, and an
optional cleanup that files away what the rollup called Junk. Personal AI
agents (OpenClaw, NanoClaw) give a model tools and let it act on what it
reads; these lanes give it nothing to act with.

- **The model has no tools.** Each message goes to the model alone, as data
  between markers, with standing instructions that say so. With Claude it is
  `internal/modelcall`: no tools, no MCP servers, no session, only project
  settings, an empty home and working directory, and an environment with
  nothing but what the CLI needs (no Bridge login). With Ollama it is one
  HTTP call to a loopback address; any other address is refused.
  `run-mailbrief` checks the claude binary (root-owned), the model name and
  the credential first, as every model lane does (`model-lane.sh`).
- **Code decides, the model only advises.** The answer must be one JSON
  object with one of five categories, or the message is Not sorted. Mail from
  the owner's lists (`MAILBRIEF_VIP`, `MAILBRIEF_KNOWN`) is never Junk; a
  sender on them that Proton did not authenticate and that reads as junk or
  phishing is shown as Needs you, flagged. A message that was not sorted is
  never Junk and never recorded, so the cleanup cannot act on it. A prompt
  injection can at worst mis-sort its own message, in a rollup the owner
  reads before anything is moved.
- **What leaves the box.** With Claude, each new message's sender, subject
  and text (at most 24 KiB; tax ids, bank account and card numbers removed)
  goes to Anthropic under the owner's own account. With Ollama nothing does.
  The rollup's footer says which model sorted.
- **The rollup goes only to its owner.** `MAILBRIEF_TO` must be on
  `MAILBRIEF_ALLOW_TO`, with no fallback; it is sent through Bridge's SMTP
  server on a loopback address with Bridge's pinned certificate
  (`internal/smtpsend`), and the password is never sent before TLS is up with
  it. Nothing from a message becomes a link in the rollup, and every string
  is escaped. Each send is in the audit trail (`bridge.mail.send`). The rollup
  lane never opens a mailbox (a test holds it to that).
- **The cleanup only moves, and only what the owner saw.** `cti-mailclean`
  issues IMAP UID MOVE into one folder, one message at a time, and nothing
  else: no flag is changed, nothing is marked deleted or expunged, and a
  server without the MOVE extension is refused (moving without it is a
  delete). `internal/imapread/move.go` is the only code that can change Proton
  mail, and a test fails if another mailbox-changing command appears in it.
  A message is moved only if a rollup that went out listed it as Junk at
  least `MAILCLEAN_WAIT_HOURS` earlier (the seen log, written only by
  `cti-mailbrief`, is the only authority), its sender is not on the owner's
  lists today, its folder's UIDVALIDITY is unchanged, and the owner has not
  flagged or answered it. At most `MAILCLEAN_MAX` a run; each move is in the
  moves log, the audit trail (`bridge.mail.move`) and the next rollup. A
  damaged seen or moves log moves nothing.
- **Separate lanes, separate switches.** The cleanup is its own lane, off
  until `mailclean` is in `FLEET_LANES`, so an owner can run the rollup for a
  week before letting anything move.
- **Not verified against a live Bridge in the repo's tests.** The SMTP and
  MOVE paths run against scripted servers with generated certificates.

## Proton Mail Bridge (the proton lane)

The proton lane reads a Proton Mail mailbox for the digest through Proton
Mail Bridge, which the operator installs and runs on the box as its own
service. Bridge holds the Proton session and decrypts the mail; the fleet
only reads what Bridge serves over IMAP.

- **Read-only by construction.** `internal/imapread` implements STARTTLS,
  LOGIN, EXAMINE, UID SEARCH, UID FETCH with BODY.PEEK, and LOGOUT, and
  nothing else: EXAMINE opens the folder read-only and BODY.PEEK leaves mail
  unread. A test fails if a command that stores flags, copies, moves,
  deletes or appends appears in the client (`imapread.go`). The one change
  the fleet can make to Proton mail, a move by the mailclean lane, is a
  separate type in `move.go` that the proton lane never opens (below).
- **Loopback and a pinned certificate.** The address must be a loopback IP
  literal; a name or another host is refused before a connection is made, so
  the Bridge password cannot be sent off the box by a mistyped setting or a
  DNS answer. Bridge's certificate is self-signed, so the chain check is
  replaced by an exact pin (`PROTON_BRIDGE_CERT`): any other certificate ends
  the connection before LOGIN. With STARTTLS, bytes sent before the handshake
  are refused (the STARTTLS injection pattern). TLS 1.2 is the floor.
- **Only the Proton lanes hold the login.** `PROTON_BRIDGE_USER` and
  `PROTON_BRIDGE_PASSWORD` are systemd credentials imported only by
  `cti-agent-proton.service`, the two personal mail lanes' units
  (`cti-agent-mailbrief`, `cti-agent-mailclean`) and the credential check. The password is
  Bridge's mailbox password, not the Proton account's: it opens only this
  Bridge, and only from the box. The digest never receives it; it reads the
  lane's 0600 state file, validated on write and read
  (`internal/protonintake`), and refuses one older than 26 hours.
- **Proton mail is untrusted mail.** It goes through every check Graph mail
  does. A sender is authenticated only by the Authentication-Results headers
  carrying Proton's authserv-id (`PROTON_AUTHSERV_ID`) above the Received
  header Proton adds on delivery; one the sender wrote is below it and is
  ignored. A Proton message is never internal mail, never the fleet's own,
  and never in the processed-message log, so it can never make the mailbox
  cleanup move anything.
- **Bounded.** Response lines are capped at 64 KiB, a message at 2 MiB, its
  kept text at 256 KiB, the run at 500 messages and ten minutes.
- **Not verified against a live Bridge in the repo's tests.** The tests run
  the client against a scripted server with a generated certificate. Where
  Proton puts its headers is from Proton's documented behaviour; the lane
  logs how many messages carried a verdict and warns when none did.

## Microsoft Graph permissions

Application permissions, each optional except the first. The first three are mail; the fourth is for two lanes only:

| Permission | Needed by | Notes |
|---|---|---|
| `Mail.Read` | reading the CTI mailbox | not needed if you grant `Mail.ReadWrite`, which supersedes it |
| `Mail.Send` | sending digests and alerts | required by `cti-mailer --check`; omit only if you want markdown reports and nothing else |
| `Mail.ReadWrite` | mailbox cleanup only | omit if you are not running that lane |
| `Sites.Selected` | the VM scan report's coverage check, and the assess lane | read access to the sites granted one by one: the lanes read ONE file (the network spreadsheet) and one folder (the assessor's decks). The grant itself covers the whole site, so grant a site that holds little else. Omit it and the coverage check reports that it did not run, and the assess lane fails. `Files.Read.All` or `Sites.Read.All` also work and are tenant-wide, so prefer the narrow one |

**Application permissions are tenant-wide by default.** `Mail.Send` means the
app can send as any mailbox in the tenant; `Mail.ReadWrite` means it can read
and move mail in any of them. Confine the app with an Exchange Application
Access Policy — or RBAC for Applications — **before** granting, not after.
The policy is scoped to the app, so it covers permissions added later.

**The VM scan coverage check reads one file and writes nothing.**
`graph.Client.DriveItemContent` downloads a single SharePoint file by its drive
and item ids, with a size cap, and reports a refusal as which permission to add.
Nothing in the fleet writes to SharePoint or to Qualys for this lane: the Asset
Group list is a read, and a Qualys account that cannot list groups only makes the
check say so. The spreadsheet is the network team's, so its cell text is treated
as untrusted data: it is HTML-escaped in the email, and in the CSV worksheet any
cell that starts with `=`, `+`, `-` or `@` is made inert so it cannot run as a
formula when the teams open it. The drive and item ids are tenant-specific and
live in `fleet.d/vmscan.env`, never in the repository.

**Nothing in this codebase can permanently delete mail.** `internal/graph`
implements move-to-folder and nothing else; Graph's `DELETE /messages/{id}`
and the purge endpoints are deliberately absent. "Delete" means Deleted Items,
which is recoverable, and emptying that folder stays a person's job.

`cti-mailer --check` decodes the token and reports which roles were actually
granted, including any that are consented but unused. Consent is the step
people skip, and an unused permission is standing risk with no benefit.

---

## Azure: the Defender for Cloud lane

**The lane reads Azure and writes nothing there.** `cti-defender` signs in
as its own Entra app registration, not the Graph app, with the Reader role
on the subscriptions (or their management group) and nothing more. Its
client ID and secret are `DEFENDER_CLIENT_ID` and `DEFENDER_CLIENT_SECRET`,
systemd credentials like every other secret, and only the Defender units
and the daily credential check (`cti-defender --check`) import them. `internal/azure` makes two kinds of request: the token, and
Resource Graph queries, which only read. Nothing in the codebase writes to
Azure. Each path's VM, port and package names come from Azure and are
escaped in the email like every other third-party string. The only writes are
Jira tickets, behind `JIRA_ALLOW_CREATE`.

**Security alerts are written in part by an attacker.** `run-defender --alerts`
reads alerts whose entities (addresses, accounts, process names) can carry an
attacker's text. All of it is escaped, addresses are defanged, and the portal
link is a link only when its host is `portal.azure.com`. Microsoft masks an
alert's sensitive details from this app, and the lane does not ask for more
access to see them. The fleet closes an alert's ticket only when a person has
resolved or dismissed every alert on it in Defender and the project is in
`JIRA_ALLOW_CLOSE`; an alert that stops being returned closes nothing.

---

## The assess lane: an outside deck and a model with no tools

`cti-assess` reads a compromise-assessment deck that an outside firm leaves on
SharePoint. The deck is confidential (it says where the organisation is weak)
and untrusted (its text is someone else's).

**Read-only.** It lists one folder and downloads one deck through the fleet's
Graph app, and reads counts from CrowdStrike with the same Read-only client as
triage. It writes nothing to either. A folder listing
follows a next link only to Graph itself.

**The deck stays on the box.** It and its parsed findings are kept in
`state/assess/` (mode 0600), and nothing deletes them yet. The email and the
attached brief (HTML and PDF) carry counts only: quoted names and domain names in a finding
are replaced. They go only to `ASSESS_TO` through its own allowlist, with no
fallback. The email links to the deck; SharePoint decides who can open it. The
link is used only when it is `https` on `sharepoint.com` and holds no markup.

**Tickets are for a wider audience, so they say less.** With `ASSESS_TICKETS=1`,
`cti-jira` files one ticket per action, without an approval step, only in a
project `JIRA_ALLOW_CREATE` holds. A ticket has the same counts and redacted
summaries as the email, the assessor's advice (redacted the same way) and the
link, and never the deck. All of it is escaped for Jira. The file that carries
the list to `cti-jira`, and the one that holds the deck's own words for the
email, are mode 0600 and are deleted when the run ends, however it ends.

**A `.pptx` is a zip, and is treated as hostile.** The parser reads slide XML
only, with a cap on the file, on each part and on the total unpacked, so a zip
bomb is refused. The text is capped too (a paragraph, a finding, the whole
deck), so a crafted deck cannot keep the lane busy; what is cut is reported
as unread. Nothing in the deck is opened, run or followed.

**Its text is only ever text.** It is escaped in the HTML. In the PDF, which
the lane writes itself (`internal/pdf`), it is hex strings in a compressed
stream, and the file has no links, scripts, forms or attachments.

**The model sees little and decides less.** It is off unless `ASSESS_MODEL` is
set. It has no tools and none of the lane's secrets. To choose the top list it
sees counts, severities and short summaries with recognized names replaced,
and the deck's text is marked as data. Recognized means quoted names, domain
names, email, IPv4 and IPv6 addresses, `DOMAIN\user`, and host- or
account-like tokens that hold a digit (`HQ-DC01`, `WEB01`). A plain name in
letters only, unquoted, is not recognized: it can still reach the model, the
email and the tickets. To read a slide the parser could not, it sees
that finding's own text as it is on the slide, names included. Code then
checks the answer:

- a pick that is not one of the candidates is dropped;
- a reason is removed when it cites no fact of its own, holds a number that is
  not in its facts, or says something is compromised or safe;
- compromised passwords and suspicious inbox rules are in the list whatever
  the model says;
- an item read from a slide is kept only when its text is on that slide.

So the worst a hostile line in the deck can do is cost a month its AI ranking,
or change which ten actions are listed and ticketed, in an email that also shows
the order by points.

---

## The send gate

`VM_ALLOW_TO` is an allowlist enforced in code, not a convention:

- It covers **To and Cc**. Exempting Cc would make the control trivially
  bypassable — a header name does not change who receives the findings.
- A recipient outside it refuses the send and names the address.
- A one-off requires an explicit `--approve`.
- There is no default recipient anywhere in the system.

**Per-lane lists fail closed.** The AppSec report is sent with
`cti-mailer --lane was`, which resolves `WAS_TO` against `WAS_ALLOW_TO` and
refuses if **either** is unset, naming the variable. It does not fall back to
`DIGEST_TO` or `VM_ALLOW_TO`, and `--approve` does not override an empty
list — approval is for a one-off recipient, not for a missing control. This is
stricter than the original digest path, deliberately: a report about our
application code going to the server-patching list is a disclosure, not a
misconfiguration.

A list may reference another by exact name (`WAS_ALLOW_TO=$VM_ALLOW_TO,x@y`),
so a shared core is written once. Unset references are errors, cycles are caught
with a depth limit, and wildcard references (`$*_ALLOW_TO`, `${*}`) are refused
by name rather than expanded to whatever happens to match.

`cti-mailer --to-dev` is a development preview: it sends only to
`FLEET_DEV_EMAIL` from root-owned `fleet.d/00-core.env`, pre-approved the way the
operator's address is, never Cc'd, subject prefixed `[DEV TEST]`, and it
refuses to combine with `--lane`, `--to` or `--to-operator`. It cannot widen
who receives a report; it can only narrow it to one person.

The runners' `--to-dev` (`run-digest`, `run-patchtuesday`, `run-appscan`,
`run-appowners`, `run-domains`, `run-vmscan`, `run-supplier`, `run-defender`,
`run-assess`) routes their send through that same path and otherwise runs as
a dry run - no Jira writes, no sent record, no baseline, no board line - so a
test cannot make the real send skip as "already sent". `cti-alert --to-dev`
mails `FLEET_DEV_EMAIL` instead of the operator and posts nothing to the board
the orchestrator reads. `run-mailbrief --to-dev` sends its rollup to
`FLEET_DEV_EMAIL` only, through Bridge's SMTP rather than the mailer, and
records nothing. Unset `FLEET_DEV_EMAIL` is refused before any work in
every case: there is no fallback to a real audience.

A dry run or test send of `run-digest`, `run-appscan`, `run-domains`,
`run-supplier`, `run-appowners`, `run-vmscan`, `run-mailbrief` or `run-patchtuesday` writes
nothing a real run reads. Its files go under
`$FLEET_HOME/dryrun/<lane>/`; the digest's ingest writes its own
processed-message log there (so a rehearsal never licenses mailbox cleanup to
archive mail) and `cti-enrich` runs with `--no-db` (so `memory.db`, and the next
digest's "new" flags, are untouched); the supplier rehearsal's request text is
removed when it ends. Each lane also takes a lock (`state/locks/<lane>.lock`,
`flock(2)`): a rehearsal refuses (exit 75) while any run of the lane is active,
and a real run waits up to `FLEET_LOCK_WAIT_SECONDS` (default 600), then fails
rather than run beside another real one, or goes ahead past a rehearsal.

### There are three outbound paths, and only two are gated

`cti-mailer` is the path for every digest and report, and it is gated as above.
No work lane sends mail through Graph directly; the runners invoke the mailer
rather than reimplementing it, and the orchestrator is not granted it.

The personal mail rollup is the second gated path. `cti-mailbrief` sends one
person's rollup through Proton Mail Bridge's SMTP on loopback
(`internal/smtpsend`), never through `cti-mailer`, and only to addresses on
`MAILBRIEF_ALLOW_TO` (or the operator), with no fallback. See "Personal
mail" above.

**`cti-alert` is the exception.** It calls Graph `sendMail` directly
(`cmd/cti-alert/main.go`), because the thing it reports on may be the mailer
itself — an alerter that depends on the component it alerts about is not an
alerter. It is **not** subject to `VM_ALLOW_TO`. Its recipient is
`FLEET_OPERATOR_EMAIL`, falling back to `DIGEST_TO`, and its body embeds up to
40 lines of `journalctl` output, which can contain host names, paths and
logged subjects.

Two consequences worth being deliberate about: set `FLEET_OPERATOR_EMAIL`, so
the fallback to the whole distribution list never happens; and treat alert
mail as carrying the same sensitivity as a report.

`run-appscan` is a caller too: when a scanner credential fails it runs
`cti-alert --kind HOLD` with the **application names** in `--reason`. Not the
credential record or vendor status - those stay in the `0600` file under
`state/` - but the names alone say which of our sites a scanner can no longer
log in to.

---

## Autonomy gates

The orchestrator runs unattended. Its standing instructions
(`fleet-kit/fleet/CLAUDE.md`) prohibit, among other things:

- sending mail to anyone outside the allowlist, or adding to it
- `--for-real` on mailbox cleanup — the timer does that, not the agent
- `cti-patchtuesday --mark-sent`, which asserts an email reached people and
  causes the daily digest to suppress a release's CVEs
- creating or modifying tickets, scanner configuration, scans or exceptions
- deleting anything outside the log and archive directories
- anything touching a production host

Auto-sending is limited to scheduled reports on an established schedule to an
allowlisted list. Everything else is proposed on the message board and waits.

**Closing is a separate gate.** `JIRA_ALLOW_CLOSE` (project keys, empty = never)
is independent of `JIRA_ALLOW_CREATE` and, with `--for-real`, lets the weekly
AppSec run close the open ticket of a web app deleted from the scanner. It is
the only place the fleet changes a ticket's status. Guards: only when the
scanner's complete web-app list was fetched that run; only open tickets with the
labels `cti-appscan` and `cti-appscan-<numeric id>` that also carry the fleet's
state property (labels alone can be added by anyone who may edit a ticket); the
list must agree with that run's scans and the tickets file be under 24 hours
old; at most 3 per run and never most of the open queue (more closes none); a transition that needs a field other than resolution or
comment is refused. `--appscan-close-test` closes only a `cti-agent-test` ticket.

**The Jira write gate covers every write.** `cti-jira` writes nothing without
`--for-real` and a project key in `JIRA_ALLOW_CREATE`: new tickets, comments,
CSV attachments, stored exposure properties and priority changes alike. A
priority change only ever raises one the fleet set itself (recorded in the
ticket's `cti-priority` property); it never lowers a priority or changes one a
person set. With the gate closed the
daily follow-up and the domains lane's lock-down ticket run read-only. The
lanes that do write - `run-digest` (one ticket per KEV, Sev5, CVSS 9.0+ or QDS 91+ CVE) and
`run-domains` (one DNS lock-down ticket per run, commented on only when the
list changes) - are timer-owned and not on the orchestrator's grant.

### What the orchestrator may run

The heartbeat runs `claude -p` unattended, with `--permission-mode default`,
`--disallowedTools "Edit,Write,NotebookEdit"` and an explicit `--allowedTools`
list: named fleet commands by absolute path, `fleet-journal` (a wrapper, not
`journalctl`; see below), `fleet-timers` (a wrapper, not `systemctl`; see
below), and nothing else. Every Bash call also passes a PreToolUse hook,
`checkin-bash-guard` (below). It keeps
Claude Code's read-only file tools, limited to `Read` grants on `reports/`,
`logs/` and `archive/` under `$FLEET_HOME`.

**The beat cannot edit files, and will not run code it could edit.** A beat
that read a hostile advisory and could edit files could rewrite `run-checkin`
or a granted binary, and every later run would execute the change with the
fleet's credentials. Nothing in `/checkin` writes a file - memory, tasks and
board posts all go through the granted commands - so there is no edit grant,
and `Edit`, `Write` and `NotebookEdit` are disallowed by name so a later
default change in Claude Code cannot give them back. Separately, on Linux
`run-checkin` exits 1 before it posts to the board or starts claude unless it,
its directory, `$FLEET_CODE`, `$FLEET_CODE/bin` and each granted binary are
root-owned, not group- or world-writable, and not writable by the account
running it. The unit's `OnFailure` alert tells the operator.
`install-fedora.sh` is the only installer, and it puts the code in
`/opt/cti-agent` as `root:root` `0755`.

**The beat's instructions and settings are root-owned too.** The code is not
the only thing a beat runs on: Claude Code also loads `CLAUDE.md`, skills,
`.claude/settings*.json` (allow rules and hooks, which are shell commands),
`.mcp.json` and `~/.claude.json` from its working directory and home. An
account that owns a directory can replace anything in it, root-owned files or
not, so the beat does not start in the service account's home. On Linux it
starts in `/opt/cti-agent/orchestrator`, a root-owned
directory holding only `CLAUDE.md` and `.claude/skills/<name>/SKILL.md`, and
runs with `--setting-sources project` (nothing from `~/.claude`),
`--strict-mcp-config` with no server given, and
`--settings /opt/cti-agent/checkin-settings.json`, a root-owned `0644` file
that leaves hooks on with exactly one configured (the Bash guard, below),
disables bypass-permissions mode and denies `Edit`, `Write`, `NotebookEdit`,
`WebFetch` and `WebSearch`. The integrity check covers every entry of
`$FLEET_CODE/bin`, the settings file and the orchestrator directory, and the
beat refuses to start if `CLAUDE.md`, the `checkin` skill, the settings file or
the guard is missing.

**A steering audit refuses the beat if something has been planted.** A beat
steered once must not be able to leave a file behind that steers every later
one. Before each beat `run-checkin` looks for files Claude Code would load that
this fleet never installs: in the orchestrator directory, `.claude/settings*.json`,
`.mcp.json`, `CLAUDE.local.md` and `.claude/commands|agents|hooks|rules`; in
the service account's home and config directory, `CLAUDE.md`, `skills`,
`commands`, `agents`, `hooks`, `rules`, `output-styles`, `settings.local.json`,
`~/CLAUDE.md`, `~/CLAUDE.local.md` and `~/.mcp.json`; and keys in
`~/.claude/settings.json` or `~/.claude.json` that set hooks, permissions, MCP
servers, env, helper commands or plugins (and, per project, `allowedTools` or
MCP servers). Any hit exits 1 with an ERROR on the board and names the file.
On macOS the audit is reported, not enforced. `run-checkin --audit` runs the
integrity and steering checks without starting a beat, and the installer runs
it as the service account. On an existing box the installer moves the old
`/var/lib/cti-agent/CLAUDE.md`, `.claude/skills` and any planted Claude Code
files into `/etc/cti-agent/quarantine/<timestamp>/` (root-only; nothing is
deleted) and prints a diff hint if the old `CLAUDE.md` had operator edits.

**The journal goes through `fleet-journal`, not `journalctl`.** `journalctl
--cursor-file=PATH` writes `PATH` as the service account, so a grant of
`journalctl:*` would let a steered beat overwrite `state/budget.json` (resetting the
quota that stops the fleet crowding out its owner) or `memory.db`; `--file`,
`--directory` and `--merge` widen what it can read. The grant is
`$FLEET_CODE/bin/fleet-journal:*`, a root-owned wrapper that accepts only
`-u|--unit cti-agent-*`, `--since`, `-n|--lines` and `--no-pager`, passes each
as `--opt=VALUE`, and exits 2 on anything else.

**Timers go through `fleet-timers`, not `systemctl`.** A grant of
`systemctl list-timers:*` cannot become `stop` or `disable`, but it accepts
every global option after the prefix: `--host=user@box` runs the query over ssh
to any machine as the service account, and `--machine` reaches containers.
The grant is `$FLEET_CODE/bin/fleet-timers:*`, a
root-owned wrapper that accepts only `--all` and `cti-agent-*` patterns, passes
the patterns after `--`, defaults to `cti-agent-*`, and exits 2 on anything
else. `cti-alert` closes the same hole from its side: `--unit=--host=...` would
be read by `systemctl` as an option, so it refuses any unit that does not
match `^cti-agent-[A-Za-z0-9@._-]+$` (exit 2) and calls `/usr/bin/systemctl`
and `/usr/bin/journalctl` by absolute path, with the unit after `--`.

**Shell syntax is refused on every beat command.** A prefix grant such as
`fleet-timers:*` names the command, not the shell around it. If it ever matched
`fleet-timers > state/budget.json`, every grant would be an arbitrary file write
as the service account, and `cmd $(other)` would run something never granted.
Whether Claude Code's own matcher refuses each of those is its business; the
fleet does not depend on it. `checkin-bash-guard` (Go, `cmd/checkin-bash-guard`) is a
PreToolUse hook on every tool in the root-owned settings file. It refuses any
tool outside the beat's fixed set (Bash, Read, Glob, Grep, Skill), and on Bash
it exits 2 on any
command containing `<`, `>`, `|`, `;`, `&`, a backtick, a newline or CR, and,
outside single quotes, `$` (any expansion), `*`, `?`, `[` or `~`, or starting
with a `NAME=value` prefix. It finds the single-quoted spans by reading quotes
the way bash does, so a `'` inside double quotes is not mistaken for one, and it
refuses a backslash outside single quotes and an unbalanced quote, either of
which moves where bash thinks a quote ends. It also exits 2 on any input it cannot read,
and on hook input over 1 MiB (PrimeSec 14508206): it fails closed. `$` is refused even as plain `$NAME`, because a variable in the
beat's environment (a model token, a path to its credentials) could then reach the
board or a `cti-alert` mail. Single-quoted text is literal, so `'cti-agent-*'`
is fine; the beat types absolute paths, never `$FLEET_CODE`. A hook that
cannot start, crashes or times out lets the call through unless its entry says
`"onFailure": "block"`, so the entry says it, with a 15-second timeout, and the
guard's own lock on its call counter gives up after 5 seconds and refuses.
`run-checkin` refuses to start on Linux if the guard file is missing, if the
settings do not parse to `disableAllHooks: false` with a PreToolUse command hook
on every tool (`"*"`) at `$FLEET_CODE/bin/checkin-bash-guard` that blocks on
failure and times out within a minute, if Claude Code is older than 2.1.295
(which honours `onFailure`), or if piping a redirect payload through the guard
does not exit 2. The beat is also started with `--tools` naming the same five
tools, so nothing else is in its session at all. A blocked call appears in the beat's log as a
`checkin-bash-guard:` line.

**The beat's arguments, reads and call counts are controlled too.**

- *Argument policy.* A grant such as `cti-alert:*` names a command, so
  any arguments would pass. `checkin-bash-guard` holds a static table of what
  each granted command may take: subcommands, flags, values and lengths (board
  message 400 characters, memory text 1500, alert reason 800, printable ASCII
  only; `cti-alert` only `--unit cti-agent-checkin.service --kind ESCALATION`
  and exactly one of `--for-real` or `--dry-run`). A command not in the table,
  an unknown flag or an out-of-rule value exits 2. Brace expansion,
  parentheses and an unquoted `#` outside quotes are refused as well (bash and
  the guard read them differently). A test fails when `run-checkin`'s grant and
  the table differ.
- *Sanitizing.* Inside a heartbeat only (`CHECKIN_BEAT_ID` set),
  `fleet-journal`, `fleet-board read` and `tail`, and all of `fleet-db` pipe
  their output through `cti-sanitize`; `cti-kev`, `cti-mailbox`,
  `cti-patchtuesday` and `cti-alert` clean their own with the same Go package,
  `internal/sanitize`. One implementation: control characters (not newline or
  tab), C1 controls, every Unicode format character (bidi, zero-width, tag
  characters), line and paragraph separators and the Hangul fillers are
  removed, lines over 1024
  characters are cut with a `[cut N chars]` marker and output over 64 KB is
  cut. Each changed line is logged to the journal as `cti-sanitize`, never to
  stderr, which goes back to the model. Only standard output is cleaned: error
  text on standard error is not (accepted, as the commands' own error messages
  already pass `safelog`). Outside a beat nothing changes. If the cleaner is
  missing the beat gets nothing.
- *Limits and anomaly notice.* Each beat has an id; the guard counts its
  Bash calls in `state/checkin-counts/<id>.json` (not readable by the beat) and
  refuses calls past `CHECKIN_MAX_BASH` (20), `CHECKIN_MAX_ALERTS` (2),
  `CHECKIN_MAX_BOARD_WRITES` (4), `CHECKIN_MAX_BOARD_ARCHIVES` (6, `fleet-board
  resolve` and `expire`) and `CHECKIN_MAX_DB_WRITES` (6), logging a trip
  as `checkin-bash-guard`. The id must be a plain file name (letters, digits,
  `.`, `_`, `-`), or the call is refused. The counter file is opened with
  `O_NOFOLLOW` and must be a regular file with one link, so a planted
  symlink, FIFO or hard link refuses the call (PrimeSec 14508207).
  After the beat `run-checkin` itself also checks the
  board's growth (`CHECKIN_MAX_BOARD_GROWTH`, 8 lines). Any trip posts a board
  line and a journal line; the second trip in a day emails the operator once
  (`cti-alert --kind HOLD`) and a third sends nothing more that day.

**Accepted gap.** The beat's Read grant on `reports/`, `logs/` and `archive/`
does not go through the wrappers, so what it reads from files is not cleaned.
This is accepted (decision of 2026-11-10): the beat has no write tools and no
mail address of its own, and every action it can take passes the argument
policy and the per-beat limits, so hostile text in a file can at most waste a
beat.

**The beat cannot empty the board or forge a line.** The grant is
`fleet-board say`, `read`, `tail`, `resolve` and `expire`. Not `prune`: it
takes a free regex, and `prune .` moves every line to the archive, the ERROR
lines `cti-alert` and the runners leave for the operator among them. And not
`post`: `post` names its own
sender, so a beat could sign a line as `@operator` (an answer the next beat acts
on) or `@systemd`. `say <to> <kind> <body>` posts with the sender fixed as
`@you`. The beat still keeps the board tidy each beat: `resolve <id>` archives
the `id=<id>` line and its `re:<id>` lines (whole words, so q17 does not take
q170), and `expire <days>` (2-365) archives older lines but keeps ERROR lines 7
days whatever is passed, and keeps lines with no timestamp. Free-pattern `prune`
is the operator's. `fleet-board` also validates its arguments (exit 2, nothing
written): the handles must be `@name` from `[A-Za-z0-9._-]` (at most 32) and the
kind upper-case letters and digits (at most 16), and `read` requires an `@name`
handle. Without that, a newline in a handle would write a second, forged board
line, such as an `ERROR` from `@systemd` or an answer from `@operator`, which
every reader trusts. Control characters are stripped from post bodies.

**The beat cannot record its own budget.** The grant is `cti-budget status`
only: a beat that could `record` its results could talk the quota brake out of
engaging, and `check` is `run-checkin`'s own gate.

**`cti-kev --enriched` opens only an enrich output.** The beat is granted
`cti-kev` with any arguments. If `--enriched PATH` opened any file the service
account can read, the settings files included, a parse error could quote the
start of the file back into the beat's context. So it accepts only a regular
file named `enriched-*.json`; symlinks are resolved first, and when `FLEET_HOME`
is set the file must sit directly in `$FLEET_HOME/state`.

**Named per subcommand, not per binary.** A prohibition that lives only in the
prompt, on a capability the grant includes, is not a control. So the grant
names `fleet-db`'s read and memory subcommands only: not `fleet-db sent`, which
records a digest as delivered so `run-digest` skips the real one, and not
`fleet-db finding`, which rewrites the findings the digest reports. The beat
has no `cti-patchtuesday` grant at all (Secrets, above). The binary still
refuses `--mark-sent` (which makes the daily digest drop a whole Patch Tuesday
release's CVEs), `--url-msrc` (other than `none`), `--url-bleeping`,
`--url-qualys` and `--drop-dir` together with `--dry-run` (exit 2), so a
dry-run grant could never mark a release sent, make outbound GETs to any host
or read any folder; the operator uses them without `--dry-run`.
`tests/test_lanes.py` fails if a forbidden command becomes grantable, or if
the instructions tell the agent to run something that is not.

**The settings files are outside the agent's reach.** The service account must
be able to read `/etc/cti-agent/fleet.d/`, so the operating system will not
stop the agent's file tools opening it. The prompt says never to, because
anything the model reads is sent with its context, and deny rules enforce it:
the beat is started with `Read(...)` deny rules on its credentials folder
and `/run/credentials`, `/proc`, the state folder and the settings folder (the
fixed two are also in the settings file), and a Read deny rule covers Glob and
Grep. The files hold no secret (those are systemd credentials), so what they
would expose is recipients, paths and switches. The guard remains the control
for Bash, which it allows only the fleet's own commands.

**The list is a command-line flag in `run-checkin`, not a settings file.**
A permissions file the agent's account owns is a permissions file the agent
can edit; the settings file the beat does load is root-owned and only
narrows (one guard hook, deny rules). `run-checkin` is root-owned `0755` under `$CODE_DIR`
and the service account cannot modify it, which makes it the one place the list
cannot be widened by the thing it constrains. The startup integrity check
described above is what keeps that true: a box where it stops being true does
not run a beat.

**Every grant is declared by a lane.** The grant is written by hand in
`run-checkin`, line by line with its reasons. Each lane's manifest
(`fleet-kit/lanes/<lane>.toml`) also names, in `beat_grants`, what that lane
adds to it: today the check-in lane declares the fleet-wide tools, and no
other lane adds anything.
`scripts/lanes --check` runs `run-checkin`'s grant code with the box's paths
and compares the result with every lane's `beat_grants`, both ways. A grant
no lane declares fails; a declared grant that isn't given fails; widening one
(`--check` to `--check:*`) shows as one of each. `task ship` runs this as
`lane:check`, so a new or widened grant cannot ship without a lane signing
for it in a reviewed file. Each granted command also needs its row in
the bash guard's policy table, and `test_lanes.py` checks that
([docs/lane-manifest.md](docs/lane-manifest.md)).

Deliberately absent from the grant:

- **`cti-mailer`.** The orchestrator cannot address mail. It
  reads attacker-supplied threat intel, so an injection reaching it
  would have the fleet's whole recipient allowlist behind it.

  `cti-alert` **is** granted, as the single escalation channel, and it is safe
  to grant for a structural reason rather than a hopeful one: it has **no
  `--to` flag**. The recipient is `FLEET_OPERATOR_EMAIL` read from the
  environment, so neither the agent nor anything it reads can redirect the
  message, and the caller-supplied `--reason` is HTML-escaped before it becomes
  mail. The worst an injected advisory achieves is one message to an address
  the operator already configured, sent from the fleet's own mailbox.

  This is why the earlier note that `cti-alert` bypasses `VM_ALLOW_TO`
  matters less than it reads: the allowlist exists to stop the fleet mailing an
  address nobody approved, and `cti-alert` cannot be pointed at an address at
  all. It remains worth closing, because a future `--to` would silently turn a
  safe grant into an unsafe one.
- **`cti-mailbox`, in any mode.** It moves mail, and even its `--dry-run`
  preview reads the mailbox with Graph's secrets, so neither is granted; the
  operator runs the preview by hand when a beat asks. A test (`test_lanes.py`)
  fails if the bare command or `--for-real` is ever granted. Moving mail is a
  scheduled decision, not a beat-time one.
- **Any lane's `--check`.** The credential checks run in
  `cti-agent-credcheck.service`, and the beat reads their report.
- **`run-domains` and `cti-domains`.** Not granted. The first sends to the
  security team; the second probes every domain we own and advances last
  week's baseline, so an extra run would swallow a week's changes. The
  orchestrator reads `fleet-journal -u cti-agent-domains.service`.
- **`run-appscan` and `cti-appscan`.** The first sends the AppSec report to
  another team; the second reads the mailbox and the Qualys WAS API. Neither is
  a beat-time decision. The orchestrator learns what the last run found from
  `fleet-journal -u cti-agent-appscan.service`, which it is granted.
- **A general shell.** There is no `Bash(*)` entry.

`cti-budget` rations this fleet's share of a subscription; it cannot see
account-level exhaustion, so an empty balance is detected from the CLI's own
output and classified as `exhausted` — held and escalated, never reported as a
lane failure. The distinction is operational, not cosmetic: a FAILED alert for
an empty balance invites someone to disable the heartbeat timer, and a
disabled timer raises no alarms at all.

Only beats that reached the model count against those ceilings. A beat that
errored before calling it is recorded but not charged, so a failing lane
cannot ration the fleet into a hold and present a code fault as a budget
decision. `cti-budget status` prints both counts for that reason.

`cti-podprobe` reads one archived window of the Proofpoint on Demand Log API
and nothing else: no writes to the service, no mail, no tickets. The token
comes only from its systemd credential or the environment, never a flag (shell history,
process list). It never logs or stores a message, address or subject; it keeps
aggregates only, with every key capped in length and in count, and a byte cap
on the read. The service allows one session per token, so the fleet's token
is its own.

`cti-falcon` holds a CrowdStrike Falcon API client that is created with Read
scopes only (Hosts, Assets, IOC Management, Alerts, and for the assess lane
Cloud Security API Detections, SaaS Security and Vulnerabilities), and its code has GET for
queries and no other request method. The secret comes only from the
environment or its systemd credential, never a flag. Before any request, `FALCON_BASE_URL`
must be exactly one of the published CrowdStrike API hosts over https, with no
port, path or credentials, and the client follows no redirect. So neither a
typo nor a 3xx can send the client secret or the bearer token anywhere else.
Errors carry the API's own error text, sanitised and shortened, never a
response body, which on a token call could echo the request. `--check` prints
counts at most and revokes its token on exit. Advisory triage calls this from
deterministic Go only (`cti-triage`). No model is ever given the token.

**PDFs on advisory mail** (`cmd/cti-agent/attachments.go`,
`internal/pdftext`). The digest's ingest opens a PDF only when the message is
from a `TRIAGE_SENDERS` sender the receiving server authenticated, and never
for the scanner's mail. Nobody else's attachments are listed or fetched,
because the same mailbox gets tax forms, bank details and invoices. The reader
is our own, in Go with the standard library: it takes text out and does nothing
else, so no script runs, no link is followed, no embedded file or font program
is opened. It refuses encrypted files, and bounds the file (10 MB), what it
unpacks to (64 MB), objects, nesting, pages and text (128 KB), so a small file
can't become a large one. It's fuzzed, and a parser bug costs that one
attachment, not the digest. Invisible and direction-changing characters are
dropped. The text then goes the way of the mail's own: inside the untrusted
fences, to a model with no tools, with every claim checked. A PDF can still
hold text a person wouldn't see, as an email can; what it can gain is a wrong
line in the brief.

`cti-falcon --recheck` is the indicator re-check: every 4 hours
`run-iocrecheck` looks the indicators of the last `TRIAGE_RECHECK_DAYS` days
of triage reports (default 30) up in Falcon again, with the same read-only
client, at most 500 lookups a run. A new sighting goes to the operator
through `cti-alert`, each indicator defanged (new means on no host before;
a larger count is only listed, so mail naming busy domains cannot raise an
alert every run), and is recorded as reported only
when that email was sent; otherwise the run fails and the next one reports it
again. Private addresses and very busy sites are listed and not alerted, so
mail that names them cannot bury a real one. The words an advisory uses for an
indicator are shown to people, cut to 200 characters and defanged, and are
never given to the judge. A known-positive lookup (`TRIAGE_CANARY`) runs
first: nobody seen means the lookups are blind, and the run fails. Its unit
holds the Falcon and
Graph credentials, never the model's, and it calls no model.

Model usage is rationed by `cti-budget` — window and daily ceilings with
exponential backoff — so an agent loop cannot consume a shared subscription.

---

## The org pack: notes the beat reads

What one organization adds to the fleet's prompts lives in its org pack
([docs/org-pack.md](docs/org-pack.md)): notes appended to the orchestrator's
`CLAUDE.md` and to the supplier, triage-reader and triage-judge prompts, and
extra skills for the orchestrator. The installer composes them on every
install and update.

**The pack steers the beat**, the process that reads untrusted mail. Text in
the pack is instructions to a model with tools. So it is held to the rules
the installed prompts are, and a pack that could be rewritten by the service
account would undo the steering audit and the root-owned orchestrator
directory described under Autonomy gates.

**`fleet-kit/bin/org-pack check` refuses the install**, before anything is
installed, if the pack:

- **isn't root-owned, or is group- or world-writable** (any file or folder).
  Otherwise the service account, or anyone in its group, could rewrite what
  the beat is told. The installer checks with `--root-owned`.
- **holds a symlink.** A link could point the installer at a file outside the
  pack.
- **holds a file larger than 64 KB.**
- **holds a file the layout doesn't name**, or notes for an agent that isn't
  a core agent. A misspelt name is refused by name rather than silently
  ignored.
- **reuses a core skill's name.** A pack adds skills; it cannot replace
  `/checkin` or any other core skill.

**Additive only, and the core text wins.** Each file is appended after the
core text under `## Organization notes`, with a line saying the notes add to
the instructions above and never override them: where the two disagree, the
core text wins. A pack cannot remove a hard rule, widen the grant or change
the bash guard. Those are code, not prose, so a pack that tries only produces
a beat that is told something the guard still refuses. A skill dropped from
the pack is removed from the box on the next install, so a stale skill can't
linger.

**One pack, in one place.** A fork commits the pack as `org/` at the top of
its repository; a box installed from an upstream clone keeps it in
`/etc/cti-agent/org/`. Both at once is refused, because there would be two
answers to which notes apply. Upstream never ships an `org/` folder.

**What this does not protect against.** Whoever writes the pack is trusted:
an operator or fork owner who puts bad instructions in it gets a beat that
follows them, within the grant. See "One fleet per organization" above.

---

## Mailbox modification

`cti-mailbox` is the only component that modifies the mailbox, and it runs on
a timer with nobody watching. Four properties follow:

1. **It has to be told how to run.** `--for-real` moves mail, `--dry-run` moves
   nothing, and with neither it prints usage and exits 2: there is no default.
   The unit passes `--for-real` explicitly, so a unit that loses its flag fails
   loudly (and `cti-alert` tells the operator) instead of quietly doing
   nothing, and a command typed from habit cannot do the opposite of what was
   meant. The same rule holds for every fleet command that changes something.
2. **It cannot permanently delete.** See the Graph section above.
3. **It acts only on messages a completed run recorded as processed.** No
   record, no move — that log is its entire authority.
4. **Only these kinds of message move**: mail a lane recorded that it dealt
   with (an advisory the digest took a CVE from, a Qualys notice a scan report
   used and its companion notices, a supplier request the supplier lane judged),
   unless a person flagged it; a message whose own headers or subject declare it
   an automatic reply; a quarantine digest, unless it lists held mail the fleet
   reads or cannot be read; and the fleet's own report carrying a correctly
   **signed** `X-CTI-Agent-Sent` header. Everything else is left where a human
   can see it (`internal/mailbox/plan.go` has the rules, in order).

Rule 4 is a security property, not tidiness. The mailbox is a shared reporting
address: it receives phishing reports from colleagues, alerts, and ordinary
mail. "The agent read it looking for CVEs and found none" is not "this has
been dealt with," and filing a colleague's phishing report before anyone
triaged it is the most damaging thing this lane could plausibly do.

Auto-reply detection is **headers, or a subject prefix** (the
operator's call: they should always go). A subject is trivially forged, so the
cost is bounded on purpose: the prefix must start the subject, the move is to
Deleted Items (recoverable), every move is logged with its reason, and a
subject-only match the digest took a CVE from is archived rather than deleted.
The markers are believed only from a sender the
receiving server authenticated (or internal mail): an unauthenticated message
that carries one is left for a person, and the digest counts a message as CVE
mail it owns (so the cleanup may archive it) only when it came from a trusted
feed, a colleague or an authenticated sender.

**Outside mail can't use up the digest's lookup budget.** The digest looks
up at most 1,500 CVEs a run, in this order: trusted feeds and colleagues'
asks; CVEs named by mail from an authenticated sender, those on CISA KEV
first; then the rest, those on CISA KEV first; newest year first in each
group. KEV never lifts a CVE above another kind of sender: the list is public,
so anyone can name every ID on it. Before, the rest went oldest year
first, so a few messages of old CVE IDs from anyone used the budget and
current CVEs from vendor mail were reported "not looked up" (Prime threat
15934914).

**The self-sent header is signed.** If the header's mere presence marked a
message as the fleet's own, anyone able to mail the inbox could get a message
skipped by the digest and filed away by cti-mailbox by adding one header. So
its value carries an
HMAC-SHA256 keyed from a key derived from `CLIENT_SECRET`; an unsigned or
forged header is ignored. cti-mailbox archives only verified mail - the
sender address alone is not enough. The digest also skips mail
from its own mailbox, which keeps our reports out of its input. Not stopped:
a recipient of a report copying its header onto a message of their own; every
recipient is allowlisted and internal, and could archive the mail by hand
anyway.

---

## Supply chain

**`go.mod` has no dependencies.** The Go binaries are standard library only.
No lane is Python any more; the Python tools that remain (`fleet-db`,
`fleet-config`, `fleet-owners`, the root tools) are standard library only — no `pip install`, no
`requirements.txt`, no virtualenv on the deployment host.

That is a deliberate security position, not minimalism for its own sake: no
transitive dependency tree to audit, no dependency-confusion surface, no
package-repository compromise in the build path, and nothing to update when a
popular library has an advisory.

**The SBOM proves it instead of promising it.** `task sbom` (run by `task ship`
and `task check`) writes a CycloneDX 1.5 SBOM to `dist/sbom/` and, before it
does, checks the rule (`scripts/sbom.py`): it asks the go tool what `go.mod`
requires (and refuses a `go.work` or a `vendor/` directory), and it reads every
Python file under `fleet-kit` and `scripts`, recursively, plus the Python written
inside shell scripts (`python3 - <<EOF` heredocs and `python3 -c`), for any
import that is not the standard library or a module in the same directory. A
dynamic import (`__import__`, `import_module`) cannot be checked and is refused.
The SBOM lists each Go command as an application, the lanes as one, the Go
standard library at the toolchain's version, the host's `python3` and `bash` as
platform, and the Claude Code CLI as the third-party application the heartbeat,
the supplier judge, advisory triage and the personal mail rollup run (installed by the operator, version
unknown to the build). If the rule is broken the ship fails: a dependency added
by accident turns the next ship red. The file is a build artifact (`dist/` is not
committed) and is the same for a commit apart from its timestamp; a dirty tree
adds a hash of its changes to the serial number. It is made on the maintainer's
machine, so its Go version is that machine's, and the binaries the installer
builds on the host use the host's Go: it describes what the code is made of, and
it is attached to each GitHub Release (see below) and is not written on the
host.

**The SBOM is attached to every release.** The Release workflow
(`.github/workflows/release.yml`) clones the tag's tree, runs `scripts/sbom.py`
on it with a scrubbed environment (the workflow's token is not visible to it),
and uploads `cti-agent-<version>.cdx.json` as the release's asset. A tag that
breaks the no-dependency rule fails the run and gets no Release. A manual run
adds the SBOM to a Release that has none, and changes nothing else about it.
Before a new Release is made, the tag's tree is built, vetted and tested
(`go build`, `go vet`, `go test`, the Python suite) offline, so a tag on a red
tree gets none. For a Release that exists, the SBOM made from the tag now must
have the serial number of the one attached (it is derived from the version and
the commit), or the tag was moved and the run fails. The
company copy of the release is made by the company repository's own sync
workflow, which does not carry assets unless it is changed to.

The cost is more code written here. The benefit is that `govulncheck` has a
small and comprehensible surface — which matters, because this system parses
untrusted HTML and XML from the public internet through `encoding/xml` and
`net/http`. An advisory in either is a live finding for this repository.

### Why two languages, and why that is the security decision

**Go is the default. Python is used for exactly one reason: it has a SQL
driver in its standard library and Go does not.**

`memory.db` is SQLite. It holds the findings table with `first_seen` (which is
what makes "new since last run" a fact rather than a guess), the digests table
(which is what stops a duplicate send), and the scout backlog. One
component opens it: `fleet-db`. `cti-enrich` reads and writes the findings
through it (`findings`, `finding upsert`) and `cti-scout` the scout backlog
(`scout known`, `scout record`), so neither holds SQL.

Go's standard library has `database/sql` but **no driver**. Writing those
three in Go would mean adding one of:

| Option | What it costs |
|---|---|
| `mattn/go-sqlite3` | cgo — a C toolchain becomes a build requirement on the deployment host |
| `modernc.org/sqlite` | pure Go, but roughly a million lines of machine-translated C to audit and update |
| Replace SQLite with flat files | losing queryable history, and a data migration on a live system |

Each of those trades away the property this section is about. A single-language
codebase would be tidier; it would also mean `go.mod` is no longer empty, and
"no transitive dependency tree to audit" would stop being true — for the sake
of consistency rather than for any security benefit.

So the rule going forward is: **anything that needs SQLite is Python;
everything else is Go**, because Go is the language the gates cover.

The code now matches that rule. Where each component stands:

| Component | SQLite? | Language | Matches the rule |
|---|---|---|---|
| `cti-enrich` | no (through `fleet-db`) | Go | yes |
| `cti-scout` | no (through `fleet-db`) | Go | yes |
| `fleet-db` | yes | Python | yes |
| `fleet-owners` | yes | Python | yes — and it puts Python on the owner lane's recipient data, see below |
| `cti-brief` | no | Go | yes |
| `cti-mailer` | no | Go | yes |
| the other Go commands (26 more) | no | Go | yes |

**`fleet-owners` and the recipient list.** The application owners and the
domains they may be at decide who outside the company receives a report of
our unfixed vulnerabilities, so they sit behind two controls. `owners.db` is
root:root 0600 and `fleet-owners` runs as root, so the service account, which
runs an agent that reads untrusted mail, cannot change them; it reads the
root-owned `owners.json` snapshot. And the gate itself stays in Go:
`cti-mailer --lane owner` applies the same entry rules to the snapshot as to
`app-owners.txt` (`appscan.Owners.add`), checks every address against the
allowed domains, and stops rather than fall back to the file when the snapshot
is unreadable, missing beside `owners.db`, or not root's alone (owner uid 0,
no group or other write, in a directory with the same rule). Both paths are
fixed in code, not settings, so no environment variable can point the lane
elsewhere once the database exists. What is in Python is the editing tool,
with no gate of its own to get wrong; because it runs as root, the wrapper
leaves the service account's state directory first, and `import` and
`backup` take only absolute paths in root-controlled directories, opened
without following links.

Before the move to `owners.db`, the owner lane reads `app-owners.txt` and
`OWNER_ALLOW_DOMAINS` as it always has, and a process running as the service
account can override both through its environment. That is the existing
position of every setting in the `fleet.d` files, not something this adds; the move to
`owners.db` is what closes it for the recipient list. A shared fixture (`fleet-kit/tests/testdata/app-owners-sample.txt` and
`internal/appscan/testdata/owners-snapshot.json`) is read by both languages'
tests, so they cannot drift apart on the format.

The mailer and the digest's email layout are Go (`cmd/cti-mailer`,
`cmd/cti-brief`), because the mailer is the single outbound channel and holds
the recipient gate. The recipient policy lives in `internal/mailer` as pure
functions, so the allowlist is tested against a table of cases rather than by
sending mail. See [The mailer](docs/guides/operations.md#11b-the-mailer).

Shell is the third language, for the runners and installers only. It
orchestrates; it does not parse untrusted input or hold credentials beyond
reading its unit's credential files.

---

## Host hardening

The Fedora units are not just `ExecStart` lines. Each service runs with
`ProtectSystem=strict`, an empty `CapabilityBoundingSet`,
`SystemCallFilter=@system-service`, `RestrictAddressFamilies` limited to what
the lane needs, `NoNewPrivileges`, `PrivateTmp` and a `StateDirectory` with
mode `0750`, under a dedicated service account that owns nothing else.

SELinux is left enforcing. The installer relabels `/etc/cti-agent`,
`/opt/cti-agent` and `/var/lib/cti-agent` on every run and fails verification
if a `fleet.d` file does not match policy, because a config file staged in a home
directory and moved into `/etc` keeps its original label — which presents as
every timer failing while manual runs work, with an empty journal.

Every unit sets `UMask=0077`, so a program that writes with a bare `open()` and
no `chmod` cannot leave a group-readable file
behind.

---

## Where it is installed, and undoing an update

**A fork can move the install, and the root installer still runs no fork
code to find out where.** By default the fleet uses `/opt/cti-agent`,
`/etc/cti-agent`, `/var/lib/cti-agent`, `/var/log/cti-agent` and the
`ctiagent` account. A fork that needs other paths commits a `layout.env`
([docs/layout.md](docs/layout.md)). The installer and the updater run as
root and the file sits in a checkout, so `fleet-kit/layout.sh` **reads it,
never sources it**: only `KEY=value` lines with known keys. Any of these
stops the install before anything changes:

- an unknown key, or a line that isn't `KEY=value`
- a path that isn't absolute and plain (letters, digits, `. _ - /`), holds
  `..`, or is `/`
- one directory inside another, or a new path that holds a default path
- a path under `/home`, `/root`, `/tmp`, `/var/tmp`, `/run`, `/proc`, `/sys`,
  `/dev` or `/boot`, which the units' `ProtectHome=yes` and `PrivateTmp` hide
  or which are not the fleet's to use
- an account name that isn't lower case
- a repository that isn't an `https://`, `ssh://` or `git@` URL

The units keep their hardening when moved: `StateDirectory=` and
`LogsDirectory=` become `ReadWritePaths=` for the layout's directories, so
`ProtectSystem=strict` still makes everything else read-only. The Go binaries
get the paths stamped at build time (`internal/layout`), and a test fails if
any other Go file names one of them. Unset, every path is what it was.

**A fork's box builds the fork.** The installer takes the Go source from the
kit's own `origin`, or `LAYOUT_REPO`, never a hard-coded upstream URL, so a
fork's box does not build upstream's code next to the fork's runners. The
kit's path is written into root-owned scripts, so the installer refuses a
kit at a path with anything but letters, digits and `. _ - / + @`, and the
updater line is quoted with `printf %q` as well (PrimeSec 14508221).

**The updater runs only a kit root alone can change.** Before it runs
anything, `cti-agent-update` checks that every file and folder in the kit,
and every folder above it, is root's and writable by no one else (a sticky
folder such as `/tmp` aside), and refuses otherwise. A user who could write
to the checkout could otherwise replace `update-fedora.sh` and have the next
update run it as root (PrimeSec 15934896). It checks on every run, because
ownership can change after the install. It refuses a kit with any symbolic
link in it: the kit has none of its own, and a link's owner says nothing about
where it leads. It then runs the updater by the resolved path it checked, not
the path written at install time, which could be pointed elsewhere between
the check and the run.

**A purge says when the account is still there.** `install-fedora.sh --purge`
used to swallow a failed `userdel` (for instance while the account still ran
a process) and report the account removed while it, and its access, stayed.
It now prints the error and how to finish (`pkill -u`, then `userdel`), and
exits 1 (Prime guardrail 15202779).

**An update can be undone.** `cti-agent-update --for-real` snapshots what the
installer replaces before it runs: the kit's and the Go source's commits,
the code and config directories, the fleet's systemd units and a copy of
`memory.db`. Snapshots go in `/var/lib/cti-agent-update/`, root only, the
last three kept, and follow the layout. If the installer fails, the updater
puts the snapshot back whole and exits with the installer's status, so a
half-applied update does not keep running. `cti-agent-update --rollback
--dry-run|--for-real` puts back the latest snapshot by hand (not
`memory.db`, which the lanes have written since), and refuses while a lane
is running. A restore refuses to write into a directory that is a symbolic
link, and `CTI_UPDATE_ROOT` (a test hook) is refused when run as root, so a
planted link can't point root's restore elsewhere (PrimeSec 14508222). `cti-agent-doctor`, read-only, runs at the end of every update
and reports the version, the config check, failed units, timers, the
credential report, the org pack and `run-checkin --audit`.

---

## Build and release gates

`task ship` is the only thing that pushes, and it stops at the first failure:

```
fmt:check → build → test → lint → scan → gosec → govulncheck → secrets → lint:py → bandit → lint:shell → sbom → lane:check → release:check → push
```

It exists because a push once outran a red test when the two were separate
commands. `lane:check` fails when a generated unit is stale or the beat's
grant differs from what the lanes declare (Autonomy gates, above).
`release:check` fails when the latest tag's own commit has no CHANGELOG
section for it, or the cheat sheet names another release. The push is
`git push`: it pushes `main`, never tags. A tag is pushed by hand, so the
Release workflow gates it on its own: it builds and tests the tag's tree before
making a Release, and fails a run for a Release whose tag has moved (above).

**A pushed tag never moves.** Every box's `cti-agent-update` pulls tags, and
a tag that moved under it stops that box's update. A moved tag is also how a
release would silently change after people checked it. So a tag found wrong
after it is pushed is never moved or deleted: the fix is the next version (a
new release candidate), with its own CHANGELOG heading, and the old tag and
its release stay as they are. GitHub can enforce this with a tag ruleset
that refuses updating or deleting any tag, created once by the repository's
owner (a fork's owner does the same for the fork). The command, and how to
pause it for a history rewrite, are in [RUNBOOK.md §11i](docs/guides/development.md#11i-cutting-a-release).
When a tag did move upstream, the updater prints the two `git tag -d` commands
for that box and runs neither.

![From the laptop to production: task ship gates every push, the Fedora installer is idempotent, and a sync workflow copies each release tag to the company GitHub, where PrimeSec AI scans it.](docs/cti-agent-flow.svg)

*Left to right: the gate on the dev machine, the install on the server, and the
release path to the company repo, where the code is scanned again.*

**Static analysis policy.** There is no blanket exclusion list. A finding is
either fixed or annotated at the line with the reason it is intentional
(`#nosec RULE -- reason`, `//nolint:linter // reason`). A suppression whose
justification lives in a config file is one nobody re-examines.

`scripts/nosec-audit.py` reports `#nosec` annotations that suppress nothing —
a suppression that has outlived its finding is a comment claiming a review
that no longer happens.

Linter output limits are set to report everything. The defaults truncate, and
a run once reported three occurrences of an issue that had twenty-six.

---

## Output handling

- **HTML escaping** on every third-party string that reaches an email —
  advisory text, product names, subject lines, org names.
- **URL scheme allowlist** on the one link that is operator-configurable: an
  attribution URL that is `javascript:` or `data:` is dropped. Every other
  rendered link is built from a constant `https://` prefix or a regex that
  pins the scheme — safe by construction rather than checked at render, which
  is worth knowing before someone adds a link from a parsed source.
- **The AppSec report has one clickable link, and it is checked at render.**
  Every URL that arrived in scanner mail - the report link, the vulnerable
  paths - is printed as plain text, because the mail came to a published
  address and a forged notification is cheap. The exception is a link the lane
  **builds** from the scanner's authenticated API record into its own UI
  (`ScanResult.PortalURL`). The renderer re-checks that one - `https`, no
  userinfo, and an exact host match against hosts registered for that scan's
  own provider - and a URL that fails is not printed at all. Nothing registered
  means nothing is clickable. Links from mail are additionally unwrapped from
  Proofpoint and pinned to an allowlist of specific Qualys pods, not
  `*.qualys.com`.
- **Which Qualys hosts are trusted comes from configuration, never from
  mail.** The allowlist was the four US pods, so on any other Qualys
  platform every report link was refused. `cti-appscan`, `cti-appreport` and
  `cti-vmscan` now also accept the UI host of the pod named in
  `QUALYS_BASE_URL` (an `https://qualysapi.X` base gives `qualysguard.X`),
  plus any hosts in `QUALYS_PORTAL_HOSTS`. Each must be a plain lower-case
  host name of at least three labels: a wildcard, port, path or scheme stops
  the run before any link is checked. The US pods stay accepted. Whoever
  sets `QUALYS_BASE_URL` already decides where the Qualys credentials go, so
  trusting that pod's UI host adds no one new to trust.
- **The CVE ticket's host CSV is made inert.** Its cells are the scanner's
  text (`hostname,cve,qid,qid_title,missing_kb,evidence`), so each is one
  line, and a cell that starts like a formula (`=`, `+`, `-`, `@`) is
  prefixed with `'` so a spreadsheet shows it rather than running it
  (`internal/jira/policy.go`).
- **Log injection (CWE-117)**: log calls in the ingest lane that carry outside
  text pass through a sanitiser that replaces control characters, so a newline
  in a path or a parse error cannot forge a journal record. A forged record in
  the journal an operator reads to diagnose a failure is worth more to an
  attacker than it looks. One gap remains, listed under known gaps: the final
  `fmt.Printf` lines in the ingest lane. (`cti-mailbox`'s subject lines go through
  `internal/safelog`.)
- **Subject lines**: the Patch Tuesday subject is ASCII by construction and
  tested for it, so no gateway or inbox rule can be broken by a character in
  it. The daily digest subject, built in `cti-brief`, is **not** — it can
  contain an em dash. That is the subject most likely to have a rule keyed on
  it, so it is a gap rather than a nuance.

---

## Validating what is written

The fleet's state is small and written only by its own commands, so the risk
is not an attacker at the keyboard. It is a bug, a damaged file, or a hostile
value that arrives from outside (a message id, a subject, an argument from a
script or the heartbeat) and steers a later run: a budget ledger with a
cooldown in the year 9999 stops the heartbeat for good; a processed log with an
entry dated next year is never pruned, so mail stays eligible to move on a
record that never expires.

- **State files (Go).** The budget ledger, the processed-message log and the
  owners lane's delivered log are read and written through
  `internal/statefile`: validate, refuse an oversized value, write a temp file
  at 0600 in the same directory, flush it, and rename it over the target, so a
  reader sees the old file or the new one. Each file has a `Validate` that says
  what it could hold, and what it checks differs by file:
  - the **budget ledger**: a known outcome on every beat, no beat more than an
    hour ahead of the clock, notes under 500 bytes, at most 5,000 beats, a
    cooldown or alert marker no further ahead than the longest backoff;
  - the **processed-message log**: a message id on every entry (not repeated, not
    over 2 KB), no read time more than a day ahead, subjects and refs clipped,
    at most 50,000 entries;
  - the **delivered log**: a key, a ref and a status (`sent` or `held: <why>`)
    on every entry, no control characters, no delivery time more than a day
    ahead.
  **Writing** refuses what fails (and a save first brings the ledger within
  bounds, so the beat just recorded is never lost to a refused write). **Reading**
  does not reject a file that parses: it REPAIRS it, entry by entry, and says
  what it did on stderr (the journal). A clock that stepped back, or an older
  version's longer subject, must not stop every lane until somebody deletes a
  file by hand. The repair errs toward safe: a future-dated beat counts as now
  against the ceilings, an unknown outcome counts as an error, a cooldown is
  pulled in to the longest backoff and never cleared, a delivery that is not valid
  is dropped (that application is simply reported again), a future read time is
  pulled back to now so it expires normally. Only a file that does not parse
  fails closed: the processed log stops the cleanup lane loudly, and the ledger
  starts fresh with a warning (an outage over a counter is worse).
- **The database (`fleet-db`).** Every command that writes checks its
  arguments first and refuses with exit 2 before it writes any row: row numbers,
  real dates, bounded counts, names that are plain names, and text with no
  control characters within the size each field stores. The names, counts and
  lengths are the ones `checkin-bash-guard` puts on the heartbeat, and a test
  fails if they drift. The guard is stricter on one thing: it allows printable
  ASCII only, where `fleet-db` accepts any text without control characters, so a
  lane or an operator can store a non-English supplier name. The nightly
  `finding upsert` is a batch: a row that fails (a bad CVE id, a priority that is
  not Sev1 to Sev5, a number out of range) is skipped and named on stderr, the rest
  are written, and the command exits 3 so the caller knows; a stray control
  character in a finding's text is replaced with a space, not a reason to lose the
  finding.

This is validation at the write, not an application service in front of a
database: the fleet has no server. What it does not do is stop a caller that
holds the service account from editing the files directly; that is a property
of one host with one account (see "Encryption at rest" and the audit trail).

## Failure philosophy

This matters enough to be a security property in its own right.

**Every failure in this system falls toward reporting more, never less.** A
missing release manifest, an unreadable state file, an absent `FLEET_HOME`, a
scanner that cannot be reached, a model that will not respond — each results
in more output, louder output, or clearly-labelled missing output. None
results in silence.

**"Not measured" and "measured, nothing found" are never rendered alike.** The
exposure reporting distinguishes four states — not attempted, not yet
measurable, measured and clean, and a real finding — because a report that
cannot tell them apart will print the reassuring one.

**A flood can't silently push mail out of the brief.** When a flood of newer
mail stops the digest's mailbox read at its limit, the brief still goes out
from what was read, says PARTIAL WINDOW at its top, and posts an ERROR to the
board. The next daily's read start is not moved past the unread mail, so it
reads back over the same window (PrimeSec 14508218).

**A failed unit is loud.** `cti-alert` emails the operator and posts to the
message board. It exits 0 on every path systemd can reach, so the alerter's
own unit never appears failed and makes `systemctl --failed` misleading. It
exits 2 only on a usage error — no unit named — which the templated unit
cannot produce.

The recurring defect class in this codebase has never been a crash. It has
been a check that ran and had no effect, or a refusal indistinguishable from a
quiet day. Reviews should be read with that in mind: **when output looks
unusually clean, verify the component did work — not that it exited 0.**

---

## Known gaps and accepted risks

Stated rather than discovered. Everything here was found by fact-checking this
document against the code; several are worth fixing and are not yet fixed.

**ACCEPTED — the Go source is on the production host.** `cti-agent-update`
pulls the repository and the installer builds the binaries on the host, so the
source checkout stays under `/opt/cti-agent/agent` on the system that runs the
fleet. It is root-owned and read-only to the service account, so a compromised
lane cannot change the code it will run next; what it does expose is the source
to someone who is already root. The planned fix is an RPM installed from dnf,
which removes the build step from the host. Until then this is accepted.

**ACCEPTED — a test send uses real data.** `--to-dev` renders the real report
and sends it to `FLEET_DEV_EMAIL` only, subject marked `[DEV TEST]`, because the
point of a test send is to see the real output before the real one. The
recipient is the operator, the same person the real report reaches; a dry run
sends nothing at all. Masking the data would make the test send a test of
something else.

**ACCEPTED — real site and unit names in published tags.** Until 2.0-rc5 a few
real location, unit and scan names were in code comments, test fixtures, the
RUNBOOK and the CHANGELOG. The current tree has none (the pre-release review of
2.0-rc7 found the last four, now neutral), but the tags pushed before then
still hold them, 1.6.7 to 2.0-rc4 among them, and anyone can read a file at
those tags. They are names only: no address, credential, host or finding.
Rewriting the history would not take them back from anyone who has already
pulled, and it would move pushed tags, which stops every box's update and
breaks "a pushed tag never moves" (Build and release gates).
`scripts/scrub-history.sh` exists for a secret, which is rotated first. For
these names, the tags are left as they are.

**NOT APPLICABLE — dynamic application security testing.** The fleet has no web
application and listens on no port: it is timers running commands that call out
to other services (see "Transport security"). There is no running application to
point a DAST scanner at. The AppSec lane scans *other* teams' web applications;
that is its job, not a property of this system.

**NOT APPLICABLE — FIPS 140-3.** The owner has decided it is not required for
this system (2026-11-19). It would be a property of the host's cryptographic
module and mode, not of this code, and the lanes already enforce TLS 1.2 or later
with certificate and host name verification. Revisit only if a contract,
customer or policy requires it.

**OPEN, VERIFIED, ACCEPTED FOR NOW — the Graph app is not scoped to one
mailbox.**

Measured 2026-10-01 by requesting messages from two mailboxes with the app's
own token. Both returned `200`:

```
cybersecurity@<org>    200     <- the mailbox the fleet is for
<an unrelated user>    200     <- should have been 403
```

No Application Access Policy and no RBAC for Applications assignment is in
effect, so the app's permissions apply tenant-wide. With `Mail.Read`,
`Mail.ReadWrite` and `Mail.Send` consented, the Graph client secret
(the `CLIENT_SECRET` credential) can read, move and soft-delete mail in **every**
mailbox in the tenant, and send as any of them.

This is a property of the credential, not of the code. No lane in this
repository addresses a mailbox other than `GRAPH_MAILBOX`; the exposure is
what an attacker holding that secret could do, which is why the fleet host's
own hardening is doing more work than it appears to.

The operator is aware and has accepted it for now. It is recorded here so the
decision is visible rather than forgotten, and so that whoever reads this next
knows the probe above is the way to re-check it.

Remediation is an Application Access Policy or RBAC for Applications, applied
by an Exchange admin; the commands are in
[Setting up, section 1](docs/guides/setup.md#1-microsoft-entra-app-registration).
Expect up to two hours for the change to take effect, then re-run the
two-mailbox probe: `200` then `403` is the pass condition, and the only one
worth trusting, since neither Graph nor the portal reports the effective scope.

**Worth fixing**

- **The daily digest subject can contain a non-ASCII character** (an em dash
  from `cti-brief`), unlike the Patch Tuesday subject, which is tested for
  ASCII. Inbox rules are keyed on subjects.
- **The alert path is not recipient-gated** and falls back from
  `FLEET_OPERATOR_EMAIL` to `DIGEST_TO`, so a misconfiguration can mail
  journal excerpts to the whole distribution list.
- **Three `fmt.Printf` calls at the end of the ingest lane** print a
  configured path without the sanitiser the `log` calls in the same file use.
  They reach the journal identically.
- **`cti-mailer --attach` has no path allowlist.** The send gate covers
  recipients, not payloads; any readable file up to 3 MB can be attached.

**Accepted, with reasons**

- **`REPORT_HOSTNAMES` defaults to `full`, for files on the box.** Reasoned
  above: an unactionable report is not a safe report. Mailed reports are
  always `count`. The compensating controls are the file mode,
  the gitignore and the allowlist.
- **The Python tools' static analysis has two gaps.** `task ship` and
  `task check` run `ruff`, `bandit` and `shellcheck` (dev-machine tools;
  nothing is added to the deployment host), but bandit's `# nosec` annotations
  are not audited the way `scripts/nosec-audit.py` audits gosec's, and there is
  no type checker (the code has no annotations to check).
- **Each Qualys API version is a dependency with a clock.** Qualys retires
  versions per endpoint, about a year after the next one ships. In December
  2026 the scan list and scan schedules stopped working on 2.0 and moved to 3.0
  and 5.0. The versions in use and their dates are in
  `docs/guides/operations.md`. The scan list, schedule list and Asset Group
  calls log a retirement notice when Qualys sends one; the KnowledgeBase and
  detection calls do not, so check Qualys's API life cycle page twice a year.
- **The Application Access Policy is the operator's job.** No code here can
  verify the app is confined to one mailbox. `cti-mailer --check` reports
  granted roles, not tenant scoping.
- **The orchestrator's prohibitions are instructions, not enforcement.** They
  live in a markdown file the agent reads. The controls that are actually
  enforced are the ones in code: the send gate, dry-run defaults, the absence
  of a delete verb.
- **Model-based triage is non-deterministic.** Its controls are compensating,
  not eliminating. A model can still be wrong about relevance — which is why it
  cannot suppress an advisory, and why sightings come from code. A "likely" or
  "possible" is a reason for a person to look, not a finding.
- **`#nosec` annotations exist**, each inline with its reason - mostly G304
  (config and state paths set by the operator), plus G706, G204, G306, and two
  G402 in the domains lane, where the web fetch deliberately skips certificate
  verification and the certificate is then verified separately. A fixed count
  here went stale twice, so run `task gosec:audit` for the current list.
  `.golangci.yml` has no exclusion list. `scripts/nosec-audit.py` reports any
  annotation that suppresses nothing.
- **One installer path is built but not verified.** The ingest binary is built
  to `$CTI_AGENT_DIR`, outside the directory the installer's verification loop
  checks, so a lane can run older code than everything around it. Check its
  mtime after a deploy.
- **`internal/report.escape()` escapes only the pipe character**, enough for a
  markdown table cell but not general escaping. That output is attached as
  markdown, not rendered as HTML.
- **This repository is public.** Nothing internal — hostnames, addresses,
  identifiers, reports — belongs in a commit. Sample output is synthetic, and
  git history is permanent.

---

## If you are deploying this yourself

A short checklist, in order:

1. Give the fleet its own box, for one organization only. Multi-tenant use is
   unsupported (Trust boundaries, above).
2. Pick the lanes the box runs with `sudo cti-agent-onboard --for-real`. The
   default is none, and a box with no lanes needs no settings. Steps 3 to 6
   apply only if a lane you picked uses Graph or sends the digest.
3. Create the Entra app with **only** the permissions you will use.
4. Apply an Application Access Policy confining it to the CTI mailbox, and
   verify with `Test-ApplicationAccessPolicy`, **before** granting consent.
5. Set `VM_ALLOW_TO` **and** `DIGEST_TO` before the first send. There is no
   default address anywhere, so an install with neither refuses rather than
   guesses — but note that leaving `VM_ALLOW_TO` unset does not refuse: it
   falls back to `DIGEST_TO`, and `FLEET_OPERATOR_EMAIL` is always allowed.
   The gate is only as narrow as those two variables.
6. Set `FLEET_OPERATOR_EMAIL`, so alert mail never falls back to the whole
   distribution list.
7. Decide `REPORT_HOSTNAMES` deliberately, and set `REPORT_REDACTION_SALT` if
   you choose `redact` — without it the pseudonyms are not protective.
8. Confirm each file in `/etc/cti-agent/fleet.d/` is `0640 root:ctiagent`,
   so the service account can read it and not change it, holds no secret
   (those are in `/etc/credstore.encrypted`), and is correctly labelled if
   SELinux is enforcing.
9. Run every lane you picked with `--dry-run` and read the output before
   enabling a timer.
10. For mailbox cleanup specifically, dry-run for several days and confirm the
    archive list contains nothing but advisories before `--for-real` goes
    anywhere near a timer.

The operational detail for each step is in [RUNBOOK.md](RUNBOOK.md).
