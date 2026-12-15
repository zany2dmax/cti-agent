# What's new in Agent Fleet 2.1.0

**15 December 2026 | Covers everything since 2.0.2**

Agent Fleet 2.1.0 is about **counting the right machines and keeping their names out of email**. Host counts can now be limited to the assets you trust, so a CVE that only an unauthenticated network scan sees no longer opens a ticket for IT. The daily and weekly emails stop naming machines. Two read-only VM scan commands lay the groundwork for out-of-SLA tickets. And from this release on, version numbers follow Semantic Versioning.

**Highlights**

- **Count only the hosts you trust.** `QUALYS_TAG_IDS` limits every host detection lookup, for the briefs, Patch Tuesday and Jira, to assets with your chosen Qualys tags, for example the Cloud Agent tag. Open tickets are recounted once, and never told "no detections remain" because of a change of scope.
- **No host names in the email.** The Daily and Weekly Brief show a host count only, and the raw report they attach carries counts too. The names stay in each Jira ticket's host CSV and the Qualys console.
- **Rehearse the daily without the model.** `run-digest daily --dry-run --no-ai` skips the advisory triage, so a rehearsal costs no model usage and finishes in minutes.
- **The VM scan SLA, measured.** `cti-vmscan --sla-probe` and `--sla-explain` show what is overdue and how the fixes group, read-only, as the first steps towards out-of-SLA tickets.
- **Semantic Versioning.** Three-number versions, bumped by a written public interface, with deprecation before removal.
- **Fixes:** `fleet-config check` catches two settings mistakes it used to miss, the mailbrief lane stops after a refused Claude login, and the installer checks only the network paths a box's own lanes use.

**Upgrading from 2.0.x needs one setting to get the new scope**; see **Upgrading from 2.0.x** at the end. Everything else works as before.

---

## Count only the hosts you trust

While authenticated scanning is still maturing, network scan results are unreliable, and one machine often appears twice: once from a scan and once from its agent. A ticket built on those results sends IT after hosts that are not really exposed, or counts one host twice.

**`QUALYS_TAG_IDS`** is a new fleet-wide setting in `00-core.env`: one or more Qualys tag IDs, comma-separated. When it is set, every Host Detection lookup asks Qualys only for hosts with at least one of those tags. A CVE found only on hosts outside the scope reads "not detected" and gets no ticket.

- **It is checked at start-up.** A tag name in place of an ID is refused, and each run logs its scope: `Qualys host scope: hosts tagged Cloud Agent in Qualys`, or `every host (QUALYS_TAG_IDS is not set)`.
- **`QUALYS_TAG_LABEL`** (for example `Cloud Agent`) names the scope in that log line and in tickets.
- **New tickets** carry a "Hosts counted" row naming the scope, and their host CSV lists only hosts in scope.
- **Open tickets are told once.** Each ticket records the scope it was counted under. On the first run after the scope changes:

| What changed | What the ticket gets |
|---|---|
| Hosts still left in scope | One recount comment, "Recounted on hosts tagged Cloud Agent in Qualys only: 37 host(s) (was 52)", with the corrected host CSV attached and the title's count updated. IT works from the new list. |
| No hosts left in scope | One comment saying this is a change of scope, not a fix, and that IT can close the ticket. It never says "no detections remain". The fleet does not close it. |
| No hosts before or after | Nothing is said; the ticket is re-based quietly. |

From then on each ticket is compared on the new scope, under the usual rules: a new QID straight away, new hosts at most once a week.

Leave the setting unset and every host counts, as before.

---

## No host names in the email

An email can be forwarded, and a machine name beside an exploitable CVE tells whoever reads it what to attack.

- **The brief's Hosts line is a count.** It used to name up to six machines.
- **The attached raw report carries counts too.** `run-digest` writes it with `REPORT_HOSTNAMES=count` itself, so no setting can put names back in a mailed report.
- **The names are where IT works:** each Jira ticket's host CSV, never truncated, and the Qualys console.
- `REPORT_HOSTNAMES` still governs files on the box and reports made by running `cti-agent` directly. `cti-kev --hosts` reads the mailed report, so it now shows no names either.

---

## Rehearse the daily without the model

`run-digest daily --dry-run --no-ai` (or `--to-dev --no-ai`) skips the advisory triage: the reader, the judge and the CrowdStrike lookups between them. A rehearsal then costs no model usage and finishes in minutes. Everything else runs as usual, including the Jira preview, and the rehearsal says FLEET ADVISORIES were skipped.

It is refused with `--for-real` (exit status 2): a real brief without its advisories would read as a quiet day. The weekly calls no model, so `--no-ai` changes nothing there.

---

## The VM scan SLA, measured

Two read-only commands are the first steps towards tickets for fixes that are past their SLA. Neither files anything, and neither prints a host name.

- **`cti-vmscan --sla-probe`** counts every confirmed open detection by severity and age, and looks up the most widespread QIDs in the KnowledgeBase to show which fields could group the QIDs that one patch fixes. `VMSCAN_SLA_TAGS_INCLUDE` and `_EXCLUDE` limit it to the assets your VMDR dashboard counts.
- **`cti-vmscan --sla-explain`** judges every open detection against the SLA you set (`VMSCAN_SLA_DAYS_SEV5`, `_SEV4`, `_SEV3`), groups the overdue ones into fixes, and lists first the groups old enough to be ticketed (`VMSCAN_TICKET_AFTER_SEV<N>`). Groups come from an optional groups file, then the software the KnowledgeBase names, else the QID alone. It prints HOLD and exits 1 when any read is incomplete.

Run them once and keep the output: it decides how the out-of-SLA tickets will be grouped.

---

## Semantic Versioning

Agent Fleet is run by more than one team, so its version number now makes a promise.

| Part | Goes up when |
|---|---|
| **MAJOR** (3.0.0) | Something in the public interface changes incompatibly, or is removed |
| **MINOR** (2.2.0) | Something is added, or deprecated, and everything you use still works |
| **PATCH** (2.1.1) | Only fixes |

The **public interface** is written down at the top of the CHANGELOG: the commands and their flags and exit statuses, the settings and secrets and their defaults, and the files and records other tools read (the enriched JSON, the ticket map, Jira labels and state, install paths, unit and timer names). Email wording is not part of it. A setting, flag or command is deprecated in a minor release and removed only in the next major.

Release candidates are `2.2.0-rc.1`, `2.2.0-rc.2` and so on. The release tooling still reads the older `2.0-rc1` tags.

---

## Fixes

- **`fleet-config check` names a settings file no unit loads.** A misspelt `fleet.d/mailbried.env` was loaded by nothing, so none of its settings were set. `check` now says so once, by name, with the file it probably meant, and counts it as a problem.
- **`fleet-config check` flags a value with an unquoted space.** `KEY=board games` makes bash run `games` as a command, while systemd reads the whole line, so the unit and the runner saw different values. `check` now reports the key and line, and never the value.
- **Mailbrief stops after a refused Claude login.** A revoked token used to be refused once per message. The first refusal now ends the run's model calls, the rest of the mail is listed as Not sorted, and the log says once how to renew the token. `cti-mailbrief --check` now makes one short test call, so the daily credential check catches a revoked token.
- **The installer checks only the network paths a box uses.** A box running only the Proton lanes no longer gets warnings for Microsoft, Qualys or Jira hosts it never calls.
- **INSTALL says which lanes need Claude Code:** the check-in, supplier and mailbrief, and the digest when advisory triage is on.

---

## Upgrading from 2.0.x

**1. Update.**

```bash
sudo cti-agent-update --for-real
```

**2. Choose the host scope (recommended).** In Qualys, find your tag's ID (Asset Management > Tags). Then, in `/etc/cti-agent/fleet.d/00-core.env`:

```
QUALYS_TAG_IDS=<tag id>
QUALYS_TAG_LABEL="Cloud Agent"
```

Rehearse, and look for the log line `Qualys host scope: hosts tagged Cloud Agent in Qualys`:

```bash
sudo cti-agent run-digest daily --dry-run --no-ai
```

The next real run posts the one recount comment on each open ticket. To post them before then, preview and run the ticket follow-up on its own: see "Filing tickets for findings that are already outstanding" in the operations guide.

**3. Check the settings.**

```bash
sudo cti-agent fleet-config check
```

**4. For the VM scan lane (optional).** Set the SLA in `fleet.d/vmscan.env` (`VMSCAN_SLA_DAYS_SEV5=14`, for example, and `VMSCAN_TICKET_AFTER_SEV5=180`), then:

```bash
sudo cti-agent cti-vmscan --sla-explain
```

Every change, with its own upgrade note, is in the CHANGELOG under 2.1.0.
