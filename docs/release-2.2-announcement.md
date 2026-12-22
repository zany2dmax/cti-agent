# What's new in Agent Fleet 2.2.0

**22 December 2026 | Covers everything since 2.1.0**

Agent Fleet 2.2.0 is about **tickets IT can act on, and a new view of Azure**. CVE tickets now name only the QIDs found on our hosts and say how to fix each one, in the vendor's and Qualys's own words. Every fleet ticket gets a Jira priority that follows the finding, and is raised when the finding gets worse. A new lane reads Microsoft Defender for Cloud's attack paths and tickets each one. Advisory triage looks its indicators up again every 4 hours and turns each advisory's own guidance into checks.

**Highlights**

- **CVE tickets say how to fix the problem.** A "How to fix" section per detected QID: the update each host is missing (for Windows, the KB and the found and required versions), the vendor's advisories as links, Qualys's solution text, and on KEV tickets CISA's required action. `cti-jira --post-fix-steps` gives the open tickets the same steps once.
- **Only the QIDs we have.** A ticket's QID row lists the QIDs detected on our hosts, not every QID in the KnowledgeBase that mentions the CVE. One kernel CVE on one host went from about 250 QIDs to the few that matter.
- **Jira priority follows the finding.** Four tiers, mapped to your project's priority names. KEV, CVSS 9.0+ and QDS 90+ are critical. The fleet raises a priority it set when the finding gets worse, and never lowers one or overrides a person.
- **A Defender for Cloud lane.** Every 4 hours, read-only, it reads Defender's attack paths from Azure, mails only when a path is new, reopened, worse or closed, and files one Jira ticket per path, urgent when a CVE on the path is on KEV.
- **Indicators are looked up again every 4 hours.** An indicator from a threat-intel advisory that turns up on a new host after triage is mailed to the operator at once and heads the next daily brief.
- **Checks from the advisory's own guidance.** Triage quotes what each advisory says to do and to look for, word for word, and turns it into up to five checks tied to our hosts.
- **Security:** four fixes from the Prime security review, the most important being that `cti-agent-update` refuses a kit that anyone but root could change.

**Upgrading from 2.1.0 needs the four priority names to get priorities**; see **Upgrading from 2.1.0** at the end. Everything new is off or unchanged until you set it up.

---

## CVE tickets say how to fix the problem

A CVE ticket used to say what was wrong and where, and nothing about how to fix it. IT looked up every QID in the Qualys console by hand.

**Only the QIDs found on our hosts.** The ticket's QID row was every QID in the KnowledgeBase that mentions the CVE: every Linux distribution, appliance and old Windows build. The row is now **Detected QIDs**, and the console query uses the same list. The host CSV gives each host its own QIDs, so IT can sort by what a machine needs.

**A "How to fix" section**, after the field table, has one block per detected QID, most hosts first (five in full, the rest one line each):

- the QID's title from the Qualys KnowledgeBase, and "No vendor patch: mitigate or retire" when Qualys says there is none;
- **the update each host is missing**, from what the scanner found on it. For Windows and .NET, a table of KB, host count and an example of the found and required versions:

```
KB5143583   9 hosts   iisutil.dll 10.0.19041.5737 -> 10.0.19041.7943
```

- the vendor's references as links: the VMware advisory, the MSRC page, the Oracle alert;
- Qualys's own solution text, word for word;
- on a KEV ticket, CISA's required action.

**Nothing in the section is written by the fleet.** The text is Qualys's and the vendor's. If the KnowledgeBase can't be read, the ticket says so and is filed as before.

The host CSV is now one row per host and QID: `hostname,cve,qid,qid_title,missing_kb,evidence`. A cell that starts like a spreadsheet formula is prefixed with `'`. A follow-up comment about a newly detected QID carries that QID's fix block.

**Open tickets get the steps once** with `cti-jira --post-fix-steps`: one comment with today's host CSV, recorded on the ticket so it is never posted twice. Closed tickets and tickets with nothing left to fix are skipped.

---

## Jira priority follows the finding

Every fleet ticket used to land on the project's default priority, a CVE on CISA KEV included. Now each ticket gets one of four tiers, and four settings in `00-core.env` name your project's priority for each.

| Ticket | Critical | High | Medium | Low |
|---|---|---|---|---|
| CVE | on KEV, CVSS 9.0+ or QDS 90+ | CVSS 7.0+, QDS 70+ or Qualys severity 5 | CVSS 4.0+ or QDS 40+ | the rest |
| AppSec | worst confirmed finding Urgent | Critical | Serious | the rest |
| Defender | a CVE on the path is on KEV | follows the path's risk | | |
| Domains lock-down | | | yes | |
| VM scan spreadsheet | | | | yes |

An AppSec finding that is only potential counts one tier lower. Supplier items get no priority.

- **Raised when the finding gets worse.** A CVE goes onto KEV, a Defender path is rated higher, an application's worst finding gets worse: the fleet raises the priority it set, with a comment saying why.
- **Never lowered, never overridden.** If a person changed the priority, the fleet says once, in a comment, what it would choose, and leaves it. `JIRA_PRIORITY_RAISE=0` turns raising off.
- **Never costs a ticket.** If Jira refuses a priority, the ticket is filed again without one, and the log says why.
- **`cti-jira --check`** lists, for every project the fleet files into, whether its create screen has a priority and which of your names it offers.

A tier left unset is filed without a priority, as before. Tickets filed before 2.2.0 are left alone.

---

## A Defender for Cloud lane

Defender for Cloud's own notification email names no VM, no IP address and no CVE: it says "look in the portal", and it repeats an unchanged path every few days. The new **defender** lane reads the attack paths from Azure Resource Graph instead.

- **Read-only, as its own Azure app** with the Reader role, every 4 hours.
- **Mails `DEFENDER_TO` only when something changed:** a path that is new, reopened, worse or closed. "Worse" means a higher risk, a CVE now on KEV or a newly vulnerable package, never a higher CVE count.
- **Each path leads with its exposure**, "RDP 3389/TCP open to any address", then the VM, its resource group, subscription, public IP, OS, power state and owner tag, then one line per vulnerable package: CVE count, highest CVSS, CVEs on KEV, fixed version.
- **One Jira ticket per open path** at `DEFENDER_MIN_RISK` or above (`cti-jira --defender-paths`). It is filed urgent when a CVE on the path is on KEV, commented when the path gets worse, and commented, never closed, when the path drops out. At most 20 new tickets a run, and the morning follow-up lists them under FLEET TICKETS.
- **Its health report lists the subscriptions without Defender CSPM**, where no attack path can show.

Not yet: the Qualys and Falcon cross-checks, and archiving Defender's own notification emails.

The lane is off until `FLEET_LANES` names it and its two credentials are stored; see step 5 of the upgrade.

---

## Indicators are looked up again every 4 hours

Advisory triage looked each indicator (a domain, IP or hash from a threat-intel advisory) up in Falcon once, when the advisory arrived. A host that met it a day later was never found.

The new **`run-iocrecheck`** (`cti-agent-iocrecheck.timer`, every 4 hours at :45) looks up again every indicator from the last `TRIAGE_RECHECK_DAYS` days (default 30). An indicator now seen on more hosts than before:

- is mailed to the operator at once through `cti-alert`, defanged;
- heads the next daily brief's FLEET ADVISORIES as **SEEN SINCE TRIAGE**;
- is reported once, and again only if it spreads further.

It only reads Falcon, and its unit holds the Falcon and Graph credentials, not the model's.

---

## Checks from the advisory's own guidance

Triage's checks used to come from the model's own idea of what to check. Now:

- **The reader copies out what each advisory says to do and what to look for**, word for word, up to three passages each. Code removes any passage that isn't in the advisory.
- **The judge turns them into checks tied to our facts:** "patch the 9 hosts below 131.0.6778.86; until then, the advisory's workaround is to disable the JIT compiler".
- **Up to five checks per verdict**, 300 characters each (were three and 200), and the brief shows all five.

An advisory is mail anyone can send, so code holds every passage and check to what a person can safely act on: a whole passage, never cut from a sentence that negates it; no link, domain or IP address; nothing that would switch off or get past a defence ("disable the sensor", "allow traffic from"); and no check that says whether we are affected.

---

## Fixes

- **The indicator cap counts lookups, not candidates.** An advisory with 25 values that aren't real indicators (a malformed address, say) ahead of its real ones had none looked up, silently. The 25-per-advisory cap now counts lookups made.
- **A cap that was hit is now said in the brief.** An advisory with more than 25 indicators, 10 techniques or 5 products carries a `Note:` line, such as `3 indicator(s) not looked up: over the cap of 25 per advisory`.

---

## Security

Four fixes from the Prime security review.

- **`cti-agent-update` refuses a kit that anyone but root could change.** The updater runs a script from the kit it was installed from, as root. A user who could write to that checkout could have run their code as root at the next update. The updater now checks that every file and folder in the kit, and every folder above it, is root's and writable by no one else, and refuses otherwise with the fix.
- **A forged staff address no longer jumps the supplier queue.** A request counts as staff only when the receiving mail server vouched for the sender, and one domain's unverified senders share one cap.
- **Outside mail can no longer use up the digest's CVE lookup budget** ahead of vendor mail. Trusted feeds and colleagues come first, then CVEs on KEV, then CVEs from authenticated senders, then the rest, newest first.
- **`install-fedora.sh --purge` says when it could not remove the fleet's account**, prints how to finish, and exits 1, instead of reporting the account removed.

---

## Upgrading from 2.1.0

**1. Update.**

```bash
sudo cti-agent-update --for-real
```

From the update after this one, the updater checks that the kit is root's alone. If it refuses, it names the folder: run `sudo chown -R root:root <kit> && sudo chmod -R go-w <kit>`, or clone the kit to a folder only root can write, such as `/root/cti-agent-kit`.

**2. Set the Jira priorities.** In `/etc/cti-agent/fleet.d/00-core.env`, your project's names for the four tiers, for example:

```
JIRA_PRIORITY_CRITICAL=Critical
JIRA_PRIORITY_HIGH=High
JIRA_PRIORITY_MEDIUM=Medium
JIRA_PRIORITY_LOW="Normal (Low)"
```

Check that the project offers them (look for `<-` on the priority lines), then file one test ticket and check its priority in Jira. It is filed at the low tier.

```bash
sudo cti-agent cti-jira --check
```

```bash
sudo cti-agent cti-jira --test-ticket --for-real
```

**3. Give the open CVE tickets their fix steps.** Preview, then post:

```bash
sudo cti-agent cti-jira --post-fix-steps --dry-run
```

```bash
sudo cti-agent cti-jira --post-fix-steps --for-real
```

**4. Turn on the indicator re-check (after triage has run for a week).**

```bash
sudo cti-agent run-iocrecheck --dry-run
```

```bash
sudo systemctl enable --now cti-agent-iocrecheck.timer
```

Its window fills over the first 30 days, because older triage reports kept only the indicators already seen.

**5. The Defender lane (optional).** Register an Entra app with Reader on your management group, store its credentials, set `DEFENDER_TO` and `DEFENDER_ALLOW_TO` in `fleet.d/defender.env`, and add `defender` to `FLEET_LANES`:

```bash
sudo cti-agent-secrets set DEFENDER_CLIENT_ID
```

```bash
sudo cti-agent-secrets set DEFENDER_CLIENT_SECRET
```

```bash
sudo cti-agent cti-defender --check
```

Then one `--dry-run` whose report you have read, and one `--to-dev`, before the timer runs. To file its tickets somewhere other than the fleet's project, set `JIRA_DEFENDER_PROJECT_KEY` and add it to `JIRA_ALLOW_CREATE`. The lane guide, docs/lanes/defender.md, has every step.

**6. Check the settings.**

```bash
sudo cti-agent fleet-config check
```

**If you saved a triage reader answer** to replay with `--subjects-file`, read the advisory again: the reader's answer is now `cti-subjects/3`, and a saved `/2` answer is refused.

Every change, with its own upgrade note, is in the CHANGELOG under 2.2.0.
