# The defender lane

Microsoft Defender for Cloud's attack paths, read from Azure, mailed when they
change and ticketed one per path.

- [11s. The defender lane](#11s-the-defender-lane)

---

## 11s. The defender lane

`run-defender` runs every 4 hours, at 40 minutes past
(`cti-agent-defender.timer`). It runs `cti-defender`, which reads Defender for
Cloud's attack paths from Azure Resource Graph, and mails `DEFENDER_TO` only
when a path is **new, reopened, worse or closed**. A run with nothing new
sends nothing.

A second timer, `cti-agent-defender-alerts.timer`, runs `run-defender
--alerts` every 15 minutes for Defender's **security alerts** ("Potential SQL
Injection", "Suspicious process executed"): see
[Security alerts](#security-alerts) below.

It only reads Azure. It signs in as its own app registration with the Reader
role and changes nothing there. It writes only its own state, Jira and mail.

### Why not Defender's own email

Defender's notification email ("Internet exposed Azure VM with high severity
vulnerabilities") names no VM, no IP address and no CVE: it says "look in the
portal". It also re-sends an unchanged path every few days. The lane reads
the path itself, so each report says which machine, what is open, and which
software to update, and an unchanged path is never reported twice.

### What a report says

One email per run that found a change. Each path leads with its exposure,
then where it is, then what to fix:

- **Exposure first:** the open port and who can reach it, for example
  "RDP 3389/TCP open to any address".
- **Where:** the VM, its resource group, subscription, public IP, OS, power
  state and owner tag. The portal link is built from the IDs.
- **What to fix:** one line per vulnerable package, never every CVE: the CVE
  count, the highest CVSS, the CVEs on CISA KEV, and the fixed version.
- **Ticket:** what happened to the path's Jira ticket this run.

**"Worse"** means the path's risk went up, a CVE on it is now on KEV, or it
has a newly vulnerable package. A higher CVE count alone is not worse.

Azure gives a path no timestamps, so the lane keeps its own first and last
seen in `state/defender-paths.json` (mode 0600). A path counts as reported
only once the email went out: `run-defender` records the paths after the
send, never before.

### Tickets

Each open path at `DEFENDER_MIN_RISK` or above has **one** Jira ticket, filed
by `cti-jira --defender-paths` and labelled `cti-defender-<path ID>`:

| What happened | The ticket |
|---|---|
| New path | Filed, unassigned, at the priority that follows the path's risk. URGENT (label `cti-defender-urgent`, critical priority) when a CVE on the path is on KEV |
| Path got worse | A comment saying how; the priority is raised if the fleet set it |
| Path dropped out | A comment. **Never closed by the fleet**: a deallocated VM drops its path too, and only a person knows which it was |

At most 20 new tickets a run. The ticket step runs on every real run, email
or not, so a ticket a failed run missed is filed by the next. The morning
follow-up lists the tickets under FLEET TICKETS.

Tickets go to the fleet's Jira project unless `JIRA_DEFENDER_PROJECT_KEY` and
`JIRA_DEFENDER_ISSUE_TYPE` name another, which must be in `JIRA_ALLOW_CREATE`.

### Health

Every real run writes `reports/health/defender.json`:

- **subscriptions without Defender CSPM**, where no attack path can ever show;
- paths whose VM was not found;
- a KEV catalog that could not be read.

`DEFENDER_SUBSCRIPTIONS` narrows the lane to the subscriptions it names; one
it was told to read and can't is logged as a `warn`.

### Turning it on

**1. The app registration (in Entra and Azure, outside the fleet).** Create
an app registration for this lane only, separate from the Graph mail app.
Give it **Reader** on the management group that holds your subscriptions (or
on each subscription), and a client secret. It needs no Graph permission and
no Security Reader. The box needs outbound 443 to `management.azure.com`.

**2. Store its credentials.** `TENANT_ID` is the fleet's own.

```bash
sudo cti-agent-secrets set DEFENDER_CLIENT_ID
```

```bash
sudo cti-agent-secrets set DEFENDER_CLIENT_SECRET
```

**3. Settings,** in `/etc/cti-agent/fleet.d/defender.env`:

```
DEFENDER_TO=you@example.com
DEFENDER_ALLOW_TO=you@example.com
# optional
DEFENDER_SUBSCRIPTIONS=
DEFENDER_MIN_RISK=High
```

`DEFENDER_TO` and `DEFENDER_ALLOW_TO` have no fallback: unset, the mailer
refuses.

**4. Check, rehearse, test-send.**

```bash
sudo cti-agent cti-defender --check
```

`--check` signs in as the app and counts the subscriptions it can read, the
attack paths, and the subscriptions without Defender CSPM.

```bash
sudo cti-agent run-defender --dry-run
```

Read the report under `/var/lib/cti-agent/dryrun/defender/` and the ticket
preview. Then one test send to `FLEET_DEV_EMAIL`:

```bash
sudo cti-agent run-defender --to-dev
```

**5. Turn it on.** Add `defender` to `FLEET_LANES` in `00-core.env`, then:

```bash
sudo systemctl enable --now cti-agent-defender.timer
```

The first real run reports every open path as new and files their tickets
(at most 20 that run).

### Reading what it says

`--check` prints one line when all is well:

```
OK: 12 subscriptions readable, 2 attack paths, 2 VMs on them; 5 subscriptions without Defender CSPM
```

followed by one `no CSPM` line per subscription where no path can show. A
`FAIL` line means it can't do its job:

| `FAIL` | Look at |
|---|---|
| the sign-in error | `DEFENDER_CLIENT_ID`, `DEFENDER_CLIENT_SECRET`, `TENANT_ID`; outbound 443 to `management.azure.com` and `login.microsoftonline.com` |
| signed in, but the app can read no subscription | the Reader assignment on the management group |
| `DEFENDER_SUBSCRIPTIONS` names a subscription the app cannot read | that setting, or the Reader assignment |

Every run ends with one `done` line in the journal:

```
done   : 12 subscriptions, 2 attack paths (2 at High or above); new 0, reopened 0, worse 0, closed 0; 5 without CSPM
```

```bash
sudo journalctl -u cti-agent-defender.service --since today
```

A `warn` line names something it skipped: a subscription it was told to read
and can't, a path whose VM it couldn't find, or a KEV catalog it couldn't
read (then no CVE is marked as on KEV that run). `WARNING: some attack-path
tickets were not filed or updated` means the email went out but Jira is
behind: the next run tries again.

### Security alerts

Attack paths say what *could* be attacked. Security alerts say something
*may be happening now*. Before this timer, an alert reached people only
through Microsoft's email to the shared mailbox and a hand-forward to the help
desk.

`run-defender --alerts` reads the alerts Defender raised in the last
`DEFENDER_ALERTS_LOOKBACK_DAYS` (default 7) every 15 minutes, at 05, 20, 35 and
50 past the hour. Only alerts at `DEFENDER_ALERT_MIN_SEVERITY` (default High)
or above are mailed and ticketed; the rest are counted in the journal. It
mails `DEFENDER_TO` when an alert is:

| Change | Meaning |
|---|---|
| **New alert** | Active or In progress, and not seen before |
| **Reopened** | Active again after it was closed in Defender |
| **Resolved** / **Dismissed** | Someone closed it in Defender. One line in the next email |

An alert is never treated as closed because it stopped being returned (it aged
out of the lookback): only Defender saying Resolved or Dismissed closes it.

Each alert in the email says:

- the alert, its severity, the resource and when it started;
- **whether the VM is on an open attack path** (from the path run's state).
  This is the worst case, and the email puts it in bold;
- the VM's OS, power state and owner tag;
- what Microsoft says happened, and its entities (IP addresses, accounts,
  processes). Addresses are defanged (`203[.]0[.]113[.]7`), so nothing is a
  live link;
- Microsoft's remediation steps, and a link to the alert in the portal (only
  when it really is `portal.azure.com`).

Microsoft masks an alert's sensitive details (the SQL statement, client
addresses, accounts) as `****` for a reader without access to them. The
report then says the details are hidden and links to the portal; the title,
severity, resource, start time and steps are never masked. `--check` counts
the alerts whose details are masked for the app.

**Tickets.** One URGENT ticket per resource per day, filed by `cti-jira
--defender-alerts` in the same project as the attack-path tickets and
labelled `cti-defender-alert-<group>`. A later High alert on the same resource
the same day is a comment on it. When every alert on the ticket is Resolved or
Dismissed in Defender, **the fleet closes the ticket**, if the project is in
`JIRA_ALLOW_CLOSE`:

| Alerts on the ticket | The close |
|---|---|
| Any Resolved | `JIRA_CLOSE_TRANSITION`, `JIRA_CLOSE_RESOLUTION`; the comment says "Resolved" |
| All Dismissed | `JIRA_DEFENDER_DISMISS_TRANSITION` and `_RESOLUTION` (for example "Won't Do") when set, else the same as Resolved; the comment says "false positive or accepted risk" |

With the close gate shut, the ticket gets one comment saying every alert is
closed, and a person closes it. A project with more than one way to a done
status and no `JIRA_CLOSE_TRANSITION` is refused, never guessed.

Unlike an attack path, an alert's status is a person's decision in Defender,
which is why the fleet closes these tickets but not the path tickets.

**Turning it on**, after the path timer works:

```bash
sudo cti-agent cti-defender --check
sudo cti-agent run-defender --alerts --dry-run
sudo systemctl enable --now cti-agent-defender-alerts.timer
```

`--check` now prints a second line, which proves the app can read alerts:

```
OK: 3 security alerts in the last 7 days (1 still open): High 1, Medium 1, Low 1, Informational 0
```

Each alert run ends with one `done` line:

```
done   : 3 alerts in 7 days (High 1, Medium 1, Low 1, Informational 0); at High or above: new 1, reopened 0, resolved 0, dismissed 0
```

```bash
sudo journalctl -u cti-agent-defender-alerts.service --since -1h
```

It has its own lock, files and state (`state/defender-alerts.json`), so it
never waits on the 4-hourly path run. It writes no health report of its own:
the path run's report shows `alerts_stale` when the alert run has not
finished in 45 minutes, and `alerts_unreadable` for alert rows it could not
read.

**Running alongside Microsoft's email.** For the first two weeks, keep the
hand-forward of Microsoft's alert email to the help desk going, and compare:
every alert the help desk got should also have reached `DEFENDER_TO` with a
ticket. Then stop the forward.

### Not yet

- Cross-checking each host against Qualys and the Falcon sensor.
- Archiving Defender's own notification emails once their path or alert is
  reported (alerts design D25: it stays off until the two weeks alongside
  Microsoft's email are over).
- Medium alerts in the Daily Brief (alerts design D26).

See [cti-defender(1)](../../man/man1/cti-defender.1) and
[run-defender(1)](../../man/man1/run-defender.1) for every flag and exit
status.
