# Agent Fleet: Operator Cheat Sheet

For anyone who needs to SSH to the fleet box and answer: is it up, is it working,
when does it run next, and what would it send? Everything here is read-only or a
`--dry-run` unless it is marked **SENDS MAIL** or **WRITES**.

**This copy is for release 2.4.0 (2027-01-01).** Compare it with the installed
version (section 3). If the box reports a newer release, this sheet is out of
date: pull and re-read it.

Full detail: `man cti-agent`, `man <command>` for any command below, and
`RUNBOOK.md`.

## 1. The ground rules

- **Run fleet commands through the wrapper:** `sudo cti-agent <command> [args]`.
  It switches to the `ctiagent` service account, loads the same settings files
  as the command's timer (`/etc/cti-agent/fleet.d/`, core first) and sets the
  same paths the timers use. Running the binaries directly gives
  you different settings from the timers.
- **Do not remember the commands: ask.** `sudo cti-agent` with no arguments lists
  every command and whether it only reads, writes its own files, or changes
  something outside (`effect`). `sudo cti-agent <command> --help` shows that
  command's flags. In a new shell, press **TAB** after `cti-agent` (or
  `sudo cti-agent`) for the commands, and after a command for its flags; bash
  and zsh both work. All three read one list, `/opt/cti-agent/commands.manifest`.
  With several matches the list shows a description and how risky each is:
  *read-only* changes nothing, *writes own files* touches only the fleet's own
  files, **CHANGES THINGS** sends, moves or files something. For flags, the
  REQUIRED ones (say how to run it: exactly one of `--dry-run`/`--for-real`) come
  first, then the optional ones. zsh colours the groups green, yellow and red;
  bash cannot colour a completion list, so it spells the risk out in words.
- **Say how to run it.** Every command that changes something (`effect` in the
  list) needs exactly one of `--dry-run` or `--for-real` (some also `--to-dev`).
  There is no default: with none it prints usage and exits 2, so nothing
  happens by accident. `--dry-run` builds the whole report and sends nothing;
  `--for-real` sends, moves or files.
- **Do not edit the state files by hand** (anything under `/var/lib/cti-agent`)
  unless this sheet or the runbook says to.

| What | Where |
|---|---|
| Settings (root:ctiagent, 0640) | `/etc/cti-agent/fleet.d/00-core.env` and one `<lane>.env` per lane the box runs (onboard copies it in; 10a) |
| Secrets (root only) | `/etc/credstore.encrypted` (`sudo cti-agent-secrets status`) |
| Installed version record | `/etc/cti-agent/version` |
| Domain inventory (not in git) | `/etc/cti-agent/domains.txt` |
| Programs | `/opt/cti-agent/bin`, `/opt/cti-agent/lanes` |
| State, reports, memory database | `/var/lib/cti-agent/{state,reports}` |
| Message board | `sudo cti-agent fleet-board tail 30` |
| Go source the installer builds from (root's clone) | `/opt/cti-agent/agent` |
| Kit you install from (runners, units, lanes) | a root-owned clone, `/root/cti-agent-kit` (not under `/home`) |
| Today's credential checks | `/var/lib/cti-agent/reports/credcheck.txt` |
| The lanes' health reports | `/var/lib/cti-agent/reports/health/<lane>.json` (the heartbeat is handed what changed); the AppSec table in `reports/appscan-audit.txt` |
| Update snapshots, last three (root only) | `/var/lib/cti-agent-update/` |

## 2. The one-minute health check

All of this, plus code ownership, config modes, disk, clock and the last
heartbeat, in one read-only run (exit 1 on any FAIL; `--deep` also checks the
Graph, Jira and GitHub logins):

```bash
sudo /root/cti-agent-kit/scripts/healthcheck.sh
```

Or by hand:

```bash
sudo cti-agent-doctor                        # one line per check: version, settings, units, timers, credentials, org pack, beat files
systemctl list-timers 'cti-agent-*'          # every lane, last and next run
systemctl --failed 'cti-agent-*'             # anything in a failed state
sudo cat /etc/cti-agent/version              # what is installed
sudo cti-agent fleet-db recent               # memory, open tasks, finding counts
sudo cti-agent fleet-board tail 20           # what the fleet said recently
sudo cti-agent cti-budget status             # heartbeat ceilings and cooldown
sudo cat /var/lib/cti-agent/reports/credcheck.txt   # credential checks: lane, command, ok|FAIL, last line
sudo cti-agent fleet-health show                        # every lane's health: covered, gaps open, gaps by design
sudo cat /var/lib/cti-agent/reports/appscan-audit.txt   # every web app: scanned? owner? report sent? (! = needs a look)
```

All good looks like: `cti-agent-doctor: 0 FAIL`, no failed units, every timer
has a NEXT time, the board has no recent `ERROR` lines, the budget says `ready`
or `denied` with a reason, and every credcheck line says `ok`.

The credential checks (every in-use lane's `--check`) run in their own unit,
`cti-agent-credcheck.timer`, daily at 05:30; the check-in reads the report and
no longer runs them. To rerun them now: `sudo cti-agent run-credcheck`.

## 3. What version is installed?

None of these need anyone's home directory.

```bash
sudo cat /etc/cti-agent/version                         # tag, commit, build and install time
sudo git -C /opt/cti-agent/agent log --oneline -3       # the source it was built from
git ls-remote https://github.com/zany2dmax/cti-agent.git HEAD   # latest published commit
sudo cti-agent cti-mailer --check                       # also logs its version and checks Graph
```

If the `commit=` in `/etc/cti-agent/version` is not the latest published
commit, the box is behind. Update it (section 11).

## 4. When does everything run?

```bash
systemctl list-timers 'cti-agent-*'                  # NEXT and LAST for each lane
systemctl list-timers cti-agent-domains.timer        # one lane
systemctl cat cti-agent-digest.timer                 # its schedule (OnCalendar=)
sudo cti-agent fleet-timers                          # the same, ending "Off on purpose (not in FLEET_LANES): ..."
```

`FLEET_LANES` (comma-separated lane names; unset = no lanes) is which lanes
this box runs. A lane left out has its timer turned off by the installer, needs
none of its settings, and the check-in treats it as off, not broken.
`fleet-timers` names those lanes in its "Off on purpose" footer. Set it with
`sudo cti-agent-onboard --for-real`, or in `fleet.d/00-core.env`, then
`sudo cti-agent-update --for-real`.

| Lane | Timer | Schedule (box clock) | Sends to |
|---|---|---|---|
| Daily digest | `cti-agent-digest` | every day 06:00 | digest audience |
| Weekly digest | `cti-agent-weekly` | Mondays 07:00 | digest audience |
| Mailbox cleanup | `cti-agent-mailbox` | every day 07:00 | nobody (moves mail) |
| AppSec weekly | `cti-agent-appscan` | Fridays 07:30 | App Dev audience |
| Application owner reports | `cti-agent-appowners` (off until armed) | every day 07:15 | each application's owner and watchers |
| Domains weekly | `cti-agent-domains` | Tuesdays 08:00 | domains audience |
| VM scan weekly | `cti-agent-vmscan` | Mondays 08:00 (`FLEET_VMSCAN_DAY`, `FLEET_VMSCAN_TIME`) | VM audience (`VMSCAN_TO`) |
| Supplier requests (off until armed) | `cti-agent-supplier` | every day 07:45 | security team (`SUPPLIER_TO`) |
| Proton intake | `cti-agent-proton` | every day 05:45 | nobody (feeds the digest) |
| Personal mail cleanup | `cti-agent-mailclean` | every day 06:30 | nobody (moves Junk, never deletes) |
| Personal mail rollup | `cti-agent-mailbrief` | every day 07:00 | the mailbox owner (`MAILBRIEF_TO`) |
| Patch Tuesday (by hand for now, section 7a) | `cti-agent-patchtuesday` (disabled) | Wednesday after the 2nd Tuesday, 07:30 | digest audience |
| Feed scout | `cti-agent-scout` | every 4 hours at :15 | nobody |
| Defender for Cloud | `cti-agent-defender` | every 4 hours at :40 (00:40, 04:40, ...) | `DEFENDER_TO`, only when a path is new, reopened, worse or closed |
| Defender alerts | `cti-agent-defender-alerts` (off until enabled) | every 15 minutes (:05, :20, :35, :50) | `DEFENDER_TO`, only when a High alert is new, reopened or closed in Defender |
| Compromise assessment | `cti-agent-assess` | every day 09:10 | `ASSESS_TO`, only when a final deck is new or changed (about once a month) |
| Indicator re-check | `cti-agent-iocrecheck` (off until enabled) | every 4 hours at :45 (02:45, 06:45, ...) | the operator, only on a new sighting |
| Orchestrator heartbeat | `cti-agent-checkin` | every 2 hours | escalations only |
| Credential checks | `cti-agent-credcheck` (on with the heartbeat) | every day 05:30 | nobody (`reports/credcheck.txt`) |
| AppSec audit | `cti-agent-appaudit` (on with the heartbeat and an AppSec timer) | every day 08:30 | nobody (`reports/health/appscan.json`, `reports/appscan-audit.txt`); the heartbeat escalates |

A failed unit emails the operator automatically (`cti-agent-alert@`).

## 5. Logs

```bash
journalctl -u cti-agent-digest.service --since today --no-pager
journalctl -u cti-agent-digest.service -n 100 --no-pager
journalctl -u 'cti-agent-*' --since "-2h" --no-pager      # every lane, last 2 hours
journalctl -u cti-agent-checkin.service -f                # follow the heartbeat live
systemctl status cti-agent-domains.service                # last result and exit code
```

Useful filters:

```bash
journalctl -u cti-agent-digest.service --since today --no-pager | grep -E 'FAILED|WARNING|ERROR'
journalctl -u cti-agent-digest.service --since today --no-pager | grep -E 'ticket|follow-up|WRITE GATE'
```

The audit trail (who sent, moved or closed what; one file per UTC day):

```bash
sudo cti-agent cti-audit --check                          # directory writable? collector reachable?
sudo tail -f /var/log/cti-agent/audit-$(date -u +%F).log  # follow today's events
sudo cti-agent cti-audit --prune --days 120 --dry-run     # what retention would delete; deletes nothing
sudo grep 'run="<invocation-id>"' /var/log/cti-agent/audit-*.log   # every event from one unit run
```

## 6. Dry runs: see what it would send

None of these send mail, file tickets or advance a baseline.

```bash
sudo cti-agent run-digest daily --dry-run
#   advisory triage (FLEET ADVISORIES): TRIAGE_ENABLED=1 turns it on, 0 turns it off; it goes in
#   fleet.d/digest.env (fleet-config check flags it in 00-core.env);
#   the log says "triage: off" or "triage: reader, Falcon and judge ...". Two model calls per advisory, dry run too.
sudo cti-agent run-digest daily --dry-run --no-ai
#   the same rehearsal with no model calls: skips triage, so no FLEET ADVISORIES; quick check of the
#   CVE digest and the Jira preview. Rehearsals only - refused with --for-real.
sudo cti-agent run-digest weekly --dry-run
sudo cti-agent run-appscan --dry-run
sudo cti-agent run-domains --dry-run
sudo cti-agent run-patchtuesday --dry-run
sudo cti-agent run-patchtuesday --month 2026-09 --dry-run   # replay a past month, never sends
sudo cti-agent run-mailbox-cleanup --dry-run           # plan only; moves nothing
sudo cti-agent cti-proton --check                      # Bridge login, pinned cert, folder opened read-only
sudo cti-agent run-mailbrief --dry-run                 # sort and render; rollup left in dryrun/mailbrief/
sudo cti-agent cti-mailclean --dry-run                 # list what would be moved; connects to nothing
sudo cti-agent cti-alert --unit cti-agent-digest.service --dry-run
sudo cti-agent run-defender --dry-run                  # read Azure, preview the path tickets; files and sends nothing
sudo cti-agent run-defender --alerts --dry-run         # the same for Defender's security alerts
sudo cti-agent cti-assess --check                      # which deck a run would read; is CrowdStrike readable
sudo cti-agent run-assess --dry-run                    # summary and brief left in dryrun/assess/, tickets printed; files, records and sends nothing
sudo cti-agent run-iocrecheck --dry-run                # look indicators up in Falcon again; records and sends nothing
```

### Test sends: to you only

`--to-dev` runs the real lane but mails **only** `FLEET_DEV_EMAIL`, subject
prefixed `[DEV TEST]`, so you can see the report in Outlook. Everything else is
a dry run: nothing recorded as sent, no Jira writes, no baseline advanced, no
board line. Safe after the real send has gone.

```bash
sudo cti-agent run-digest daily --to-dev
sudo cti-agent run-digest weekly --to-dev
sudo cti-agent run-appscan --to-dev            # auth-failure alert comes to you too; previews each app's Jira ticket
sudo cti-agent cti-appscan --ssllabs-check            # is the SSL Labs address registered and working
sudo cti-agent cti-appscan --ssllabs-grade --dry-run  # the sites it would grade, in order; tests nothing
sudo cti-agent cti-appscan --list-apps > /tmp/app-owners.txt   # owners file from Qualys, plus site: lines for live sites nothing scans
sudo cti-agent cti-appscan --audit       # every web app: owner, last scan, last owner report, and what needs a look (! first)
# application owners live in owners.db (RUNBOOK 11f); edit them with fleet-owners, as root:
sudo cti-agent fleet-owners list                                  # every app: id, scanner name, owner, watchers, covers
sudo cti-agent fleet-owners sync                                  # ask Qualys: names, apps with no owner, site: rows now scanned
sudo cti-agent fleet-owners sync --apply                          # new web app takes its site: row's owner; the row goes
sudo cti-agent fleet-owners set id:123456 --owner lead@example.com
sudo cti-agent fleet-owners watcher add id:123456 qa@devshop.example
sudo cti-agent fleet-owners domain allow devshop.example          # owners/watchers may be mailed there
sudo cti-agent fleet-owners check                                 # what would stop a report going out
#   staging copy scanned instead of production: on its line add  | covers=www.example.com
#   copy others on an app's ticket: fleet-owners watcher add id:123456 a@example.com b@example.com  (Jira "Manage watcher list")
#   scanner report on each ticket (off until tested, RUNBOOK 11f): sudo cti-agent cti-appreport --list-ids, then --check
#   rehearse one ticket: cti-appreport --app-id 1234 --out-dir /tmp/report, then
#   cti-jira --appscan-tickets <dryrun/appscan/appscan-tickets-DATE.json> --appscan-test 1234 --appscan-reports /tmp/report [--for-real]
#   (files an unassigned "[TEST]" ticket; delete it in Jira and rm -rf /tmp/report afterwards)
#   weekly comment refused with an HTML 403? find the text: cti-jira --appscan-tickets <file> --appscan-test 1234 --appscan-comment-probe CR-NNN [--for-real]  (on a [TEST] ticket only)
#   rehearse closing a retired app's ticket: cti-jira --appscan-close-test CR-NNN [--for-real]  (only a [TEST] ticket; needs JIRA_ALLOW_CLOSE)
#   then WAS_ATTACH_REPORT=1 in fleet.d/appscan.env; only redacted reports are kept, in PrivateTmp, deleted after attaching
sudo cti-agent run-domains --to-dev
sudo cti-agent run-patchtuesday --to-dev
sudo cti-agent run-patchtuesday --month 2026-09 --to-dev   # replay to yourself, no --for-real needed
sudo cti-agent run-mailbrief --to-dev          # the rollup, through Bridge's SMTP, to FLEET_DEV_EMAIL only
sudo cti-agent cti-alert --unit cti-agent-digest.service --to-dev
```

Then read the result:

```bash
sudo less /var/lib/cti-agent/reports/digest-daily-$(date +%F).txt
sudo less /var/lib/cti-agent/state/domains-$(date -u +%F).txt
sudo less /var/lib/cti-agent/state/appscan-$(date -u +%F).txt
sudo ls -t /var/lib/cti-agent/reports | head        # newest reports first
```

Patch Tuesday without the scanner (fast, public sources only):

```bash
sudo cti-agent cti-patchtuesday --month 2026-09 --dry-run --provider none 2>&1 | less
```

## 7. Real runs (SENDS MAIL)

Normally the timers do this. Run by hand only to re-send after a failure.

```bash
sudo systemctl start cti-agent-domains.service     # exactly as the timer would
journalctl -u cti-agent-domains.service -n 50 --no-pager
sudo cti-agent run-domains --for-real              # same, in your terminal
sudo cti-agent run-digest daily --for-real         # refuses if today's already went
```

- The daily, weekly and Patch Tuesday lanes record each send and will not send
  the same day or month twice.
- The domains run replaces last week's baseline, so the next Tuesday's "changed
  since last week" compares with today.
- **Never re-run a digest that exited 3.** It was sent but not recorded; the
  journal prints the exact `fleet-db sent ...` command to record it instead.
- `run-mailbox-cleanup --for-real` **WRITES**: it moves mail in the mailbox.
- One-off sweep of old auto-replies (`--dry-run` first, then `--for-real`):
  `sudo cti-agent cti-mailbox --lookback 720h --timeout 10m --dry-run`

## 7a. Patch Tuesday, run by hand (monthly)

The timer is off for now: both article sites block the box, so each month you
save the two articles, put them on the box, preview, then send. Microsoft
releases on the second Tuesday, around 13:00 US Eastern; both articles are
usually up within a few hours.

**1. Find the two articles** (in your own browser, not on the box):

| Source | Where |
|---|---|
| Qualys review | `https://blog.qualys.com/vulnerabilities-threat-research/YYYY/MM/DD/microsoft-patch-tuesday-<month>-<year>-security-update-review` (DD is the Tuesday, month in words, e.g. `.../2026/11/10/microsoft-patch-tuesday-november-2026-security-update-review`) |
| BleepingComputer | the newest "Microsoft <Month> <Year> Patch Tuesday fixes ..." article at `https://www.bleepingcomputer.com/tag/patch-tuesday/` |

**2. Save each page as HTML.** Chrome or Edge: File > Save Page As >
"Webpage, HTML Only". Safari: File > Save As > Format "Page Source". Name
them `qualys.html` and `bleeping.html`. (Copying the article text into
`qualys.txt` / `bleeping.txt` also works.)

**3. Copy them to the box** (from the machine you saved them on; replace
`<fedora-box>` and `<path-to>`):

```bash
scp <path-to>/qualys.html <path-to>/bleeping.html <fedora-box>:/tmp/
```

**4. Put them in the release's folder** (on the box). The folder is
`/var/lib/cti-agent/inbox/patchtuesday/<year>-<month as two digits>/`,
e.g. `2026-11` for November:

```bash
M=2026-11
D=/var/lib/cti-agent/inbox/patchtuesday/$M
sudo install -o ctiagent -g ctiagent -m 0600 -D /tmp/qualys.html   $D/qualys.html
sudo install -o ctiagent -g ctiagent -m 0600 -D /tmp/bleeping.html $D/bleeping.html
rm /tmp/qualys.html /tmp/bleeping.html
sudo ls -l $D
```

**5. Preview** - sends nothing. The log must say "from saved copy" for both:

```bash
sudo cti-agent run-patchtuesday --dry-run 2>&1 | grep -E 'saved copy|subject|FAILED'
sudo less "$(sudo ls -t /var/lib/cti-agent/reports/patchtuesday-*.txt | head -1)"
```

To see it rendered in Outlook, send it to yourself only
(`FLEET_DEV_EMAIL`, subject prefixed `[DEV TEST]`; records nothing, so the
real send below still goes):

```bash
sudo cti-agent run-patchtuesday --to-dev
```

**6. Send it** (SENDS MAIL to the digest audience; records the send, so a
second run does nothing):

```bash
sudo cti-agent run-patchtuesday --for-real
sudo cti-agent fleet-board tail 5        # "sent" line, or the reason it was not
```

Without the saved pages the synopsis still goes out from Microsoft's data and
the scanner, and its sources line says where to save them. To replay a past
month (never sends): `sudo cti-agent run-patchtuesday --month 2026-10 --dry-run`.

## 8. Is a send recorded?

```bash
sudo cti-agent fleet-db was-sent $(date +%F) daily      # yes / no
sudo cti-agent fleet-db was-sent $(date +%F) weekly
sudo cti-agent fleet-db was-sent 2026-October patchtuesday   # the month as the subject names it
```

## 9. Jira tickets

```bash
sudo cti-agent cti-jira --check                         # account, project, write gate, permissions ok/MISSING, priority names (<- = not offered)
E=/var/lib/cti-agent/state/enriched-$(date +%F).json
sudo cti-agent cti-jira --from-enriched "$E" --follow-up --dry-run   # preview, changes nothing
sudo cti-agent cti-jira --post-fix-steps --dry-run      # fix steps for open CVE tickets filed before 2.2.0; --for-real posts each once
sudo python3 -m json.tool "${E%.json}-tickets.json" | less   # today's ticket list (no jq here)
```

The domains lane's weekly lock-down ticket for IT (one per run, or a comment
on the open one when the list changed):

```bash
A=/var/lib/cti-agent/state/domains-$(date -u +%F)-actions.json
sudo cti-agent cti-jira --domains-actions "$A" --dry-run   # preview the ticket, changes nothing
```

`WRITE GATE CLOSED` in the output means `JIRA_ALLOW_CREATE` does not list the
project, so nothing is filed or commented. `MISSING` beside a permission means
the API account lacks it. With a scoped token, `JIRA_CLOUD_ID` must be set.

## 10. Heartbeat, board and memory

```bash
sudo cti-agent cti-budget status               # beats used, ceilings, cooldown
sudo cti-agent fleet-board tail 30             # last 30 board lines
sudo cti-agent fleet-board read @you           # lines addressed to the operator
sudo cti-agent fleet-db recent 20              # recent memories, open tasks, counts
sudo cti-agent fleet-db findings --priority Sev5
sudo cti-agent cti-kev --horizon 30            # KEV deadlines due in 30 days
sudo cti-agent fleet-config check              # fleet.d: typos, missing, wrong file, unloaded file, unquoted space, removable; never prints a value
sudo cti-agent cti-falcon --check              # CrowdStrike API client: token and the four Read scopes, counts only
sudo cti-agent cti-falcon --find-app chrome    # do we run it? hosts, versions, platforms (no host names)
sudo cti-agent cti-falcon --new-apps 1         # apps first seen today that the estate never had before
sudo cti-agent cti-falcon --fields             # field names of one Discover record, no values
sudo cti-agent cti-falcon --recheck --reports /var/lib/cti-agent/state --days 7 --state /var/lib/cti-agent/state/ioc-recheck.json --out /tmp/recheck.json   # last 7 days' indicators looked up again; records nothing without --save-state
sudo cti-agent cti-triage --show-input --message adv.txt   # what the reader would see; no model call
sudo cti-agent cti-triage --facts --message adv.txt        # reader + Falcon fact sheet; prints the model's cost
sudo cti-agent cti-triage --judge --message adv.txt        # reader, Falcon, then the judge: checked verdicts, sightings first
sudo cti-agent cti-triage --batch /var/lib/cti-agent/state/enriched-$(date +%F)-advisory-input.json --out /tmp/adv.json   # rerun the digest's triage
sudo cti-agent cti-podprobe --since 2026-11-02T10:00:00-0500 --to 2026-11-02T11:00:00-0500   # PoD Log API counts, read only
```

## 10a. Secrets and settings

Settings are in `/etc/cti-agent/fleet.d/`: `00-core.env` for what the lanes
share, `<lane>.env` for each lane's own. Each unit loads core, then its lane's
file. Secrets are systemd credentials, never in a settings file. Full detail:
RUNBOOK 11m, 11n, 11o. Coming from 1.x: the configuration guide's "Coming from
1.x".

```bash
sudo cti-agent fleet-config check               # typos, missing, wrong file, unloaded file, unquoted space, removable, secrets left in a file; never prints a value
sudo cti-agent fleet-config list --by-reader    # which programs read each setting
sudo cti-agent-secrets status                   # each secret and login: stored or not
sudo cti-agent-secrets set CLIENT_SECRET        # store or ROTATE one (typed, not echoed); the next run of every unit uses it
sudo cti-agent-secrets remove NAME              # delete a stored credential
sudo cti-agent-settings status                  # split into fleet.d? and any 1.x file left over (Coming from 1.x)
sudo cti-agent-onboard --dry-run                # which lanes run, which of their settings are empty, which secrets unstored
sudo cti-agent-onboard --for-real               # choose the lanes (FLEET_LANES), fill their settings, store their secrets
sudo cti-agent-doctor                           # is the box healthy? version, settings, units, timers, credentials
sudo cti-agent-update --rollback --dry-run      # what the snapshot from before the last update would put back (section 11)
journalctl -u 'cti-manual-*' -n 50              # hand runs (see below)
```

- **`cti-agent-secrets` is run with plain `sudo`**, not through
  `sudo cti-agent`. Credentials need systemd 254 or later; the installer warns
  if the box is older.
- **Hand runs:** `sudo cti-agent CMD` runs as a temporary systemd unit with the
  same files and grants as that command's timer. You see its output and exit
  code as usual; the journal records it as `cti-manual-*`, with who ran it.
- **Editing:** edit the file a setting belongs in (`file:` in
  `settings.manifest`). `fleet-config check` flags one the lane can't see
  under `IN THE WRONG FILE`, and a lane's setting left in core, still read,
  under `IN CORE`.

## 11. Updating the box

The whole loop, laptop to production, is two commands:

```bash
task ship                            # on the Mac: every check, then git push; any failure stops it
sudo cti-agent-update --for-real     # on the Fedora box: pull the kit, then install from it
```

Add `--dry-run` on the box first to see what is incoming. If gosec lags a Go
release, the Mac side is `GOSEC_GOTOOLCHAIN=go1.26.9 task ship` (Taskfile.yml
explains). An untagged push installs too, but the box then reports a version
like `1.5.2-3-gabc1234`; releases are tagged as in 11a. `man cti-agent-update`
has the details.

Run the installer from the kit checkout in `/root/cti-agent-kit`, never from a
personal home directory. Make it the first time (the repository is public, so
no key is needed):

```bash
sudo git clone https://github.com/zany2dmax/cti-agent.git /root/cti-agent-kit   # once
```

Then, each update is one command. It pulls the kit (and its tags), then runs the
installer from the updated kit, so the installer and the files it copies are the
same version:

```bash
sudo cti-agent-update --dry-run      # what is incoming; changes nothing
sudo cti-agent-update --for-real     # pull the kit, then install; keeps fleet.d, credentials and state
sudo cat /etc/cti-agent/version      # confirm: tag, commit, no -DIRTY
systemctl list-timers 'cti-agent-*'  # timers still scheduled
```

The update ends with `cti-agent-doctor`. Before installing it snapshots what the
install replaces (code, config, units, the kit's and source's commits, a copy of
`memory.db`) in `/var/lib/cti-agent-update/`, root only, the last three kept. A
failed install puts all of it back by itself. To undo one that installed but
misbehaves:

```bash
sudo cti-agent-update --rollback --dry-run    # what the latest snapshot would put back; changes nothing
sudo cti-agent-update --rollback --for-real   # put it back (refuses while a lane runs); memory.db is left as is
```

A tag that moved upstream stops the fetch: the updater prints the two
`git tag -d` commands that fix it, and runs neither.

A kit that is not root's alone stops the update too (from 2.2.0): a file or
folder in it, or a folder above it, that someone other than root owns or can
write. The updater runs nothing and prints the `chown` and `chmod` that fix
it; run those, or clone the kit again to `/root/cti-agent-kit`.

A new box: after the installer, `sudo cti-agent-onboard --dry-run`, then
`sudo cti-agent-onboard --for-real` (which lanes, their settings, their
secrets), then `sudo cti-agent-doctor`. Full walk-through: [INSTALL.md](INSTALL.md).

`cti-agent-update` is put on the box by the installer. The first time (or on a
box installed before it existed) run it by path:
`sudo /root/cti-agent-kit/fleet-kit/update-fedora.sh --for-real`. If its last
line says the kit is "not an exact release tag", the commit was pushed without
its tag: push the tag, then run it again.

Why not just `git pull` and the installer? There are two checkouts: this kit, and
the Go source under `/opt/cti-agent/agent` that the installer pulls itself. Nothing
else updates the kit, and the installer runs from it, so skipping that pull runs
last release's installer over this release's source.

Install a new domain inventory:

```bash
sudo install -o root -g ctiagent -m 0640 /tmp/domains.txt /etc/cti-agent/domains.txt
sudo cti-agent run-domains --dry-run
```

A website is retired or now redirects elsewhere. The domains lane only
reports it (WEBSITES). The one manual step is in Qualys WAS: delete the web
app, and delete or disable its scheduled scan. The next Friday run then closes
the app's Jira ticket by itself (needs `JIRA_ALLOW_CLOSE`). Confirm, and tidy:

```bash
sudo cti-agent cti-appscan --list-apps 2>&1 | grep -iE 'name-of-site'   # gone
sudo cti-agent fleet-owners rm id:123456   # its owners entry (harmless if left)
```

Keep the domain in `domains.txt` while you still own it.

Pause or resume one lane:

```bash
sudo systemctl disable --now cti-agent-domains.timer
sudo systemctl enable --now cti-agent-domains.timer
```

### 11a. Tag a release (the company GitHub copies it for you)

Development and releases live on your personal GitHub (`origin`). You never
push to the company GitHub: a workflow in the company repo
(`.github/workflows/sync-upstream.yml`) reads your personal repo every hour
from 17:00 to 01:00 UTC (noon to 8pm US Eastern in winter), copies any new
release tag (`v1.5`, `1.4.1`) to the company repo, creates a GitHub Release
from the tag, and starts `security-scan.yml` if that file exists. The personal
repo is public, so the workflow needs no personal login; it uses the company
secret `SYNC_PAT`.

Each release, on the Mac (after the work has run in production about a week
and you have decided the number):

```bash
gh auth switch --user <personal-account>   # the account that owns origin
git status                                 # clean, on main
# 1. CHANGELOG: "## Unreleased" -> "## 1.6.7", dated like the others; stamp line at the
#    top of this sheet -> "release 1.6.7 (YYYY-MM-DD)". Commit: "Release 1.6.7"
scripts/release-notes.sh 1.6.7             # 2. the notes the release will get
git tag -a 1.6.7 -m "Release 1.6.7"        # 3. tag first: ship checks the stamp against it
GOSEC_GOTOOLCHAIN=go1.26.9 task ship       #    checks, then pushes main (not tags)
git push origin 1.6.7                      # 4. the tag; its GitHub Release follows
```

Pushing the tag makes the **GitHub Release** on the personal repo
(`.github/workflows/release.yml`): titled with the tag, notes from that
version's CHANGELOG section, the version's SBOM attached
(`cti-agent-1.6.7.cdx.json`), Latest only for the highest version. A tag is
git's, a release is GitHub's page on top of it; the push alone never made one.
If the run fails (Actions, Release) it is almost always a heading that does not
match the tag: fix it, push `main`, then make it by hand. Backfill or retry:

```bash
gh workflow run release.yml --repo zany2dmax/cti-agent -f tag=1.6.7
```

The same command on a release that has no SBOM adds the SBOM (and nothing else).
Full steps and failures: RUNBOOK 11i.

For the company copy, wait for the next window, or run it now: company repo, Actions, "Sync
upstream releases", Run workflow (type the tag, or leave it blank for all new
tags). Check the result:

```bash
git ls-remote --tags origin 1.6.7                         # personal: the tag
gh release view 1.6.7 --repo zany2dmax/cti-agent          # personal: the release
gh release view 1.6.7 --repo <company-org>/cti-agent      # company, work account
```

Then update the box (section 11); it records the tag in
`/etc/cti-agent/version`.

Rules:

- **Never push `main` to the company repo, and never force-push there.** The
  workflow file lives only in the company repo; replacing its history deletes
  the workflow (this happened once). If it is missing, put
  `.github/workflows/sync-upstream.yml` back from `.fleet-local/` (your copy,
  not in git) and run it by hand once.
- After copying the tags, the workflow merges the newest one into the company
  `main` (a merge, never a force push), so scanners and tools that read `main`
  there see the release. The merge keeps the company repo's own
  `.github/workflows/` files. If it ever fails (a conflict, or branch
  protection blocking the `SYNC_PAT` push) the job fails visibly in the
  Actions tab and `main` stays as it was; the tags are already copied.
- **A pushed tag never moves.** A wrong tag that is only local:
  `git tag -d 1.6.7`, then tag again. Once pushed, cut the next version (e.g.
  `2.0.1`) instead: a moved tag stops every box's update, since
  `git fetch --tags` refuses to clobber it. RUNBOOK 11i has the ruleset that
  enforces this on GitHub.
- Workflow secrets (company repo, Settings, Secrets and variables, Actions):
  `SYNC_PAT` (a work-account token that can write contents and workflows) and,
  only if the personal repo ever goes private, `UPSTREAM_READ_TOKEN`.

## 12. Mail and Microsoft Graph

```bash
sudo cti-agent cti-mailer --check       # token, granted roles, version
sudo cti-agent cti-mailbox --dry-run    # cleanup plan; --for-real moves mail
```

`MISSING Mail.Read` or `MISSING Mail.Send` means the app registration lost a
permission or admin consent.

## 13. Troubleshooting

| Symptom | First thing to run |
|---|---|
| No daily email today | `journalctl -u cti-agent-digest.service --since today --no-pager` |
| A unit shows failed | `systemctl status <unit>`, then its journal |
| Heartbeat not running | `sudo cti-agent cti-budget status` (cooldown or ceiling?) |
| Doctor says `credentials` WARN/FAIL | `sudo cat /var/lib/cti-agent/reports/credcheck.txt`, then `sudo cti-agent run-credcheck` |
| Bad update | `sudo cti-agent-update --rollback --dry-run`, then `--for-real` (section 11) |
| "journal unavailable" in a hand-run alert | Expected: only the alert unit can read the journal |
| Patch Tuesday sources show 403 | Both article sites block the box: save the pages by hand (section 7a) |
| Domains report says lookups failed | `DOMAINS_DNS_SERVERS` in `fleet.d/domains.env`; outbound UDP/TCP 53 |
| Tickets missing from the daily | Section 9; look for `WRITE GATE CLOSED` |
| SELinux suspicion | `sudo ausearch -m avc -ts recent` |
| Outbound connectivity | `curl -sS -o /dev/null -w '%{http_code}\n' https://graph.microsoft.com` (any code = reachable) |

## 14. Help

```bash
man cti-agent            # the wrapper and the list of commands
man run-digest           # any command has a page
apropos cti-             # list them all
```
