# Configuring the fleet

Where the settings live (`/etc/cti-agent/fleet.d/`, one file per lane), how
secrets are stored as systemd credentials, and the org pack.
[lanes.md](../lanes.md) lists each lane's own settings and secrets.

Moved here from the RUNBOOK. Each section keeps its number, so a "RUNBOOK 11n"
pointer still names it.

- [4. Configuration](#4-configuration)
- [11m. Checking the settings](#11m-checking-the-settings)
- [11n. Secrets in systemd credentials](#11n-secrets-in-systemd-credentials)
- [11o. Settings per lane](#11o-settings-per-lane)
- [Coming from 1.x](#coming-from-1x)
- [11p. The org pack](#11p-the-org-pack)

---

## 4. Configuration

In production the settings are in `/etc/cti-agent/fleet.d/`: `00-core.env`
for what the lanes share, and `<lane>.env` for each lane's own (11o). In a
checkout they are in `.env`. Each systemd unit loads core, then its lane's
file. The `cti-agent` wrapper gives a run by hand the same files, as the
service account, before starting any command (Python lanes and `fleet-db`
included). `FLEET_ENV_FILES` is the list a run loads, core first; every Go
command reads it through `internal/fleetenv`. `export KEY=value` and
`KEY=value` both work. Secrets are never in these files: they are systemd
credentials (11n). The secrets in the tables below are stored with
`sudo cti-agent-secrets set NAME`.

On a new box `00-core.env` sets only six settings (`FLEET_HOME`,
`CTI_AGENT_DIR`, `REPORT_PATH`, `FLEET_FEEDS`, `FLEET_ORG`,
`FLEET_USER_AGENT`). The rest are commented out with their defaults, and
`cti-agent-onboard` uncomments what the chosen lanes need. An existing box's
file is not changed.

### Microsoft Graph — required by the lanes that read or send M365 mail

| Variable | Purpose |
|---|---|
| `TENANT_ID` | Entra tenant ID |
| `CLIENT_ID` | App registration client ID |
| `CLIENT_SECRET` | App registration client secret |
| `GRAPH_MAILBOX` | Mailbox to read, e.g. `threatintel@example.com`. **Required when such a lane runs; no default** |
| `GRAPH_FOLDER` | Folder to read, default `inbox` |
| `GRAPH_LOOKBACK_HOURS` | How far back to read messages, default 24 |
| `DIGEST_SKIP_SUBJECTS` | Optional. Comma-separated, case-insensitive subject substrings the daily reads no CVEs from. Unset = Qualys's weekly "Latest Vulnerabilities Added to the Knowledge Base" (thousands of CVEs that describe the scanner, not our estate; it stalled the 2026-11-02 daily). Empty = skip nothing. Skipped mail is logged by subject and left in the mailbox |

There is deliberately no default mailbox. A hardcoded fallback once shipped one
organisation's internal distribution list as everyone else's default, and an
unconfigured install read that mailbox instead of refusing to start.

### Vulnerability scanner

| Variable | Purpose |
|---|---|
| `LOOKUP_PROVIDER` | `qualys`, `crowdstrike`, or `none`/`noop` |
| `QUALYS_BASE_URL` | Qualys API base URL, required when `LOOKUP_PROVIDER=qualys` |
| `QUALYS_USERNAME` | Qualys username, same condition |
| `QUALYS_PASSWORD` | Qualys password, same condition |
| `QUALYS_KB_CACHE` | Local JSON cache path for the CVE→QID map. QID titles live beside it in `<path>.titles.json`. Unset: `$FLEET_HOME/state/qualys_kb_cache.json` |
| `QUALYS_KB_MAX_AGE_HOURS` | Hours before the cache refreshes, default 168 |
| `QUALYS_TAG_IDS` | Qualys tag IDs, comma-separated, in `00-core.env`. Every Host Detection lookup (tickets, briefs, Patch Tuesday) counts only hosts with one of these tags. A tag name is refused. Unset: every host |
| `QUALYS_TAG_LABEL` | The scope's name in tickets' "Hosts counted" row and the start-up log, e.g. `Cloud Agent`. Unset: the tag IDs are named |

A command only fails on the credentials it actually uses: `cti-mailbox` never
asks for Qualys settings, and `cti-patchtuesday` never asks for Graph ones. A
missing-variable list that names irrelevant settings sends the reader to the
wrong file, so each command validates its own needs. `task test:env` is the
regression test.

### Paths, recipients and content

| Variable | Purpose |
|---|---|
| `FLEET_HOME` | Fleet state directory. Also where the processed-message log and release manifests live |
| `REPORT_PATH` | Markdown output file for the agent |
| `DIGEST_TO` | Digest recipients, comma-separated. No default |
| `VM_ALLOW_TO` | Recipient allowlist enforced in code; anything outside it needs `--approve`. Named `FLEET_ALLOW_TO` before 1.3.1; the old name is still read, and both set to different lists refuses to send |
| `WAS_TO` | Application-security report recipients — the people who own application code, not the people who patch servers. No default |
| `WAS_ALLOW_TO` | Allowlist for `WAS_TO`. **Fail-closed and separate from `VM_ALLOW_TO`:** with either variable unset, `cti-mailer --lane was` refuses and names the one that is missing. `--approve` does not override an empty list. An allowlist may reference another by name (`PT_ALLOW_TO=$VM_ALLOW_TO,extra@example.com`); wildcards are refused |
| `FLEET_OPERATOR_EMAIL` | Where the orchestrator escalates and where failure alerts go. Pre-approved. Comma-separated for more than one operator (people, not a distribution list); a typo is not caught by the allowlist, because the operator is always allowed |
| `FLEET_DEV_EMAIL` | Development only: where `--to-dev` sends a test (never CC'd, subject `[DEV TEST] ...`). Accepted by `cti-mailer`, `cti-alert` and the `run-digest`, `run-patchtuesday`, `run-appscan`, `run-appowners`, `run-domains`, `run-vmscan`, `run-supplier`, `run-mailbrief`, `run-defender`, `run-assess` and `run-iocrecheck` runners; a runner test send records nothing, files no tickets and advances no baseline. Nothing scheduled uses it |
| `CTI_REPLY_MAILBOX` | Mailbox you reply into; defaults to `GRAPH_MAILBOX` |
| `REPORT_HOSTNAMES` | Hostname disclosure: `full` (default), `redact`, `count`. `run-digest` always uses `count` for the report it mails. [Section 13](operations.md#13-report-sensitivity) |
| `REPORT_REDACTION_SALT` | Private, stable salt for hostname pseudonyms |
| `FLEET_ORG` | Organisation name used in email copy, default `Security` |
| `FLEET_ATTRIBUTION` / `FLEET_REPO_URL` | Credit line at the foot of the digest, the Patch Tuesday synopsis, the AppSec weekly and the application-owner emails. Both unset means the lane's plain "Generated by" line |
| `FLEET_TIMEZONE` | Timezone for the "was anything processed today" check |

### Enrichment and the fleet

| Variable | Purpose |
|---|---|
| `NVD_API_KEY` | Free NVD key. Without it enrichment is 10x slower |
| `FLEET_USER_AGENT` | User-Agent sent to NVD, EPSS, CISA, advisory feeds, Microsoft and the domains web check. `GRAPH_MAILBOX` is appended as the contact unless the value has its own `(...)` comment |
| `FLEET_PROCESSED_LOG` | Where the agent records which messages it read. Defaults to `$FLEET_HOME/state/processed-messages.json`. **This file is mailbox cleanup's entire authority to move anything** — no entry, no move. A `run-digest` dry run or test send sets its own, under `dryrun/digest-<kind>/` |
| `FLEET_LOCK_WAIT_SECONDS` | How long a real `run-digest`, `run-appscan`, `run-domains`, `run-supplier`, `run-appowners`, `run-vmscan`, `run-patchtuesday`, `run-mailbrief`, `run-defender`, `run-assess` or `run-iocrecheck` waits for another run of its lane (the lane lock, `state/locks/<lane>.lock`) before failing (or, past a rehearsal still running, going ahead with a warning). Default 600. A dry run or test send never waits: it refuses with exit 75 |
| `MAILBOX_SELF_MIN_AGE_HOURS` | How long the fleet's own reports stay in the inbox before cleanup archives them. Default 168 (a week); 0 archives on sight; must be less than `MAILBOX_LOOKBACK_HOURS` |
| `MAILBOX_DIGEST_SENDERS` | The quarantine digest's sending address(es), exactly. A digest holding nothing the fleet reads goes to Deleted Items; one holding mail from Qualys or `MAILBOX_FEED_SENDERS` stays a week and the operator is alerted to release it. Blank: rule off |
| `MAILBOX_FEED_SENDERS` | The senders the fleet reads besides Qualys (newsletters, advisory lists): `name@example.com` exactly or `@example.com` for a domain |
| `MAILBOX_TEAM_SENDERS` | Who may mail a CVE in to be checked: each CVE in authenticated mail from them is looked up and listed under "Asked about" in the next daily, whatever its severity. Same format; a message naming more than 5 CVEs asks about none. Unset: the mailbox's own domain; `none`: off. "Authenticated" includes Exchange's internal stamp, which a connector of type OnPremises (or with TreatMessagesAsInternal) also puts on mail it relays - keep third-party gateways as Partner connectors |
| `FLEET_MAILBOX_BACKLOG_THRESHOLD` | Report when this many inbox messages have no processing record, default 25 |
| `MAILBOX_STALE_DAYS` | Inbox mail older than this many days that no rule moved goes to `MAILBOX_STALE_FOLDER`. Default 30; 0 turns the sweep off; must be longer than `MAILBOX_LOOKBACK_HOURS` |
| `MAILBOX_STALE_FOLDER` | The folder under the inbox the sweep moves into, created on first use. Default `Unhandled` |
| `MAILBOX_STALE_MAX` | The most messages one cleanup run sweeps, 1-5000. Default 200 |
| `AUDIT_DIR` | Where the audit trail is written. Default `/var/log/cti-agent`; `off` discards it (tests and development only). See [11l](operations.md#11l-the-audit-trail) |
| `AUDIT_RETAIN_DAYS` | Audit files older than this many days are deleted by the daily mailbox cleanup. Default 120 |
| `AUDIT_SYSLOG_ADDR` | `host:port` of a syslog collector to forward each audit line to, as well as the file. Unset: no forwarding |
| `AUDIT_SYSLOG_PROTO` | `tls` (default; verifies certificate and host name), `tcp` or `udp`. The last two are unencrypted and allowed only to a collector on this host |
| `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN` | For the orchestrator heartbeat, advisory triage, and mailbrief when `MAILBRIEF_PROVIDER=claude` |
| `FLEET_BUDGET_*` | Quota ceilings for the heartbeat. See [fleet-kit/README.md → Quota ceilings](../../fleet-kit/README.md#8-quota-ceilings) |
| `JIRA_PRIORITY_CRITICAL`, `_HIGH`, `_MEDIUM`, `_LOW` | In `00-core.env`: the project's priority name for each of the fleet's four ticket tiers. Unset: that tier is filed with the project's default. See [Ticket priority](operations.md#ticket-priority-optional) |
| `JIRA_PRIORITY_RAISE` | 1 (default): the fleet raises a priority it set when the finding gets worse; 0: never |

### Proton Mail Bridge (proton, mailbrief, mailclean)

These live in `00-core.env`, because three lanes read them. Bridge runs on the
box as its own service; [docs/lanes/proton.md](../lanes/proton.md) has the
setup.

| Variable | Purpose |
|---|---|
| `PROTON_BRIDGE_ADDR` | Bridge's IMAP address. A loopback IP only, e.g. `127.0.0.1:1143` |
| `PROTON_BRIDGE_SECURITY` | `starttls` (default) or `ssl`, as Bridge's IMAP setting says |
| `PROTON_BRIDGE_CERT` | Bridge's own certificate, pinned. Default `/etc/cti-agent/proton-bridge.pem` |
| `PROTON_FOLDER` | The folder to read, as Bridge names it (`INBOX`, `Folders/<name>`, `Labels/<name>`). ASCII only |
| `PROTON_AUTHSERV_ID` | Whose Authentication-Results headers are believed. Default `mail.protonmail.ch` |
| `PROTON_SMTP_ADDR` | Bridge's SMTP address, which the mailbrief rollup is sent through. Loopback only. Default `127.0.0.1:1025` |
| `PROTON_SMTP_SECURITY` | `starttls` (default) or `ssl` |
| `PROTON_BRIDGE_USER` | Secret. Bridge's IMAP user name for the account |
| `PROTON_BRIDGE_PASSWORD` | Secret. The mailbox password Bridge shows, never the Proton account password |

The full annotated reference, including every fleet-only setting, is
[fleet-kit/README.md → Configuration reference](../../fleet-kit/README.md#configuration-reference).
The files in `fleet-kit/fleet/fleet.d.example/` are the authoritative list,
one per lane, as a box keeps them.

---

## 11m. Checking the settings

The fleet has about 230 settings. `fleet-config` shows what the files hold,
which program reads each setting, and what is wrong. It never prints a value:

```bash
sudo cti-agent fleet-config check
sudo cti-agent fleet-config list --by-reader
```

`check` reports:

| Heading | What to do |
|---|---|
| `MISSING` | A required setting that's unset or empty. Set it. |
| `NOT READ BY ANY CODE` | A typo (it suggests the nearest name) or a leftover. Fix or remove it. |
| `SET MORE THAN ONCE` | The last line wins. Keep one. |
| `NOT A SETTING` | Line numbers that aren't `KEY=value`. |
| `REFERENCES THAT EXPAND TO NOTHING` | A `$NAME` in a value whose key isn't set above that line. Bash reads the file top to bottom, so it expands to nothing. Move the helper up, or set it. |
| `HELPERS` | Keys no code reads that other settings use as `$NAME` (a team list added to several address lists, say). Not a problem. |
| `EQUAL TO THE DEFAULT` / `SET TO NOTHING` | Can be removed: the code does the same without them. |
| `IN THE WRONG FILE` | A setting in a file its lane does not load, so the lane never sees it. Move it to the file `settings.manifest` names. |
| `IN CORE, BELONGS IN A LANE'S FILE` | Still read, but every lane sees it. Move it to its lane's file. |
| A secret or login in a file | Secrets and logins are systemd credentials (11n). Store it with `sudo cti-agent-secrets set NAME` and delete the line. |
| `NO UNIT LOADS IT` | A file in `fleet.d/` no installed unit names in `EnvironmentFile=`, so nothing in it is set. Named once, with the nearest loaded file ("did you mean"); its settings are left out of the other checks. Rename or move it. |
| `UNQUOTED SPACE` | A value with a space and no quotes: bash runs the word after the space as a command, and the unit reads a different value. Quote the whole value. |

It checks every file in `fleet.d/`. It exits 1 only for the problems
(missing, unknown, set twice, not a setting, references that expand to
nothing, a file no unit loads, an unquoted space), so it can gate an install. Removable
settings aren't problems.

**Where its knowledge comes from.** `/opt/cti-agent/settings.manifest`, built
from the code by `scripts/settings-manifest`. Every key in the code and in
the example settings is listed, with the programs that read it and the
`fleet.d` file it belongs in. For Go, that
includes every command that imports the package reading it. A test fails the
build if the manifest drifts from the code. Kept by hand in that file: which
keys are secrets, when a key is required, and a default the scanner can't
see. After changing what the code reads:

```bash
scripts/settings-manifest --write
git diff fleet-kit/fleet/settings.manifest
```

---

## 11n. Secrets in systemd credentials

Secrets are never in a settings file. Each one is a systemd credential:

- **Encrypted store.** Each secret is encrypted to this machine (its TPM where
  it has one) in `/etc/credstore.encrypted/NAME`.
- **Per-unit grants.** Each unit imports only the secrets its programs read.
  The `ImportCredential=` lines in each unit are generated from
  `settings.manifest`.
- **Files, not environment.** systemd decrypts a unit's secrets, for that run
  only, into a private folder the programs read. No environment holds them,
  so a lane's children do not inherit them.
- **Hand runs.** `sudo cti-agent CMD` runs as a temporary systemd unit with
  the same grants as the command's timer. You see its output as usual, its
  exit code comes back, and the journal records it as `cti-manual-*`, with who
  ran it.

**Needs:** systemd 254 or later. The installer warns if the box is older, or
if a test transient unit refuses `ImportCredential=`. The model token must be
`ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN`.

**Storing and checking.** None of these prints a value:

```bash
sudo cti-agent-secrets status        # each secret: stored or not
sudo cti-agent-secrets set NAME      # store one, typed (not echoed) or piped
sudo cti-agent-secrets remove NAME   # delete a stored credential
```

`cti-agent-onboard` stores the secrets a chosen lane needs. After storing
one, check the lanes that use it. Each hand run below goes through systemd
with its timer's grants:

```bash
sudo cti-agent cti-mailer --check
sudo cti-agent cti-jira --check
sudo cti-agent run-digest daily --dry-run
sudo cti-agent run-vmscan --dry-run
sudo cti-agent run-supplier --dry-run
sudo cti-agent run-domains --dry-run
sudo cti-agent run-checkin --dry-run
sudo cti-agent cti-defender --check
sudo cti-agent run-defender --dry-run
sudo cti-agent cti-assess --check
```

`journalctl -u 'cti-manual-*' -n 50` shows each one.

**The login halves are credentials too.** A secret is only half a login. Its
client ID, username or API host (`TENANT_ID`, `CLIENT_ID`, `QUALYS_USERNAME`,
`QUALYS_BASE_URL`, `JIRA_EMAIL`, `JIRA_BASE_URL`, `JIRA_CLOUD_ID`,
`FALCON_CLIENT_ID`, `FALCON_BASE_URL`, `DEFENDER_CLIENT_ID`, `POD_CLUSTER_ID`) is marked
`credential: yes` in `settings.manifest`. It is stored the same way, and only
the units that get the secret get it.

**Rotating a secret** (a new Graph client secret, say):
`sudo cti-agent-secrets set CLIENT_SECRET`. The next run of every unit uses
it. No settings edit and no restart.

**What each unit gets.** The grants are generated, so the lists are wider
than strictly needed. A program counts as reading a secret if it could, such
as `cti-mailer`'s `--check` table naming the model token, and a runner gets
the secrets of every program it calls. Wider is safe: a lane never lacks a
secret it needs. Narrowing the lists is later work.

---

## 11o. Settings per lane

The ordinary settings (recipients, allowlists, paths, schedules and
switches) are split per lane:

```
/etc/cti-agent/fleet.d/00-core.env     what several lanes read
/etc/cti-agent/fleet.d/<lane>.env      what only that lane reads
```

- **Units.** Each unit loads core, then its own file. The check-in loads every
  file, because its job is to run every lane's checks.
- **Hand runs.** A hand run of a runner loads exactly its unit's files. Any
  other hand run loads them all. `FLEET_ENV_FILES` is the list a run loads.
- **Plain files.** They are plain text, `0640 root:ctiagent`. Edit them with
  `sudo vi`.

**Which file a setting goes in** is `file:` in `settings.manifest`, generated
from the code:
- **The intent** comes from a rule on the name (`SUPPLIER_*` to supplier,
  `DOM_*` and `DOMAINS_*` to domains, `CHECKIN_*` to checkin, and so on), or a
  hand-kept `lane:`.
- **The check:** a setting stays in its lane's file only if no program outside
  that lane could read it. Otherwise it goes to core, and `file-why:` says why.

Core is large, because programs that every lane runs read many settings (a
new box's example sets only six of them; the rest are commented out until
onboard needs them). The lane files hold what truly belongs to one lane. The shared ones, such as
`FLEET_OPERATOR_EMAIL`, `FLEET_DEV_EMAIL`, the mailbox and the paths, are in
core.

**`$NAME` across files.** A setting may use `$NAME` only from its own file or
from core: a lane never loads another lane's file, so the value would be
empty. For a list several lanes share (a team, say), use a helper, a name no
code reads, in core.

**Editing.** Edit the file the setting belongs in, then run
`sudo cti-agent fleet-config check`. It flags a setting put in the wrong file
(`IN THE WRONG FILE`) and a `$NAME` its lane doesn't load (`REFERENCES THAT
EXPAND TO NOTHING`). A new setting's file is in `settings.manifest` (`file:`).
Then run the lane's dry run (as in 11n).

---

## Coming from 1.x

A 1.x box kept every setting and secret in one file, `/etc/cti-agent/fleet.env`.
Nothing in 2.0 reads it. The first update to 2.0 stops before it installs
anything of 2.0: it installs only the two conversion tools, makes the old
file root-only, and prints these steps. Convert it, then run
`sudo cti-agent-update --for-real` again. Neither step prints a value:

1. **Secrets.** `sudo cti-agent-secrets import --dry-run`, then
   `sudo cti-agent-secrets import`. It stores each secret and login the file
   holds as a credential (11n). Delete their lines from the file.
2. **Settings.** `sudo cti-agent-settings split --dry-run`, then
   `sudo cti-agent-settings split --for-real`. It writes `fleet.d/` (11o),
   keeping every line and the comments above it, and moves the old file
   aside, root-only. It refuses while a secret is still in the file.

Then run the update again, `sudo cti-agent fleet-config check`, and each
lane's dry run (11n). A file left over after that (`cti-agent-doctor`,
`fleet-config check` and the installer report one) is root-only and read by
nothing: once every secret in it is stored, delete it.
`sudo cti-agent-settings status` shows where a box stands. The man pages
cti-agent-secrets(1) and cti-agent-settings(1) have the details.

---

## 11p. The org pack

What this organization adds to the orchestrator's instructions, the four
agent prompts and the skills goes in an org pack, not in edits to the
installed files. The installer adds the pack's notes after the core text on
every install and update, so the notes survive updates and the core rules
still apply. [docs/org-pack.md](../org-pack.md) has the layout, the rules
the installer checks, and how to move existing edits into a pack.

On this box (installed from an upstream clone) the pack is
`/etc/cti-agent/org/`, owned by root. A fork commits it as `org/` instead.
Start from `examples/org-pack/`.

The installer refuses to go on when the pack is not root-owned, holds a
symlink or a file it does not know, or reuses a core skill's name. Check a
pack before installing:

```bash
sudo /root/cti-agent-kit/fleet-kit/bin/org-pack check /etc/cti-agent/org /root/cti-agent-kit/fleet-kit/fleet --root-owned
```

**`VMSCAN_GAP_TEAMS`** came with the pack: who the VM scan report asks about
unscanned networks used to be fixed text ("the network and M&A teams") and is
now this setting, default the network team. Set it in
`/etc/cti-agent/fleet.d/vmscan.env` to keep the old wording:

```
VMSCAN_GAP_TEAMS="network and M&A teams"
```
