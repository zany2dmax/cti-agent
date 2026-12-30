# What's new in Agent Fleet 2.3.0

**30 December 2026 | Covers everything since 2.2.0**

Agent Fleet 2.3.0 adds **one new lane and one new watch**. The new lane reads an outside assessor's monthly compromise-assessment deck, about 60 slides, and mails it as one page, with every number checked against CrowdStrike. The new watch reads Microsoft Defender for Cloud's security alerts every 15 minutes, so a High alert reaches the team with a ticket already open.

**Highlights**

- **The compromise assessment on one page.** One email per final deck: the risk level, what got better or worse, possible signs of compromise, and the ten things to do first. The full brief is attached.
- **Every number checked.** Each count in the deck is set beside what CrowdStrike says now. One that can't be matched or measured is said to be unknown, never fixed.
- **A top 10 chosen by AI and checked by code.** Optional. The email shows where a plain points score would have put each action.
- **Defender security alerts, every 15 minutes.** What happened, on which machine, whether that machine is also on an open attack path, and Microsoft's steps to fix it.
- **Alert tickets that close themselves.** One urgent ticket per resource per day, closed once a person has closed every alert on it in Defender.
- **A secret scan before every push.** The repository is public; now a gate looks for secrets in every commit.

**Upgrading from 2.2.0 needs nothing.** Everything new is off until you turn it on; see **Upgrading from 2.2.0** at the end.

---

## The compromise assessment on one page

An outside firm's monthly assessment is long, and few people read it end to end. The new **assess** lane looks for the deck on SharePoint every day, read-only, and sends one email when a final one appears. Drafts are left alone, and a deck is mailed again only if its content changes.

**The email** is about one screen:

- the assessor's risk level, and open findings by severity against last month;
- the biggest changes, better and worse;
- possible signs of compromise, whatever severity the assessor gave them;
- the ten things to do first;
- how the deck's numbers compare with CrowdStrike now, and any problems in the deck itself.

**The attached brief** has every finding, every trend table and every number with the CrowdStrike rule it was matched to. Both carry counts only: no host or user names. The deck itself never leaves the box.

**The deck is checked against itself.** The lane reports a printed change that doesn't match its numbers, a number word that disagrees with its digits ("Five (7)"), and anything it could not read. It never guesses.

**The deck is checked against CrowdStrike**, with the same read-only API client advisory triage uses: cloud rules, SaaS checks, open vulnerabilities and managed hosts. Findings are matched to rules by their wording, never by their count. "Not matched" and "not measured" mean nobody knows. If CrowdStrike is down, the email still goes out and says so.

### How the top 10 is chosen

Findings that one piece of work would fix become one action. Code scores each action on severity, exposure, signs of compromise and known-exploited vulnerabilities. An action CrowdStrike already reads as fully clear is left out, and named.

With `ASSESS_MODEL` set, a model with no tools then picks and orders ten of the 40 best, and says why. It sees counts and short summaries, not the scores. Code drops any pick or reason the facts don't support, and always keeps compromised passwords and suspicious inbox rules in the list. The email shows each action's place by points and what points alone would have chosen, so the AI's effect is always visible. With no model, or if it fails, the points decide and the email says so.

**No tickets yet.** The list says "not filed". Filing the ten as Jira tickets comes next.

---

## Defender for Cloud security alerts

2.2.0 brought Defender's attack paths: what *could* be attacked. 2.3.0 adds its **security alerts**: what *may be happening now*. Until now those reached people only through Microsoft's own email and a forward by hand.

`run-defender --alerts` reads the alerts every 15 minutes and mails `DEFENDER_TO` when a High one is new, reopened or closed in Defender. Each alert says:

- what Microsoft says happened, on which resource, and when;
- **whether the machine is also on an open attack path**, in bold, because that is the worst case;
- the machine's OS, power state and owner tag;
- Microsoft's remediation steps, and a link to the alert.

**Tickets.** One urgent Jira ticket per resource per day; later alerts on it that day are comments. When someone has resolved or dismissed every alert on the ticket in Defender, the fleet closes it, if the project is in `JIRA_ALLOW_CLOSE`. An alert is never treated as closed just because Defender stopped listing it.

Microsoft hides some details of an alert from an app like this one. The report says when it has, and links to the portal.

---

## Security

- **A secret scan gate.** `task secrets` (gitleaks) runs in `task check` and `task ship`, over every commit on the branch, uncommitted changes and new files. A first scan of the whole history found no real secret.
- **Both new readers are read-only**, and what they read is treated as hostile. [SECURITY.md](../SECURITY.md) covers the assessor's deck, the model that ranks it, and alert text an attacker may have written.

---

## Upgrading from 2.2.0

**1. Update.**

```bash
sudo cti-agent-update --for-real
```

The updater now enforces the check 2.2.0 installed: the kit, and every folder above it, must be root's alone. If it refuses, it names the folder and prints the fix.

**2. Defender security alerts (optional; needs the defender lane working).** The new second line of the check must say OK:

```bash
sudo cti-agent cti-defender --check
```

```bash
sudo cti-agent run-defender --alerts --dry-run
```

```bash
sudo systemctl enable --now cti-agent-defender-alerts.timer
```

To let the fleet close alert tickets, add the Defender project to `JIRA_ALLOW_CLOSE` and set `JIRA_CLOSE_TRANSITION`. Keep forwarding Microsoft's email by hand for two weeks and compare before you stop.

**3. The assess lane (optional).** Give the fleet's Graph app read access to the assessor's SharePoint site (`Sites.Selected`). In `fleet.d/assess.env`, set `ASSESS_DRIVE_ID`, `ASSESS_FOLDER`, `ASSESS_TO` and `ASSESS_ALLOW_TO`. For the AI ranking, also set `ASSESS_MODEL=sonnet`.

For the CrowdStrike comparison, tick **Read** for Cloud Security API Detections, SaaS Security and Vulnerabilities on the API client you already have. Then:

```bash
sudo cti-agent cti-assess --check
```

```bash
sudo cti-agent run-assess --dry-run
```

```bash
sudo cti-agent run-assess --to-dev
```

Once you have read both, add `assess` to `FLEET_LANES` in `00-core.env` and turn it on:

```bash
sudo systemctl enable --now cti-agent-assess.timer
```

The first real run mails only the newest deck. The lane guide, [docs/lanes/assess.md](lanes/assess.md), has every step.

**4. Check the settings.**

```bash
sudo cti-agent fleet-config check
```

**On a development machine,** install gitleaks (`brew install gitleaks`), or `task ship` stops at the secret scan.

Every change, with its own upgrade note, is in the CHANGELOG under 2.3.0.
