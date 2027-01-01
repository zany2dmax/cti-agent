# What's new in Agent Fleet 2.4.0

**1 January 2027 | Covers everything since 2.3.0**

Agent Fleet 2.4.0 turns findings into **work the right people can start on**. The compromise assessment's top 10 becomes Jira tickets. Every remediation ticket goes straight to the help desk's own queue. The AppSec report grades each website's TLS. A security review of everything added since 2.0 led to fixes across the fleet.

**Highlights**

- **Tickets for the compromise assessment.** One per action on the top 10: what to do, why, the assessor's counts and CrowdStrike's count now. The next deck that lists it again adds a comment, not a second ticket.
- **The full brief as a PDF,** for readers who can't open the HTML one, and a link to the deck in SharePoint.
- **`Security-Remediation` on every remediation ticket,** so the help desk can filter a queue on it and skip triage.
- **A TLS grade for every website,** from Qualys SSL Labs, in the Friday AppSec report and each owner's email.
- **Indicator sightings you can act on.** When one of our computers has contacted something an advisory names, the alert now says what the advisory calls it, and the fleet may no longer dismiss a batch as noise. Each run first proves its lookups work.
- **Security fixes,** the most important being that `cti-agent-update` runs exactly the kit it checked, and that units import fewer secrets.

## Good to know

- **Don't rely on "not seen" in an advisory report before 30 December 2026.** Until then every indicator lookup in CrowdStrike came back as zero, whatever the truth. The lookups work now, and each run checks that they do.
- **Open vulnerabilities get no assessment ticket.** The CVE tickets cover them, so a top 10 can mean nine tickets.
- **The fleet never closes an assessment ticket.** People do. Check new ones against work already open: the fleet does not look for overlap with tickets it did not file.
- **Names are replaced where they are recognized.** A plain name in letters only can still pass into a ticket or the email.
- **A wrong `QUALYS_TAG_IDS` changes no ticket.** When the scope matches no host on any ticket, the operator is emailed instead.
- **From 2.3.1:** the VM scan report uses Qualys's current scan APIs. The versions it used before were retired in December 2026.

## Upgrading

Rerun the installer. Nothing optional is on until you set it.

**Advisory triage (do this if you use it).** Set `TRIAGE_CANARY` in `/etc/cti-agent/fleet.d/digest.env` to a domain your computers contact every day, such as `login.microsoftonline.com`. Then rehearse the re-check, which sends nothing:

```bash
sudo cti-agent run-iocrecheck --dry-run
```

**Assessment tickets (optional).** Set `ASSESS_TICKETS=1` in `/etc/cti-agent/fleet.d/assess.env`, then read every ticket it would file. This files none:

```bash
sudo cti-agent run-assess --to-dev
```

**TLS grades (optional).** Set `APPSCAN_SSLLABS_EMAIL` in `00-core.env` to a work address, then follow [the AppSec lane](lanes/appscan.md#tls-grades-from-qualys-ssl-labs).

**Tickets already open** don't get the new label from the fleet. Add it once with a bulk change in Jira.

The [CHANGELOG](../CHANGELOG.md) has every change.
