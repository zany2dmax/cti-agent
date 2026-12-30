---
title: "Agent Fleet: the manual"
subtitle: "Scheduled lanes for a team's recurring chores, and the security and mail lanes it ships with"
---

# Agent Fleet: the manual

Everything about the fleet, in one place: what it is, how it is built and
kept safe, how to install and run it, each lane, the day-to-day commands, and
how to make it your own team's. The lanes described here are the security
lanes the fleet ships with (the worked example of what a fleet does), plus the
Proton and personal mail lanes. On GitHub this page is the table of contents. `task
manual:pdf` builds the whole manual into `MANUAL.pdf`, sized to read on a
tablet.

Each chapter is one of the repository's own documents, pulled in as it
stands. Nothing here is a copy, so the manual can't drift from the docs.
[docs/manual.md](docs/manual.md) explains how it is built.

Four documents are left out because they are short versions of chapters that
are here in full: the [README](README.md), the install walk-through
([INSTALL.md](INSTALL.md)), the [cheat sheet](CHEATSHEET.md), which has its own
PDF, and the generated lane list ([docs/lanes.md](docs/lanes.md)).

## Part I. What the fleet is

What a fleet is, what the security lanes it ships with do, and why it is
shaped the way it is.

- [What the security lanes do](LANES.md)
- [Architecture: how it works, and why](ARCHITECTURE.md)

<!-- include: LANES.md -->
<!-- include: ARCHITECTURE.md -->

## Part II. The pictures

### The architecture

One box, one organization. Deterministic lanes do the work; one model-driven
beat supervises them, and mail leaves only through the mailer's allowlists.

![The architecture](docs/diagrams/architecture.svg)

### The guardrails around the model

The check-in beat is the only part of the fleet a model drives. Each ring
around it is enforced by code it can't change, before, during and after each
beat.

![Guardrails around the model](docs/diagrams/guardrails.svg)

### Secrets and systemd credentials

No secret is in a settings file. Each unit imports only the secrets its
programs read, as files, never as environment.

![Secrets and systemd credentials](docs/diagrams/secrets.svg)

### Data and trust boundaries

Untrusted input is checked, redacted and decided in code; output leaves only
through gated, allowlisted channels, and is written to the audit trail.

![Data and trust boundaries](docs/diagrams/trust.svg)

## Part III. Security

The threat model, every control, and what it does not protect against.

- [Security](SECURITY.md)

<!-- include: SECURITY.md -->

## Part IV. Installing and configuring

From a clean box to a healthy one, and every setting.

- [Setting up: vendor accounts, the install, the timers](docs/guides/setup.md)
- [Configuring: settings, secrets, the org pack](docs/guides/configuration.md)
- [Where the fleet is installed](docs/layout.md)
- [The org pack](docs/org-pack.md)

<!-- include: docs/guides/setup.md -->
<!-- include: docs/guides/configuration.md -->
<!-- include: docs/layout.md -->
<!-- include: docs/org-pack.md -->

## Part V. The lanes

The operating guide for each lane that needs one, then the manifest every
lane is declared in.

- [The application-security lanes](docs/lanes/appscan.md)
- [The domains lane](docs/lanes/domains.md)
- [The Patch Tuesday lane](docs/lanes/patchtuesday.md)
- [The mailbox cleanup lane](docs/lanes/mailbox.md)
- [Advisory triage](docs/lanes/triage.md)
- [The proton lane](docs/lanes/proton.md)
- [The personal mail lanes](docs/lanes/mailbrief.md)
- [The defender lane](docs/lanes/defender.md)
- [The assess lane](docs/lanes/assess.md)
- [The lane manifest](docs/lane-manifest.md)

<!-- include: docs/lanes/appscan.md -->
<!-- include: docs/lanes/domains.md -->
<!-- include: docs/lanes/patchtuesday.md -->
<!-- include: docs/lanes/mailbox.md -->
<!-- include: docs/lanes/triage.md -->
<!-- include: docs/lanes/proton.md -->
<!-- include: docs/lanes/mailbrief.md -->
<!-- include: docs/lanes/defender.md -->
<!-- include: docs/lanes/assess.md -->
<!-- include: docs/lane-manifest.md -->

## Part VI. Running it

The box day to day, and the full command and settings reference.

- [Operating the fleet](docs/guides/operations.md)
- [The fleet reference](fleet-kit/README.md)

<!-- include: docs/guides/operations.md -->
<!-- include: fleet-kit/README.md -->

## Part VII. Changing it

Making the fleet an organization's own, building on it, and releasing it.

- [Forking the fleet](FORKING.md)
- [Contributing](CONTRIBUTING.md)
- [Developing and releasing](docs/guides/development.md)
- [Interfaces: putting another vendor behind one](INTERFACES.md)

<!-- include: FORKING.md -->
<!-- include: CONTRIBUTING.md -->
<!-- include: docs/guides/development.md -->
<!-- include: INTERFACES.md -->

## Appendices

- [What is new in this release](CHANGELOG.md): the latest release's section
- [The RUNBOOK's section numbers](RUNBOOK.md), for "RUNBOOK 11n" in a message

<!-- include: release-notes -->
<!-- include: RUNBOOK.md -->
