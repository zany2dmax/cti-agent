---
title: "Agent Fleet: the manual"
subtitle: "Scheduled lanes for a team's recurring chores, and the security lanes it ships with"
---

# Agent Fleet: the manual

Everything about the fleet, in one place: what it is, how it is built and
kept safe, how to install and run it, each lane, the day-to-day commands, and
how to make it your own team's. The lanes described here are the security
lanes the fleet ships with: the worked example of what a fleet does. On GitHub this page is the table of contents. `task
manual:pdf` builds the whole manual into `MANUAL.pdf`, sized to read on a
tablet.

Each chapter is one of the repository's own documents, pulled in as it
stands. Nothing here is a copy, so the manual can't drift from the docs.
[docs/manual.md](docs/manual.md) explains how it is built.

## Part I. What the fleet is

What a fleet is, what the security lanes it ships with do, and why it is
shaped the way it is.

- [The fleet at a glance](README.md)
- [The release brochure](docs/fleet-brochure-2.0-rc1.md)
- [What the security lanes do](LANES.md)
- [Architecture: how it works, and why](ARCHITECTURE.md)

<!-- include: README.md -->
<!-- include: brochure -->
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

- [Installing the fleet](INSTALL.md)
- [Setting up: vendor accounts, the install, the timers](docs/guides/setup.md)
- [Configuring: settings, secrets, the org pack](docs/guides/configuration.md)
- [Where the fleet is installed](docs/layout.md)
- [The org pack](docs/org-pack.md)

<!-- include: INSTALL.md -->
<!-- include: docs/guides/setup.md -->
<!-- include: docs/guides/configuration.md -->
<!-- include: docs/layout.md -->
<!-- include: docs/org-pack.md -->

## Part V. The lanes

Each lane's units, schedule, settings and health report, then the operating
guide for each lane that needs one.

- [The lanes, one by one](docs/lanes.md)
- [The application-security lanes](docs/lanes/appscan.md)
- [The domains lane](docs/lanes/domains.md)
- [The Patch Tuesday lane](docs/lanes/patchtuesday.md)
- [The mailbox cleanup lane](docs/lanes/mailbox.md)
- [Advisory triage](docs/lanes/triage.md)
- [The lane manifest](docs/lane-manifest.md)

<!-- include: docs/lanes.md -->
<!-- include: docs/lanes/appscan.md -->
<!-- include: docs/lanes/domains.md -->
<!-- include: docs/lanes/patchtuesday.md -->
<!-- include: docs/lanes/mailbox.md -->
<!-- include: docs/lanes/triage.md -->
<!-- include: docs/lane-manifest.md -->

## Part VI. Running it

The box day to day, the one-page cheat sheet, and the full command and
settings reference.

- [Operating the fleet](docs/guides/operations.md)
- [The cheat sheet](CHEATSHEET.md)
- [The fleet reference](fleet-kit/README.md)

<!-- include: docs/guides/operations.md -->
<!-- include: CHEATSHEET.md -->
<!-- include: fleet-kit/README.md -->

## Part VII. Changing it

Making the fleet an organization's own, building on it, and releasing it.

- [Forking the fleet](FORKING.md)
- [Contributing](CONTRIBUTING.md)
- [Developing and releasing](docs/guides/development.md)
- [Interfaces: putting another vendor behind one](INTERFACES.md)
- [The agent harness](HARNESS.md)
- [The agent fleet pattern](AGENT-FLEET-PATTERN.md)

<!-- include: FORKING.md -->
<!-- include: CONTRIBUTING.md -->
<!-- include: docs/guides/development.md -->
<!-- include: INTERFACES.md -->
<!-- include: HARNESS.md -->
<!-- include: AGENT-FLEET-PATTERN.md -->

## Appendices

- [What is new in this release](CHANGELOG.md): the latest release's section
- [The RUNBOOK's section numbers](RUNBOOK.md), for "RUNBOOK 11n" in a message
- [What is planned](BACKLOG.md)

<!-- include: release-notes -->
<!-- include: RUNBOOK.md -->
<!-- include: BACKLOG.md -->
