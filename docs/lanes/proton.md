# The proton lane

Reading a Proton Mail mailbox for the digest, through Proton Mail Bridge on
the box.

- [11q. The proton lane](#11q-the-proton-lane)

---

## 11q. The proton lane

`cti-proton` reads one folder of a Proton Mail mailbox through Proton Mail
Bridge, every morning at 05:45, and saves the mail as text in
`/var/lib/cti-agent/state/proton-latest.json`. The 06:00 digest reads that
file beside the Graph mailbox, so advisories that arrive at a Proton address
reach the brief, the Jira follow-up and advisory triage like any other mail.

It only reads. The folder is opened read-only and messages are fetched
without marking them read: nothing is moved, flagged, deleted or sent, and
the Graph mailbox cleanup never touches Proton mail. (The personal mail
lanes, [11r](mailbrief.md#11r-the-mailbrief-and-mailclean-lanes), can file
away junk; this lane never does.) See
[SECURITY.md](../../SECURITY.md#proton-mail-bridge-the-proton-lane) for the
controls.

### What Bridge needs, and who runs it

Bridge is Proton's own program. It holds the Proton session, decrypts the
mail and serves it over IMAP on `127.0.0.1`. The fleet doesn't install or run
it: the operator does, once, as its own service, under its own user (not
`ctiagent`). Bridge needs a paid Proton plan. Install it the way the box
takes other packages (Proton publishes an RPM), sign in with its command-line
mode (`protonmail-bridge --cli`), and keep it running under systemd so it
starts with the box.

From Bridge, note three things:

| From Bridge | Goes to |
|---|---|
| The account's IMAP user name | `sudo cti-agent-secrets set PROTON_BRIDGE_USER` |
| The mailbox password Bridge shows for the account (not the Proton password) | `sudo cti-agent-secrets set PROTON_BRIDGE_PASSWORD` |
| Its IMAP port and connection security (STARTTLS by default) | `PROTON_BRIDGE_ADDR`, `PROTON_BRIDGE_SECURITY` in `fleet.d/00-core.env` |

The proton settings (`PROTON_BRIDGE_ADDR`, `PROTON_BRIDGE_SECURITY`,
`PROTON_BRIDGE_CERT`, `PROTON_FOLDER`, `PROTON_AUTHSERV_ID`) are in
`00-core.env`, commented out with their defaults, because three lanes read
them. Uncomment the ones you change, or let `cti-agent-onboard` do it when
you pick the lane. The lane has no `proton.env` settings of its own.

Then copy Bridge's certificate, `cert.pem` in Bridge's settings folder, to
where the lane reads it. The lane's unit can't read anyone's home folder, so
it has to be copied:

```bash
sudo install -o root -g ctiagent -m 0640 <bridge settings folder>/cert.pem /etc/cti-agent/proton-bridge.pem
```

The lane accepts Bridge only when it presents exactly this certificate. When
Bridge makes a new one (a reinstall, or its own "export TLS certificates"
step), copy it again: until then the lane's check says the certificate is
not the pinned one, and the digest reads the Graph mailbox only.

### Turning it on

```bash
sudo cti-agent cti-proton --check     # OK: logged in to Bridge ... opened read-only
sudo cti-agent cti-proton --out /var/lib/cti-agent/state/proton-latest.json
sudo journalctl -t cti-agent-proton --since today
```

Add `proton` to `FLEET_LANES`, then:

```bash
sudo systemctl enable --now cti-agent-proton.timer
```

The next digest says `ingest: also reading the Proton intake` and logs how
many Proton messages were in its window.

### Reading what it says

- **`N carry Proton's authentication verdict`.** The digest trusts a sender
  only when Proton authenticated it, from the Authentication-Results headers
  Proton adds above its own Received header. A warning that none did means
  those headers aren't where the lane looks: check one message's headers in
  Proton (More, View headers) against `PROTON_AUTHSERV_ID`.
- **A `WARNING` about `--max`.** More mail arrived in the window than the
  lane keeps (200 by default). The newest are kept and the oldest left out.
- **The digest's `Proton mail not read`.** The file is missing, damaged or
  more than 26 hours old: the proton lane hasn't run. The brief goes out
  from the Graph mailbox alone. Look at the proton unit's journal.
- **`FAIL: connect to Bridge`** or **`LOGIN refused`.** Bridge is down,
  signed out, or its password changed. Restart or sign in to Bridge; store a
  new password with `cti-agent-secrets set` if Bridge shows a new one.

### Choosing the folder

`PROTON_FOLDER` is the folder Bridge serves: `INBOX`, or `Folders/<name>` or
`Labels/<name>` for mail a Proton filter files there. A filter that files
advisory mail into its own folder keeps personal mail out of the digest.
