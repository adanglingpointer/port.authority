# Updates

## What exists today: an update check

Off by default. It tells you about a new release; it never downloads or installs anything.

```toml
[updates]
enabled = true
repo = "owner/name"    # the GitHub repository that publishes port.authority releases
interval = "24h"
```

Once per interval the daemon asks GitHub for the latest release, compares it with the running version and
raises one alert (kind `update`) per new version. `port-authority update` shows the state and
`sudo port-authority update --now` checks immediately. The request is a plain GET; nothing about the host is sent.

Detection content already updates on its own: threat-intel feeds, country data and imported rule sets refresh on
their own timers. This page is about the program itself.

## Why the daemon does not update itself

The daemon runs as root on every host it protects. A self-updater is a channel that installs new root code on
all of them at once. If the release account or the signing key is ever stolen, every install is compromised in
one step, and a bad release can break filtering everywhere at the same time. So automatic installs must not
ship before signing and rollback exist.

## Design for automatic installs (not built yet)

**Option A — signed packages and the distro's own updater (recommended).** Publish `.deb` and `.rpm` packages in
a signed apt/dnf repository. Hosts that want automatic updates use what they already trust and audit:
`unattended-upgrades`, `dnf-automatic`, `zypper` patches. Rollback, maintenance windows, pinning and staged
roll-outs come from the package manager. The packaging in `packaging/nfpm` is the starting point.

**Option B — a built-in updater.** Opt-in only, for hosts installed from the tarball. Required safeguards:

1. Releases signed with a key that is kept off the build servers; the public key is pinned in the install.
2. Download to a staging directory, verify the signature and checksum, refuse anything older than what is installed.
3. Run the new version's `doctor` and config check against the live config before switching.
4. Switch atomically, restart, then health-check (control socket answers, firewall table intact, sensors up).
5. Roll back automatically if the health check fails, and alert either way.
6. Never cross a major version automatically; optional maintenance window; a `security-only` channel.

The firewall rules stay loaded in the kernel while the daemon restarts, so allow/deny/ban lists keep working
during an update. Inline inspection pauses for the restart (NFQUEUE fails open by default).

## Decisions needed before either option can be built

- Where releases are published (the repository name), and whether there is a separate `stable` channel.
- Who holds the signing key and how it is stored.
- Option A, option B, or both.
- Whether hosts opt in to automatic installs (recommended) or get them by default.
