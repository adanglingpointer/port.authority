# Updates

port.authority keeps itself up to date. Hosts installed with `scripts/install.sh` install new signed releases on
their own; every host is told when a new release exists.

## Turning it off

```bash
sudo port-authority update --auto off     # tell me about new releases, never install them
sudo port-authority update --auto on
sudo ./scripts/install.sh --no-auto-update   # the same, at install time
```

`--auto off` writes `conf.d/60-updates.toml` with `auto_install = false`. To stop the update checks as well, set
`[updates] enabled = false`.

## Settings

```toml
[updates]
enabled = true                              # false: no checks and no installs
repo = "adanglingpointer/port.authority"    # where releases are published
interval = "24h"                            # how often the daemon checks, to tell you
auto_install = true                         # the off switch
delay = "24h"                               # wait after a release is published ([security] releases do not)
channel = "stable"                          # "security": install only releases marked [security]
allow_major = false                         # 1.x -> 2.x waits for you
```

## Commands

```bash
port-authority update                   # running version, latest release, automatic installs on/off, last result
sudo port-authority update --now        # ask GitHub now
sudo port-authority update --install    # install the latest signed release now (skips the wait, never the signature)
systemctl list-timers port-authority-update.timer
journalctl -u port-authority-update     # what the last runs did
```

## How a host updates itself

`port-authority-update.timer` runs `port-authority update --run` every 6 hours, at a random time within each
6-hour window, so a release does not reach every host at once (`/etc/periodic/daily` with a random wait of up to
6 hours on Alpine and other OpenRC systems). Each run:

1. Asks GitHub for the latest release. Installs nothing from `main` or from pre-releases.
2. Waits until the release has been out for `delay` (24 hours), so a bad release can be pulled before most hosts
   take it. A release whose title or notes contain `[security]` is installed at the next run. A new major version
   is never installed without you.
3. Downloads `SHA256SUMS` and `SHA256SUMS.sig` and checks the Ed25519 signature against the release keys built
   into the installed program (`src/port_authority/data/release-keys.pub`). An unsigned or wrongly signed release
   is refused and you get an alert.
4. Downloads `port-authority-<version>-full.tar.gz`, checks its SHA-256 against the signed list, unpacks it
   (refusing absolute paths, `..`, links leaving the tree and device files), and runs the new code's
   `--version` and `check-config` against your live configuration. If either fails, nothing is changed.
5. Copies `/opt/port-authority/venv` to `venv.prev`, installs the new version into the virtualenv, replaces the
   pa-ebpf agent (if this host has one) and the systemd units that the installer placed, and restarts the service.
6. Waits up to 90 seconds for the daemon to answer on its control socket with the new version and, if the
   firewall is on, its nftables table loaded.
7. If anything after step 4 fails, puts the old virtualenv, agent and units back, restarts the old version and
   does not try that version again (`--install` still can).

The result is written to `/var/lib/port-authority/update-last.json`. After the restart, the daemon raises one
alert (kind `update`) for it: installed, rolled back, refused, or failed.

The firewall rules stay loaded in the kernel while the daemon restarts, so allow/deny/ban lists keep working
during an update. Inline inspection pauses for the restart (NFQUEUE fails open by default).

## Which hosts update themselves

| Installed with | Automatic installs | How to update |
|---|---|---|
| `scripts/install.sh` | yes | on its own, or `sudo port-authority update --install` |
| `.deb`, `.rpm`, `.apk`, Arch package | no (told about releases) | your package manager |
| Docker, Kubernetes | no (told about releases) | pull the new image |

Hosts installed before automatic installs existed (0.1.1 and earlier) need the installer run once more to get the
timer.

## Release signing (maintainers)

The release workflow signs `SHA256SUMS` with the `RELEASE_SIGNING_KEY` repository secret
(`scripts/release-key.py sign`) and uploads `SHA256SUMS.sig`. A release fails to build if the secret is missing,
and `release-key.py sign` refuses a key whose public half is not in `release-keys.pub`.

Anyone who can change that secret or the workflow can ship code that every host installs as root. Keep the
repository's admin accounts on two-factor authentication, protect the `main` branch and tags, and treat the
secret like a root password.

Rotating the key:

1. `python3 scripts/release-key.py generate new.pub > new.secret` on a trusted machine.
2. Add the contents of `new.pub` to `src/port_authority/data/release-keys.pub` (keep the old key) and release.
   Hosts that install this release trust both keys.
3. Put `new.secret` in the `RELEASE_SIGNING_KEY` secret, delete the local copy, and remove the old key from
   `release-keys.pub` in the next release.

If the key is stolen, do step 2 and 3 at once and publish a `[security]` release signed with the old key that
removes it; hosts that miss that release keep trusting the stolen key until they are reinstalled.
