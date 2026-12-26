# port.authority

**A free security guard for your Linux server or computer.**

port.authority watches for people trying to break in. It blocks them by itself and tells you what happened in
plain words, by email or on your phone. You don't need to be a security expert. Setup asks a few questions and
finds everything else on its own.

![The port.authority dashboard, showing attacks it caught on a web server](docs/images/dashboard.png)

> **Early version (alpha).** It works and is well tested, but it hasn't yet run on many busy production servers.
> [What it can and can't stop](docs/threat-model.md).

## What it does for you

- **Stops attacks on your websites and apps.** It recognises break-in attempts such as password guessing,
  SQL injection, and requests for your private files, and blocks the address they come from.
- **Notices when something is wrong on the machine.** For example, a website that suddenly starts running
  commands, a changed system file, a new user account, or a program that wasn't there yesterday.
- **Tells you in plain words.** Alerts can go to email, Slack, Discord, Telegram, a phone app (ntfy) or any
  webhook. The dashboard shows everything in one place.
- **Checks your software for known security holes** once a day, and tells you which ones matter most.
- **Keeps itself up to date** with signed releases, and you can turn that off.
- **Optional AI helper.** Connect an AI model with your own key and it gives a second opinion on unclear cases,
  and can draft temporary fixes for new security holes. Nothing changes until you approve it.

It works with most setups: nginx, Apache, LiteSpeed, Caddy, Tomcat and other web servers; Plesk, cPanel and
other control panels; MySQL, PostgreSQL, MongoDB, Redis and other databases; and mail servers. It works with
none of these too.

## Install

You need a Linux server or computer (Ubuntu, Debian, Fedora, RHEL, Rocky, Alma, openSUSE, Arch or Alpine) and
an account that can use `sudo`. Open a terminal and run:

```bash
git clone https://github.com/adanglingpointer/port.authority.git
cd port.authority
sudo ./scripts/install.sh --admin "$USER"
```

That's it. The installer sets everything up and then starts a short setup.

### What setup looks like

**1. It looks at your machine and asks how much to protect.** Press Enter to accept the recommended answer.

![The installer finds the web servers and databases on the machine, then asks how much to protect](docs/images/install-and-scan.png)

**2. It asks where to send alerts.** It finds your website logs by itself, and sends a test alert to check that
alerts arrive.

![Setup asks which web logs to watch and where alerts should go](docs/images/setup-alerts.png)

**3. Optional: the security-hole check and the AI helper.** Skip the AI helper if you don't have an API key.
Everything else works without it.

![Setup asks about the daily security-hole check and the optional AI helper](docs/images/setup-ai.png)

**4. Done.** It says what it set up and what to do next.

![The end of setup: what was saved, and the next steps](docs/images/setup-done.png)

Prefer clicking to typing? The dashboard has the same questions on its **Setup** card. You can come back and
change your answers at any time, with `sudo port-authority setup` or on the dashboard.

![The Setup card on the dashboard](docs/images/dashboard-setup.png)

More details: [docs/setup.md](docs/setup.md).

## How much it blocks

You choose one setting. The default suits most people.

| Setting | What it does |
|---|---|
| **Monitor then On** (default) | Watches and learns for the first 24 hours without blocking anything, then starts blocking and tells you. |
| **On** | Blocks attackers and suspicious programs straight away. |
| **Monitor** | Never blocks. It only watches and tells you what it would have done. |
| **Off** | Does nothing and sends no alerts. |

Change it at any time:

```bash
sudo port-authority protection on       # or: monitor, auto (Monitor then On), off
```

## Everyday use

```bash
port-authority status                   # is it running, and what has it blocked?
port-authority events                   # what it saw, newest first
port-authority dashboard login          # opens the web dashboard (gives you a one-time link)
sudo port-authority mark fp <id>        # "that was not an attack": it learns from this
```

**Locked yourself out, or something isn't working?** Run `sudo port-authority panic`. It removes all of
port.authority's blocks at once, even if port.authority isn't running.

**Updates** install by themselves from signed releases. To stop that, so it only tells you when a new version
is out, run `sudo port-authority update --auto off`. ([docs/updates.md](docs/updates.md))

## Questions

**Will it lock me out?** In the first 24 hours it blocks nothing, and it never blocks addresses on your allow
list. Add your own address to `[lists] allow` in `/etc/port-authority/config.toml`. If something does go wrong,
`sudo port-authority panic` undoes every block.

**Does my data leave the machine?** No, unless you turn on the AI helper. Then only short, cleaned-up extracts
of suspicious requests go to the AI provider you picked, and a daily budget caps the cost. The security-hole
check sends only the names and versions of installed packages. ([docs/ai.md](docs/ai.md))

**Does it work with fail2ban, CrowdSec or ModSecurity?** Yes, they can run side by side.
`sudo port-authority doctor` says how they fit together. ([docs/coexistence.md](docs/coexistence.md))

**Setup said "packet inspection is off".** That's optional. Everything above works without it. The message
says how to turn it on if you want the extra check on ports that have no log.

## For advanced users

Every feature and command, roles and permissions, scoring, AI options, Kubernetes, fleets, SIEM export, and an
honest list of what it won't do are in **[docs/reference.md](docs/reference.md)**. Every option is explained in
`config/port-authority.toml`.

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest                                   # nft syntax checks run when nft is installed and you are root
ruff check src tests scripts && shellcheck scripts/*.sh
make -C packaging/xdp                    # needs clang + libbpf headers
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Report security problems privately, as
described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE). JA4 (TLS client fingerprinting) is by FoxIO and BSD-3-Clause licensed;
this project implements the published specification.
