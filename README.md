# port.authority

**An AI-assisted intrusion filter for Linux servers and desktops.**

port.authority watches every port, your web and SSH logs, and the programs running on the machine. It
blocks attackers in the kernel, stops a hacked service from running a shell, and tells you what happened
in plain words, by email, Slack, Discord, ntfy, Telegram or a webhook. It works on any mix of nginx,
Apache, LiteSpeed, Plesk, cPanel, CloudPanel, ISPConfig, databases and mail servers, or none of them.

> **Status: alpha (0.1.1).** It works end to end and has a large test suite, but it has not been
> battle-tested on high-traffic production hosts. Read [docs/threat-model.md](docs/threat-model.md) for
> what it can and cannot stop.

## Install

```bash
git clone https://github.com/adanglingpointer/port.authority.git
cd port.authority
sudo ./scripts/install.sh --admin "$USER"
```

The installer ends with a short setup (`sudo port-authority setup`, also on the dashboard's Setup card):

1. **How much to protect.** Pick one of the four settings below. The default is fine for most people.
2. **A scan of this machine.** It records what is installed, running and listening, so that anything new
   later stands out.
3. **Where alerts go.** Your email (through the mail server on the machine, or your own SMTP server),
   Slack, Discord, ntfy, Telegram or a webhook. It sends a test alert.

It finds your web servers, control panels and their logs by itself. [docs/setup.md](docs/setup.md)

## Protection settings

| Setting | What it does |
|---|---|
| **Monitor then On** (default) | Watches and learns for 24 hours, then starts blocking by itself and tells you. |
| **On** | Blocks everything over the thresholds, including suspicious programs, with its AI helpers. |
| **Monitor** | Blocks nothing. Watches, learns and reports what it would have done. |
| **Off** | Removes its firewall rules and sends no alerts. |

```bash
sudo port-authority protection on       # or: monitor | auto | off
```

More in [docs/protection.md](docs/protection.md).

## Everyday commands

```bash
port-authority status                   # is it running, what setting, what it blocked
port-authority events                   # what it saw, newest first
port-authority dashboard login          # a one-time link to the web dashboard
sudo port-authority mark fp <id>        # "this was not an attack": it learns from that
port-authority inventory                # what is new on this machine since setup
```

**Locked out, or something misbehaving?** Run `sudo port-authority panic`. It removes every
port.authority rule at once, even if the daemon is not running.

## What it catches

- Exploits and scans against any port: over 40 signature rules, a machine-learning model, and optional
  OWASP CRS and Emerging Threats rules.
- Password guessing on SSH and mail, and the login that finally succeeds.
- Hacked services: a web server or database starting a shell, code injected into memory, rootkits,
  changed system files, web shells and miners.
- New things on the machine: a listening port, a service, an account or a cron job that was not there at
  setup.
- Known bad networks (threat-intel feeds), honeypot ports, and countries or networks you choose to block.
- Borderline cases get a second opinion from the AI model of your choice, with your own API key and a hard
  spending limit (optional).

## For advanced users

Every feature, every command, roles and permissions, the scoring, the LLM options, Kubernetes, fleets,
SIEM export and the honest list of what it will not do are in **[docs/reference.md](docs/reference.md)**.
The fine-grained modes and autonomy levels behind the four settings are in [docs/modes.md](docs/modes.md)
and [docs/autonomy.md](docs/autonomy.md). Every option is commented in `config/port-authority.toml`.

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest                                   # nft syntax checks run when nft is installed and you are root
ruff check src tests scripts && shellcheck scripts/*.sh
make -C packaging/xdp                    # needs clang + libbpf headers
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE). JA4 (TLS client fingerprinting) is by FoxIO and BSD-3-Clause licensed; this project implements the published specification.
