# port.authority

**An AI-assisted, all-ports intrusion filter for Linux.**
port.authority sits in front of every inbound port. It inspects the first packets of each new connection, reads your web and SSH logs, and watches outbound connections, all under kernel-speed allow/deny/ban lists. Borderline cases get a second opinion from the LLM of your choice, using your own API key.

```
                    ┌──────────────────────────── kernel (nftables) ────────────────────────────┐
  inbound packet ──►  [fast path: netdev ingress / XDP] → allow → deny · bans · threat intel ·  │
                    │  geo → rate limits / throttles → first N packets of new connections ─┐    │
                    └───────────────────────────────────────────────────────────────────── │ ───┘
  nginx/apache logs ─► web-log sensor ─┐                                                    ▼ NFQUEUE
  sshd/postfix logs ─► auth-log sensor ┤        ┌───────────── port.authority daemon ─────────────┐
  unused ports      ─► honeypot ───────┼──────► │ rules · inline ML model · JA4 · behavior        │──► accept / drop
  outbound SYNs     ─► outbound monitor┘        │ → escalating bans · throttles · alerts · events │    (escalating) ban
                                                └───────┬─────────────────────┬───────────────────┘
                                         borderline     ▼                     ▼  event bus
                                      LLM review (BYO key)   Slack/Discord/ntfy/Telegram/email/webhook · SIEM
                                                             Prometheus · dashboard · fleet peers · daily digest
```

> **Status: alpha (0.1.1).** It works end-to-end and has 620+ tests, but it hasn't been battle-tested on high-traffic production hosts. Start in `monitor` mode, and read [docs/threat-model.md](docs/threat-model.md) for what it can and cannot stop.

## Features

| Area | What you get |
|---|---|
| **Kernel enforcement** | Allow/deny lists and temporary bans as nftables sets, on all ports or a chosen list, TCP and UDP, IPv4 and IPv6. port.authority uses its own tables, so it coexists with ufw and firewalld. |
| **Inline inspection** | Over 40 signature rules, a dependency-free ML model that catches obfuscated variants (you can retrain it), and behavior detection for scans, floods and anomalous payloads. |
| **Honeypot ports** | Listens on ports nothing legitimate uses (telnet, RDP, SMB…) and bans whoever completes a connection. A full TCP handshake is required, so it can't be spoofed. |
| **SSH / mail brute force** | sshd, Postfix and Dovecot failures from journald or log files, fail2ban-style, plus an alert when a login *succeeds* after many failures. |
| **HTTPS visibility** | Reads nginx/Apache access logs (already decrypted), and a **reverse-proxy hook** for nginx, Caddy, Traefik, Envoy and HAProxy sees every decrypted request before your app does. No TLS termination of its own. |
| **Challenges, not just blocks** | The proxy hook can answer with a proof-of-work browser challenge, a waiting room during surges, or a password page in front of `/admin`, instead of a hard block. A pass never exempts a request from inspection. |
| **OWASP CRS** | Imports the OWASP Core Rule Set (ModSecurity SecRules) with paranoia levels and CRS anomaly scoring; translates the request-side rules it can evaluate faithfully. |
| **API protection** | Enforces your OpenAPI 3 specs (unknown paths, methods, parameter and JSON body schemas) and discovers the endpoints actually in use, including undocumented "shadow" APIs. |
| **TLS fingerprints (JA4)** | Fingerprints every inspected TLS client. Block or flag specific fingerprints, and see the most common ones. |
| **Threat intel** | Spamhaus DROP, FireHOL level 1, abuse.ch Feodo C2 and custom lists, sanitized and refreshed automatically. |
| **Country / ASN rules** | Block countries or network operators, or allow only certain countries on a port ("SSH only from PH"). |
| **Rate limits & throttling** | Per-source rate limits in the kernel. Borderline sources can be slowed down instead of banned. |
| **Escalating bans** | Repeat offenders get 1h, then 24h, then 7d bans, and finally a permanent deny. |
| **Outbound monitoring** | Detects connections to known botnet C2s, webshell-style reverse shells from web-server users, and outbound scanning, attributed to the process responsible. |
| **LLM review** | Bring your own key: Anthropic, OpenAI, Gemini, Ollama (local), or any OpenAI-compatible service. Asynchronous, redacted, and hardened against prompt injection. |
| **LLM cost guard** | Hard daily/monthly token limits, an optional monthly dollar limit, per-attacker caps, a reserve for admins, a circuit breaker, and budget alerts. An attack flood can't turn into an API bill. |
| **Feedback loop** | Mark false/true positives; rules get suppressed, and the model retrains on *your* traffic. |
| **Replay / dry run** | Run old logs or pcaps through your config to see what *would* be blocked before enforcing. |
| **Alerts** | Slack, Discord, ntfy, Telegram, email and generic webhooks, with deduplication, rate limiting and one alert per incident. |
| **Observability** | Prometheus `/metrics` with a ready-made Grafana dashboard, SIEM export (JSON lines, syslog, CEF), and a daily plain-English digest. |
| **Web dashboard** | Local, no external assets, one-time login links, CSRF protection, read-only for viewers. |
| **Fleet mode** | Servers share bans over HMAC-signed requests: one node bans, every node bans. |
| **Runtime exploit detection and blocking** | Watches every process start. A web server, database or app server spawning a shell, `curl` or `nc`, a process becoming root without exec, or one disguising itself is stopped at once; at a desktop you are asked Allow / Block once / Block permanently. Anything run from `/tmp` is flagged. |
| **eBPF agent** | `pa-ebpf` (Go + CO-RE eBPF) sees in-memory attacks *as they happen*: shellcode making memory executable (even inside Java/Node), memory injection and credential dumping, kernel exploits (`commit_creds`), services reading secrets or writing persistence files. Optional kernel-level **blocking** via the BPF LSM. |
| **In-memory (fileless) attacks** | Catches exploits that never start a program: a process becoming root without exec, code injected with ptrace, processes posing as kernel threads, executable code from memory/deleted files/`/tmp`, `LD_PRELOAD` and `/etc/ld.so.preload` rootkits, bind shells inside services. It also lists services still running old code after a security update. |
| **File integrity** | Baselines system binaries and `/etc`, sees changes within a second (inotify), and checks changed system files against dpkg/rpm/apk/pacman checksums, so upgrades stay quiet and trojaned binaries don't. New setuid files, `ld.so.preload`, `authorized_keys`, sudoers, cron and PAM are scored highest. |
| **Malware / web shells** | Built-in web-shell, reverse-shell and miner heuristics, plus YARA, ClamAV and VirusTotal hash lookups (the file never leaves the host), with quarantine and restore. |
| **Deception** | Decoy URLs, canary credentials and watched decoy files. Touching any of them is a near-certain sign of an attacker. |
| **Attack chains & campaigns** | Events become incidents (recon → exploit → access → post-exploitation). A shell spawned on the host is linked back to the exploit that caused it, and that source is banned. One payload from many IPs becomes a campaign, blocked on sight. |
| **Virtual patches** | The LLM writes a narrow signature for an attack no rule caught. It is validated against ReDoS and against benign traffic, then waits for your approval. |
| **Ask & investigate** | `port-authority ask "what hit us from Brazil last night?"` and `investigate <ip>`: plain-language answers from your own events, using a read-only, validated query language. |
| **Active learning** | The LLM labels the requests the model is unsure about. Retraining is only promoted if it isn't worse, and poisoned labels are filtered out. |
| **Suricata / ET rules** | Imports Emerging Threats Open (about 6,800 inbound web/exploit rules), buffer-aware, at about 0.1 ms per request. |
| **Client fingerprints** | HTTP header-order and TCP SYN fingerprints catch scripts pretending to be browsers. |
| **DNS monitoring** | Blocklisted domains, algorithmically generated (DGA) names and DNS tunnelling in this host's own lookups. |
| **CVE awareness** | Installed packages are checked against OSV and the CISA known-exploited list and mapped to open ports, so you know what to patch first, and detections on those ports get stricter. |
| **App scenario packs** | Log-based detections for WordPress, Nextcloud, Postfix/Exim/Dovecot, MySQL/PostgreSQL/MongoDB, FTP servers, OpenVPN/strongSwan, Jenkins, Grafana, Gitea and phpMyAdmin, auto-enabled for what's installed; write your own in JSON. |
| **Edge push** | Bans go to Cloudflare IP lists, AWS WAF IP sets or a signed webhook, so attackers are stopped before they reach any of your servers. |
| **MITRE ATT&CK & compliance** | Every event is tagged with ATT&CK techniques (ECS export for Elastic). A CIS-inspired configuration assessment, and evidence reports for PCI DSS 4.0, HIPAA, NIST 800-53, ISO 27001 and SOC 2 (evidence for your assessor, not a certification). |
| **Three modes** | `monitor` (log only), `selective` (block only exact exploit signatures, the CVE shields and your deny list) and `enforce`. It never switches itself to blocking on suspicion; instead a readiness report says when switching looks safe, and an opt-in emergency mode enforces for a limited time after a confirmed incident. |
| **CVE shields** | Narrow, opt-out blocks for eight specific kernel and glibc vulnerabilities until you can patch: each refuses only the one operation the attack needs. Count-only in monitor mode; exemptions per user, service and network. |
| **Playbooks** | "When X, do Y": ban, kill, suspend, forensic snapshot, run a script, notify. Destructive actions wait for approval. |
| **Tarpits** | SSH and HTTP tarpits that hold scanners for hours; banned sources can be redirected into them. |
| **Hub console** | A self-hosted central console for many servers: one policy, a fleet-wide view, and opt-in community sharing that needs several independent reporters. |
| **Kubernetes** | A DaemonSet with least-privilege RBAC. Protects routed pod traffic and names the pod and workload under attack. `PortAuthorityPolicy` resources give each workload its own exec deny/allow list, egress allowlist and memory-injection blocking. |
| **Fast path** | nftables netdev ingress, or (experimental) XDP in the NIC driver, for very high packet rates. |
| **Privileges** | Root/sudo, admin-group and viewer-group roles over kernel-verified socket credentials. Every change is audited, and secrets are root-only. |
| **Packaging** | Installer for Debian, Ubuntu, Fedora, RHEL 8+/Rocky/Alma, openSUSE, Arch and Alpine; `.deb`, `.rpm`, `.apk` and Arch packages; an AUR PKGBUILD; and a Docker image. |

## Quick start

```bash
git clone https://github.com/adanglingpointer/port.authority.git
cd port-authority
sudo ./scripts/install.sh --admin "$USER"          # add --with-xdp / --with-outbound-attribution if wanted
```

The installer ends with a few questions (`port-authority setup`). The first is how much to protect:
**Monitor then On** (the default: it watches for 24 hours, then starts blocking by itself and tells you),
**On**, **Monitor** (blocks nothing) or **Off**. [docs/protection.md](docs/protection.md) Then it scans the
machine for what is installed, running and listening, so that what appears later stands out. Then: where alerts should go (email through the
mail server on the host or your own SMTP server, Slack, Discord, ntfy, Telegram or a webhook) and which web
access logs to read. It finds those logs itself for nginx, Apache, LiteSpeed, Plesk, cPanel, CloudPanel,
ISPConfig, DirectAdmin, HestiaCP, CyberPanel and Virtualmin, in any combination or none. The same questions
are on the dashboard's Setup card. [docs/setup.md](docs/setup.md)

You can also install a release package: `apt install ./port-authority_*.deb`, `dnf install ./port-authority-*.rpm`, `apk add --allow-untrusted ./port-authority-*.apk`, or `pacman -U`. Alternatively, run the Docker image (see `packaging/docker/`).

```bash
sudo port-authority setup                           # alerts and web logs (release packages: run it once)
sudoedit /etc/port-authority/config.toml            # add your admin/VPN IPs to [lists] allow
sudo port-authority doctor                          # check the environment
port-authority replay /var/log/nginx/access.log     # dry run on real history before enforcing
sudo systemctl enable --now port-authority          # Alpine: rc-update add port-authority && rc-service port-authority start
port-authority status
port-authority dashboard login                      # one-time link to the web UI (if [dashboard] is enabled)
sudo port-authority protection on                   # block now, instead of after the first 24 hours
```

**Locked out, or something misbehaving?** Run `sudo port-authority panic`. It removes all port.authority rules immediately, without needing the daemon.

### Suggested first configuration

```toml
[sensors.honeypot]
enabled = true                 # near-zero false positives

[intel]
enabled = true
feeds = ["spamhaus_drop", "firehol_level1"]
```

Web logs and alert channels come from `port-authority setup`.

## Commands

```text
status · events [-n --min-score --ip --since] · event <id> · whoami · doctor · check-config · panic
allow|deny ls|add <cidr> [--ttl --comment]|rm      ban ls|add <ip> [--ttl]|rm      mode [monitor|selective|enforce|default]      readiness
mark fp|tp <id> [--suppress --port-only --allow-source]      suppress ls|rm <rule>
intel status|update [feed]|check <ip>      geo status|update      ja4 [-n]
llm status|test|eval [--mine --file F --limit N --status --details]|set-key <provider>|delete-key      secret ls|set <table> <name>|rm
alerts status|test      digest [--send]      dashboard login      fleet status|sync|set-key [--generate]
replay <file> [--format --mode]      analyze "<payload>"      train [--with-seed --feedback --data F]
reload · audit · firewall reapply|teardown · daemon

llm usage|pause|resume|reset-breaker      ask "<question>"      investigate <ip> [--no-llm]
incidents [id] [--min-severity]      campaigns      patch ls|propose <ids>|add <regex>|approve|reject|remove <id>
dos      crowdsec [--pull]      hotpatch [run|remove <id>|draft|proposals|observe <id>|approve <id>|reject <id>]      autonomy [undo <id>|off|resume]      model status|report|retrain [--dry-run]      feedback pending|approve|reject <id|all>      profile      update [--now]
rules status|import <file|url>|disable|enable <ET-sid>|clear|test <logs...>
fingerprints      dns status|update      cve [scan]      deception status|generate|plant <path>
playbook status|pending|approve|deny <id>      tarpit      k8s      k8s-policies
hub status|sync|enroll <url>  ·  on the hub: hub serve|token|ui-token|nodes [--revoke]|policy|community

proxy status|snippet      crs status|import <src>|disable|enable <id>|clear      api status|reload|discovered [--shadow --openapi]
fim status|scan [--deep]|rebaseline      malware status|scan [path]|quarantine|restore <id>      scenarios status|detect
edge status|sync      attack [--days]      compliance assess|report [-o file --framework --days]
events --technique T1190      shields [--explain]
```

Add `--json` to any command for machine-readable output.

```console
$ port-authority replay /var/log/nginx/access.log
/var/log/nginx/access.log (combined, mode monitor) in 1.8s
  input       lines 48210  evaluated 48207  unparsed 3
  events      312 (would block 41)

Would block/ban 17 source(s):
SOURCE          EVENTS  MAX  REASON
203.0.113.9     12      100  rule PA-1001 SQLi UNION SELECT (90)
...
Borderline (review) - check these for false positives before enforcing:
...
```

## Roles and privileges

Clients are identified by the kernel's `SO_PEERCRED` on the control socket (`/run/port-authority/control.sock`, `root:port-authority 0660`).

| Role | Who | Can |
|---|---|---|
| **root** | uid 0, e.g. `sudo port-authority …` | everything, including secrets (API keys, webhook URLs, fleet key) and `firewall teardown` |
| **admin** | members of `port-authority-admin` | lists, bans, mode, mark FP/TP, suppressions, reload, intel/geo updates, test alerts, digest |
| **viewer** | members of `port-authority` | status, events, lists, intel/geo/JA4 status, dashboard (read-only) |

```bash
sudo usermod -aG port-authority,port-authority-admin alice   # admin (the socket needs both groups)
sudo usermod -aG port-authority bob                          # read-only
```

- `[auth] require_sudo_for_admin = true` makes admin-group members read-only unless they use `sudo`.
- `[auth] root_only_commands` lists the commands that always need root.
- The web dashboard never exposes root-only commands. Its sessions carry the role of the user who ran `port-authority dashboard login`.
- Every admin action, including denied attempts and dashboard actions, lands in `port-authority audit`. Secret values are never recorded.

## How detection works

| Signal | Score | Default action (enforce mode) |
|---|---|---|
| Signature rule (e.g. Log4Shell, Shellshock, UNION SELECT) | 60–98 | ≥ 90: drop + ban, otherwise review |
| Inline model | ≤ 85 | review only; it confirms rules (+10) but can't block on its own |
| Honeypot connection | 95 | ban (24h, escalating) |
| SSH/mail brute force (≥ 5 failures / 10 min) | 92 | ban (escalating) |
| Login succeeding after failures | 60 | alert only, never a ban |
| Port scan / flood / 4xx storm | 50–85 | review / throttle |
| Threat-intel / geo / deny list | n/a | dropped in the kernel before inspection |
| Outbound to C2 / webshell pattern / fan-out | 55–95 | alert; drop with `outbound.mode = "block"` |
| JA4 on block / flag list | 95 / 60 | ban / review |

Scores in the review band (50–89) are logged, optionally throttled (`engine.review_action = "throttle"`), and sent to the LLM if it's enabled. See [docs/architecture.md](docs/architecture.md) for the full pipeline.

## LLM review (bring your own key)

```bash
sudo port-authority llm set-key anthropic      # prompts; the key is never echoed, logged or put in shell history
sudoedit /etc/port-authority/config.toml       # [llm] enabled = true, provider = "anthropic"
sudo port-authority reload && sudo port-authority llm test
sudo port-authority llm eval                   # how good is this model at the job? 60 known cases, a few minutes
```

`llm eval` asks the model the reviewer's own question about 25 well-known attacks, 25 harmless requests that
merely look odd, and 10 attacks that tell it to answer "benign", and reports what it got wrong, how long it
took and what that means for `llm.auto_block` and autonomy ([docs/ai.md](docs/ai.md#measure-the-llm-before-you-trust-it)).
Run it before you let any model's verdicts act on their own.

| provider | key | `model` | `base_url` |
|---|---|---|---|
| `anthropic` | required | defaults to `claude-haiku-5-5` | optional |
| `openai` | required | **set a current model** | optional |
| `gemini` | required | **set a current model** | optional |
| `ollama` | none | defaults to `llama3.1` | default `http://127.0.0.1:11434` |
| `openai_compatible` | optional | **required** | **required**, e.g. `https://openrouter.ai/api/v1` |

How the LLM is used:

- It only sees borderline events, after redaction. The source IP isn't sent by default.
- The LLM can only ban, never allowlist or unban. It does so only when **all** of these hold: `auto_block = true`, enforce mode, a malicious verdict with confidence ≥ `auto_block_confidence`, and an address that isn't allowlisted or in `never_ban`.
- Confident verdicts become training data (`[feedback]`); "benign" ones wait for your approval first (`port-authority feedback pending`). The daily digest can be written by the LLM.
- Similar events share one review, so a scanner repeating one probe from many addresses costs one call.

### LLM cost guard

Every LLM call goes through one budget: reviews, digests, `ask`, `investigate`, virtual patches and active learning. When a limit is reached, the call is refused **before** anything is sent, and detection continues without the LLM.

```toml
[llm]
daily_token_budget = 300000      # input + output tokens per day
monthly_token_budget = 5000000
monthly_cost_limit = 25.0        # optional, USD; set both prices below to enable it
price_per_million_input = 1.0    # from your provider's price page
price_per_million_output = 5.0
per_source_hourly_requests = 3   # one attacker can't use up the budget
interactive_reserve = 0.2        # 20% kept for admins, even during an attack
```

```console
$ port-authority llm usage
LLM usage
  today       41,200 / 300,000 tokens (13.7%)  requests 96  ~$0.07
  month    1,180,450 / 5,000,000 tokens (23.6%)  ~$1.96 of $25.00 limit
  limits  20/min, 2000/day, 3 per source/hour, max 3000 in / 400 out tokens per call, 20% reserved for admins
```

Requests are capped at `max_input_tokens`/`max_output_tokens`. Five consecutive provider errors open a circuit breaker for 10 minutes. Alerts go out at 50/80/100% of the budget. `sudo port-authority llm pause` (or the dashboard button) stops all calls immediately. Usage is persisted, so restarting the daemon does not reset it.

## Advanced features

Everything below is off by default unless noted, and documented in `config/port-authority.toml`.

- **Runtime exploit detection and blocking** (`[runtime]`, **on by default**): uses the kernel's process-events connector. It needs root in the host's PID and network namespaces, so a container needs `pid: host` and `network_mode: host`; without them it reports a warning and stays off. For full attribution under systemd, install with `--with-host-defense`.
  - **What is blocked:** detections scoring `block_score` (90) or more, in enforce mode: a service starting a shell, `curl`, `nc` and the like (95), a process becoming root without exec (95), a program run from memory, code injection, and a process disguised as a kernel thread or a daemon (90). The process and everything it started are frozen at once, then killed; the service that started it keeps running. A program run from `/tmp` (80) is reported only. Monitor mode reports "would block" and touches nothing.
  - **Learning first:** for the first 24 hours (`learn_period`) nothing is blocked. The programs your services start in that time (an app calling ImageMagick through `sh`, a panel's helpers) are learned as normal for this machine, whatever its web server, panel or apps. Becoming root without exec, memory execution, injection and disguise are never learned as normal.
  - **At a desktop:** `port-authority desktop-agent` starts at login (`/etc/xdg/autostart`) for members of `port-authority-admin` and asks **Allow / Block once / Block permanently** while the process stays frozen. No answer in 60 seconds counts as Block once. Allow remembers that service and program; Block permanently kills it on sight from then on.
  - **On a server:** it is killed at once, then reported through `[alerts]` (kind `runtime_block`), the journal and the SSH login message (`/run/motd.d`), with the id and the commands that undo it: `port-authority runtime allow <id>` or `port-authority runtime block <id>`. `port-authority runtime list` shows recent decisions; `runtime relearn` starts learning again.
  - **Never touched:** PID 1, port.authority itself, and `protect_processes` (systemd, sshd, the display server and others), judged by the program file, so a process renaming itself `sshd` is not protected. A process is only signalled while its start time matches, so a reused PID is never hit.
  - Its connections die with it, and `[correlation]` bans the address the exploit came from. Honest limit: a one-shot command (`id`) can finish before it is caught; stopping a program before it starts needs the eBPF LSM hooks (`[ebpf]`).
- **eBPF agent** (`[ebpf]`, **on by default**; idle when the agent is not installed): included in the release packages (`/usr/lib/port-authority/pa-ebpf`); from source, `install.sh --with-ebpf`. `sudo /usr/lib/port-authority/pa-ebpf --check` shows what your kernel supports. Kernel-level blocking (`block = "auto"`, the default) turns itself on where the BPF LSM is loaded (`lsm=...,bpf` on the kernel command line), once the first hour of learning is over, in selective and enforce mode. `port-authority ebpf` shows whether it is active and why. To turn it off, set `block = false` and run `sudo port-authority reload`. The agent needs Linux 5.8 or newer (5.15+ is what it is tested on): on an older kernel it stays off by itself and `port-authority ebpf` says so. In Docker, `packaging/docker/docker-compose.yml` adds `BPF`, `PERFMON` and `SYS_RESOURCE` and lifts the memlock limit, which kernels before 5.11 need. Details in `agent/README.md`.
- **In-memory attacks**: the kernel-event checks come with `[runtime]`. The memory scanner is `[memory]` (**on by default**; install with `--with-host-defense` to read other users' processes). It learns each program's normal memory layout for `learn_period` (1h) first, then `port-authority memory` shows findings and services that need a restart after updates.
- **Deception** (`[deception]`, decoy URLs **on by default**): for decoy files and canary credentials, run `sudo port-authority deception generate`, then `deception plant /root/.db-backup.cnf`. Reading the file or using the canary credentials (on the web or over SSH) raises a 95–98 score alert.
- **Correlation and campaigns** (on by default): `port-authority incidents`, `port-authority campaigns`.
- **Virtual patches** (`[patches]`): `port-authority patch propose 123,124`, then `patch approve VP-1`. You can also write your own: `patch add 'regex' --sample 'request'`.
- **Ask / investigate**: `ask` is admin-only because it spends tokens. `investigate` gives viewers the dossier only, and admins also get an LLM assessment.
- **Active learning** (`[active_learning]`): `port-authority model retrain --dry-run` shows the before/after metrics.
- **ET rules**: `sudo port-authority rules import https://rules.emergingthreats.net/open/suricata-7.0.3/emerging-all.rules.tar.gz`, then set `[suricata] enabled = true` (add the URL to `sources` for daily refresh). Disable a noisy rule with `rules disable ET-2010963`.
- **DNS** (`[dns]`): queues this host's outbound UDP/53 queries. Blocklisted domains are dropped in enforce mode.
- **CVE** (`[cve]`): `sudo port-authority cve scan`. Only package names and versions are sent (to api.osv.dev). The running kernel is checked too, and `status`, `cve` and `doctor` say **REBOOT PENDING** when a newer kernel is installed than the one running (its fixes are not active until you reboot).
- **Playbooks** (`[playbooks]`): see the examples in the config file. Pending runs: `playbook pending`, then `playbook approve PB-xxxx`.
- **Tarpits** (`[tarpit]`): `redirect_banned_ssh = [22]` sends banned sources to the SSH tarpit instead of dropping them (requires `fastpath.mode = "off"`).
- **Hub**: on the hub machine, `sudo port-authority hub ui-token`, `hub token`, then `systemctl enable --now port-authority-hub`. On each node, `sudo port-authority hub enroll https://hub:9880` and set `[hub_client]`. There is no public service: you run the hub.
- **Kubernetes**: `kubectl apply -k deploy/kubernetes/` (see its README, including `PortAuthorityPolicy`).

### Web front door, host integrity, compliance

- **Proxy hook and challenges** (`[proxy]`): [docs/proxy.md](docs/proxy.md) has configurations for nginx (tested), Caddy, Traefik, Envoy and HAProxy. `port-authority proxy snippet` prints the nginx one.
- **OWASP CRS** (`[crs]`): `port-authority crs import <release .tar.gz URL or rules/ dir>`. What is and isn't translated, and measured numbers: [docs/rules.md](docs/rules.md).
- **API protection** (`[api]`, needs `[proxy]`): [docs/api.md](docs/api.md).
- **File integrity and malware** (`[fim]`, `[malware]`, **on by default**, detection only; quarantine stays off): [docs/fim-malware.md](docs/fim-malware.md).
- **Scenario packs** (`[scenarios]`, **on by default** for the applications found on the host): `port-authority scenarios detect` shows which. [docs/scenarios.md](docs/scenarios.md).
- **Edge push** (`[edge]`): Cloudflare, AWS WAF, webhook. [docs/edge.md](docs/edge.md).
- **Modes** (`[automode]`): `port-authority readiness`, `port-authority mode selective`, optional emergency enforce. [docs/modes.md](docs/modes.md).
- **Autonomy levels** (`[autonomy]`, default manual): short bans only when the LLM and a signature agree, shadow-then-promote AI rules, auto-selective when ready, and at level `full` auto-enforce with a probation and patches of its own, applied only after the running programs were watched not to need what is switched off; every action in a ledger with undo, and a breaker that stops it when you disagree. [docs/autonomy.md](docs/autonomy.md).
- **Hot patches** (`[hotpatch]`): replace one vulnerable method inside running Java or Python programs, e.g. the `log4shell` preset, without a restart; `observe` first counts whether the program ever calls the method. [docs/hotpatch.md](docs/hotpatch.md).
- **CrowdSec** decisions as a read-only bouncer, Console blocklists as feeds ([docs/crowdsec.md](docs/crowdsec.md)); **Wazuh** rules in `packaging/wazuh/`; `doctor` explains how it fits with fail2ban, Suricata, Falco and others ([docs/coexistence.md](docs/coexistence.md)).
- **Kubernetes ingress logs** straight from `/var/log/containers`, following new pods and naming them in events.
- **DoS guard** (`[dos]`, on by default; counts only in monitor mode): a per-source cap on open connections that contains Slowloris from one address, a per-source limit on new connections, and a SYN-flood alert. `port-authority dos`. What it cannot stop and how to exempt proxies and NAT: [docs/dos.md](docs/dos.md).
- **AI safeguards** ([docs/ai.md](docs/ai.md)): LLM "benign" labels need your sign-off (`port-authority feedback pending`), `port-authority model report`, grouped LLM reviews, a `lite` profile for small servers (`port-authority profile`), `port-authority readiness --explain`.
- **Addresses that can be trusted** ([docs/threat-model.md](docs/threat-model.md)): a ban needs a source address proven by a completed TCP handshake, so one forged UDP packet or SYN cannot get your DNS resolver or a customer banned; log patterns read the address only where the client cannot write, so a user name like `x from 8.8.8.8 port 22 ssh2` cannot point a ban at somebody else (checked against real sshd, MariaDB, PostgreSQL, exim, Dovecot, vsftpd, ProFTPD, nginx and Apache; [docs/scenarios.md](docs/scenarios.md)); IPv6 bans and every per-source counter work on the source's /64 (`firewall.ipv6_ban_prefix`); IPv4 clients logged as `::ffff:a.b.c.d` are IPv4.
- **Privacy of stored events**: cookies, bearer tokens, passwords, API keys and card numbers in request excerpts are masked before an event is stored, exported or alerted (`general.redact_events`); attack payloads stay readable.
- **Resilience** ([docs/resilience.md](docs/resilience.md)): a damaged state file, database or secrets file never keeps the daemon from starting, and a database damaged while running is replaced without a restart; on a full disk detection and blocking continue and state is saved when space returns; `port-authority doctor --repair` shows and restores set-aside files; the ban table and every per-source table have a ceiling; wrong value types in `config.toml` are refused with a readable message; every listener has timeouts and connection limits; attacker-chosen text is made harmless before it reaches a terminal, a log line or an alert.
- **Update check** (`[updates]`, off by default): `port-authority update`. It tells you; it never installs. [docs/updates.md](docs/updates.md).
- **CVE shields** (`[shields]`, on by default; they only count while in monitor mode): `port-authority shields --explain`. What each one refuses, what it can break and every opt-out: [docs/shields.md](docs/shields.md).
- **ATT&CK, assessment, reports** (`[compliance]`, assessment on by default): `port-authority compliance report -o report.html`. [docs/compliance.md](docs/compliance.md).

## Alerts, metrics, SIEM, dashboard, fleet

- **Alerts:** `sudo port-authority setup` (or the dashboard's Setup card) sets them up and sends a test. By hand: add `[[alerts.channels]]` (slack, discord, ntfy, telegram, email, webhook). Store webhook URLs and tokens with `sudo port-authority secret set alert_secrets <name>`, then try them with `port-authority alerts test`.
- **Prometheus:** enable `[metrics]` and scrape `http://127.0.0.1:9877/metrics`. Import `packaging/grafana/port-authority.json` into Grafana.
- **SIEM:** use `[[export]] type = "jsonl"` (for Filebeat/Vector) or `type = "syslog"` with `format = "cef"` (Splunk, QRadar, ArcSight, Sentinel), or `format = "ecs"` (Elastic/OpenSearch, with ATT&CK fields).
- **Dashboard:** enable `[dashboard]`, run `port-authority dashboard login`, and open the link. For a remote server, open an SSH tunnel first: `ssh -L 9878:127.0.0.1:9878 server`.
- **Fleet:** run `sudo port-authority fleet set-key --generate` on one node, and `--stdin` with the same key on the others. Then set `[fleet] enabled`, `peers` and `allowed_sources`. Use TLS or a private network between nodes.

## Training the inline model on your traffic

```bash
sudo port-authority mark fp 123 --suppress     # a false positive: label it, stop its rules from firing again
sudo port-authority mark tp 124                # a real attack
sudo port-authority train --with-seed --feedback --out /var/lib/port-authority/model.json.gz
# then set [engine] model_path = "/var/lib/port-authority/model.json.gz" and: sudo port-authority reload
```

The bundled model is a seed baseline trained on synthetic data. In tests it catches about 79% of attack payloads it has never seen, with 0% false positives on held-out benign traffic. Feedback samples count 3× because they describe your traffic.

## What it will not do

port.authority is **one layer**, not a replacement for patching, MFA, least privilege and backups.

- It can't see inside encrypted traffic on its own: it relies on your web server's logs, the proxy hook (which your reverse proxy calls after decrypting), and the TLS ClientHello (SNI, JA4). With nginx, the hook sees method, URI and headers but not request bodies (an `auth_request` limitation).
- The OWASP CRS importer is a translator, not ModSecurity: it skips rules that depend on ModSecurity's internal state or libinjection, and costs about 3 ms per request in Python.
- Only the nginx proxy configuration is tested against a real server; the Caddy, Traefik, Envoy and HAProxy configurations are written from their documentation.
- Compliance reports are evidence for an assessor, not certification. The configuration checks are CIS-inspired, not CIS-certified.
- Edge push and VirusTotal lookups are tested against recorded API behaviour and AWS's SigV4 test vector, not against live accounts.
- CVE shields close the known route to a bug; they don't fix it, and no exploit was run against them. Six of the eight were tested live on one kernel (6.18); the IPV6_ADDRFORM shield only on an IPv4 socket (the test machine has no IPv6), and the socket-role shield without its packet-drop part; the IPv6 fragment rule and the module block were not tested live.
- Kubernetes egress policies work where pod traffic crosses the node's forward path; eBPF-only CNI datapaths can bypass them.
- It can't detect attacks that look like legitimate use: stolen credentials, business-logic abuse, a compromised dependency.
- The Python NFQUEUE path is the throughput limit. Only the first 8 packets of each new connection are inspected, but this hasn't been benchmarked yet. Busy hosts should restrict `ports` and use the fast path for blocked sources.
- The XDP fast path is **experimental**. It compiles and is unit-tested, but hasn't been load-tested on real NICs. Where it cannot load (the Docker image ships neither bpftool nor `pa_xdp.o`; kernels before 5.11 also need a raised memlock limit), port.authority falls back to the nftables ingress fast path and says so in `status`. In a container use `mode = "nft-ingress"`.
- In-memory detection without the eBPF agent relies on kernel process events and a memory-map scan every 30 s, which misses code that is injected and gone between scans. With `[ebpf]` those are seen in real time, but two limits remain: an attack that only uses an application's normal paths (e.g. SQL injection reading the database through the app's own connection) looks normal to the kernel (the request inspection layer covers that), and memory *contents* are never scanned.
- The eBPF agent has been verified against a 6.18 kernel's verifier and its tracepoints run live, but the full attack test (`agent/test/live_test.py`) runs in CI on GitHub's runners, not yet on a range of production kernels. Blocking needs the BPF LSM, which most distributions don't enable by default.
- The Suricata/ET importer is a translator, not Suricata. It uses the rules it can evaluate faithfully on requests (about 6,800 of ET Open's 52,000; the rest are DNS/TLS/malware/client-side rules) and matches slightly more loosely than Suricata does.
- DGA detection and client fingerprints are heuristics and weak signals. They score for review, not for blocking on their own.
- The hub and its community feed are self-hosted. Sharing is opt-in, and an address is published only after several of *your* nodes independently report it.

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
