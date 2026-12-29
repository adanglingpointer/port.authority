# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-29

### Changed
- **Shields block classes of attack instead of single CVEs.** Each shield now refuses what a whole family of bugs
  needs, so the next bug of the same kind is covered before anyone writes a shield for it. The eight shields are
  `kernel-socket-protocols`, `setuid-environment`, `page-cache-integrity`, `socket-programs`, `socket-conversion`,
  `socket-roles`, `ipv6-header-chains` and `kernel-modules`. `port-authority shields --explain` lists the CVEs each
  one covers and why it should catch the next one. The 0.2.x CVE ids still work in `[shields] disabled` and
  `count_only` and mean the class that covers them. Shield events, the `pa_shield_hits` metric and the agent
  protocol use the new names. docs/shields.md
- `kernel-socket-protocols` (was the ESP-in-TCP and kernel-TLS receive shields): refuses every `TCP_ULP` and every
  `SOL_TLS` option to processes that are not root on the host. This stops Dirty Wrap (CVE-2026-145930), which the
  receive-only shield did not. nginx and HAProxy configured for kernel TLS are exempted by their own service cgroup.
- `setuid-environment` (was the `OUTPUT_CHARSET` shield): kills a setuid program started with any of
  `OUTPUT_CHARSET`, `GCONV_PATH`, `GLIBC_TUNABLES`, `LD_AUDIT`, `LOCPATH`, `NLSPATH` (`[shields] setuid_env`),
  which also covers Looney Tunables and PwnKit-style attacks.
- `kernel-modules` (was the `ebt_snat` shield): blocks a list of rarely used, often exploited modules (`ebt_snat`,
  `tls`, `dccp`, `sctp`, `rds`, `tipc`, `n_hdlc`; `[shields] modules`) while they are not loaded, not built in and
  not needed by another module.
- `ipv6-header-chains` (was the IPv6 fragment shield) also drops type 0 Routing Headers.
- The runtime monitor no longer takes coding agents (Claude Code, Codex, Gemini CLI and others, also when they run
  as `node`) or package managers for network services, so their shells are not "post-exploitation"
  (`[runtime] agent_processes`, `package_managers`).

### Added
- `page-cache-integrity` shield: when a setuid program starts, and every minute, setuid programs and the account,
  sudo, PAM, cron and SSH files are compared with their recorded content. A file that reads differently while
  nothing about it changed on disk (Dirty Pipe, Dirty COW, Dirty Wrap) is reported at 95; in block mode the
  poisoned copy is dropped from the page cache and the setuid program that was just started is killed.
- Container guard (`[containers]`): containers started privileged, with host paths or the runtime socket mounted,
  host namespaces or dangerous capabilities are scored, learned per image for 24 hours, then reported and paused in
  enforce mode (GitRoot: a CI job taking over its runner through the Docker socket). docs/containers.md
- The eBPF agent reports a watched service connecting to a container runtime socket (Docker, containerd, Podman,
  CRI-O). These paths were on `ebpf.sensitive_paths` before, but a `connect()` was never reported.
- Runtime monitor: a package install script (npm, pip, cargo, gem, composer...) that starts a downloader is
  reported (85), and one that pipes downloaded or encoded code into a shell or opens `/dev/tcp` is blocked (92)
  (Skill Rotsquatting, typosquatting, re-registered abandoned package names).
- `kernel-socket-protocols` shows whether the running kernel has the Dirty Wrap fix.

### Fixed
- The live shield test expected a kill on kernels that already refuse a socket role change themselves.

## [0.2.1] - 2026-12-28

### Fixed
- The eBPF agent reported version 0.1.1 in 0.2.0. A test now fails when its version and the package version differ.

### Changed
- CI and release workflows use actions/setup-python v7, actions/setup-go v7, docker/login-action v4 and
  docker/build-push-action v7.

## [0.2.0] - 2026-12-27

### Added
- Setup (terminal and dashboard) asks about the optional AI helper: Anthropic, OpenAI, Gemini, Ollama or any
  OpenAI-compatible service, its model and API key (stored in `secrets.toml`), and whether it may draft virtual
  patches and hot patches, which wait for approval. The terminal setup adds the hot patch service permissions
  where the systemd unit is installed. It also asks whether to check installed packages for known CVEs daily.
- Setup finds more of what runs on a server: lighttpd, H2O, Tomcat, Jetty, HAProxy, Varnish, Apache Traffic
  Server, Squid, ModSecurity, PHP-FPM, uWSGI, Gunicorn, Node.js, Valkey, Memcached, Elasticsearch, OpenSearch,
  Cassandra, CouchDB, ClickHouse, InfluxDB, etcd, Firebird and Neo4j, and MongoDB and Caddy by their programs.
  It says how to turn on a missing access log (lighttpd, Varnish, Jetty) and lists other security tools.

- Automatic updates for hosts installed with `scripts/install.sh`: `port-authority-update.timer` looks for a new
  GitHub release every 6 hours at a random time and installs it once it has been out for 24 hours (releases marked
  `[security]` at once). Every release must carry an Ed25519 signature on its `SHA256SUMS` from a key built into
  the installed program; the new code must load the live configuration before anything changes; after the
  restart the daemon must answer with the new version and its firewall table, or the previous version is put back.
  The daemon raises an alert for each install, rollback or refused release. Off switch:
  `sudo port-authority update --auto off` (or `[updates] auto_install = false`, or `install.sh --no-auto-update`);
  `sudo port-authority update --install` installs now. Package and container installs are told about releases.
  The release workflow signs with the `RELEASE_SIGNING_KEY` secret (`scripts/release-key.py`). docs/updates.md
- Site boundaries in the eBPF agent: a process running as one site's user (a PHP-FPM pool, a Node.js or Python
  app) that opens a file in another site's folders is reported at once (`[ebpf] site_score`, 90). With
  `site_block = true`, kernel blocking active and the BPF LSM loaded, a new `lsm/file_open` program refuses the
  open. Sites are found by themselves: Plesk, cPanel, DirectAdmin, HestiaCP, Virtualmin, CloudPanel and
  CyberPanel accounts, PHP-FPM pools, folders in the web roots and systemd app services. Root and the web
  server's own accounts never count as a site. `port-authority ebpf sites` lists what is judged;
  `sites`, `site_shared` and `site_allow` adjust it. The kernel checks one hash lookup per file open for
  processes that belong to no site. docs/reference.md
- Web application checks in the configuration assessment (`port-authority compliance assess`, and the daily
  run that alerts on new failures): PA-SCA-060 to 068. For PHP: one PHP-FPM user per site (no mod_php, no
  root pools, no pools sharing `www-data`), shell-execution functions disabled, `allow_url_include` off,
  `open_basedir` set. For web roots: nothing world-writable, and no `wp-config.php`, `.env` or similar that
  other local users can read. For Node.js and Python: app servers not running as root, their systemd units
  sandboxed, and Node started with `--permission`. Plesk, cPanel, Debian, RHEL, Remi and Docker PHP layouts
  are read. docs/compliance.md
- One protection setting with four choices: **Monitor then On** (the new default: watch and learn for 24
  hours, then turn On by itself, with an alert that says how to undo it, and stay in Monitor if any of the
  would-be blocks were marked as false positives), **On** (enforce mode, and the AI helpers at assisted
  autonomy), **Monitor** (block nothing, report) and **Off** (no firewall rules, no alerts). The setup wizard
  asks for it first, the dashboard shows it in the header, and `sudo port-authority protection
  on|monitor|auto|off|default` sets it. `[general] mode` and `[autonomy] level` remain for the advanced as
  `protection = "custom"`, which is what an existing config.toml that sets `mode` gets. docs/protection.md
- The README is now a short beginner path (install, the four settings, everyday commands, what it catches); every feature, command and advanced option moved to docs/reference.md.
- Setup scan: setup records what is installed, running and listening (programs and their parents, listening
  ports and their programs, enabled services, cron jobs, packages, login accounts) as a baseline. Once a day
  the daemon alerts (`inventory`) on new listening ports, services, cron jobs, login accounts and programs
  running as root that no package installed. `port-authority inventory [show|check|accept|scan]`.
- Runtime blocking, on by default (`[runtime] action = "block"`, enforce mode only). A runtime detection
  scoring `block_score` (90) or more freezes the process and everything it started, then kills them; the
  service that started it keeps running. The first `learn_period` (24 hours) blocks nothing and learns what
  this machine's services normally start; root without exec, memory execution, injection and disguise are
  never learned. At a desktop, `port-authority desktop-agent` (autostarted for admins) asks Allow / Block
  once / Block permanently while the process stays frozen, and no answer in 60 seconds blocks it. On a
  server it is killed and reported through the alert channels (`runtime_block`), the journal and the SSH
  login message, with the commands that undo it. New commands: `port-authority runtime status|list|allow|
  block|forget|relearn`. Never PID 1, the daemon, or `runtime.protect_processes` (by program file), and
  never a reused PID. The systemd unit gains `CAP_KILL` for this. `scripts/distro-check/run.sh` now checks
  blocking too: on Debian 12, Ubuntu 22.04 and 24.04, Rocky Linux 9 and AlmaLinux 9, attacks still running
  when caught were killed, the services that started them kept running, and normal activity was untouched.
- First-run setup wizard: `sudo port-authority setup` in a terminal, and a Setup card in the dashboard that
  opens by itself for an admin until alerts are set up. It finds the web servers, control panels (Plesk,
  cPanel, CloudPanel, ISPConfig, DirectAdmin, HestiaCP, CyberPanel, Virtualmin), databases and mail servers
  on the host without assuming any one stack, offers their access logs, and asks where alerts should go:
  email (through the mail server on this host when there is one, or your SMTP server), Slack, Discord, ntfy,
  Telegram or a webhook. Then it sends a test alert. The installer runs it at the end (`--no-setup` skips it),
  and `--answers FILE` runs it without questions. docs/setup.md
- `conf.d/*.toml` next to `config.toml` is read after it, in name order. The wizard writes
  `conf.d/50-setup.toml`, so the commented main file is never rewritten.

- Port sweeps behind a cloud firewall. When a provider firewall lets only the open ports through, a scan
  shows up as one source sweeping those same few ports again and again, and it never reached
  `portscan_ports` (15): a scanner on the test server swept its 10 open ports 60 times in 53 seconds and only
  got "possible port scan" at 50 each time. A source that makes `portscan_sweep_conns` (40) new connections
  within `portscan_sweep_window` (2 minutes) while touching a possible-scan number of ports now scores
  `portscan_sweep_score` (92). Its SYNs are dropped, and it is banned once it completes a handshake, since a
  bare SYN's source can be forged. An uptime monitor that checks every service once a minute stays far
  below this.

- Exploit scanning: a source whose requests match a signature on `exploit_probe_limit` (6) different paths
  within `exploit_probe_window` (60s) now scores `exploit_probe_score` (92) and is banned. Each probe alone
  (a webshell name, an appliance exploit path, a scanner User-Agent) only reaches review, so scanners that
  tried a dozen of them were never banned. A source that changes its User-Agent from request to request while
  probing (Googlebot, then ChatGPT-User, then Firefox: live decoy, 25 Dec 2026) is banned at
  `exploit_probe_ua_limit` (3) paths. Behind Cloudflare it is judged by the forwarded visitor address, like
  secret-file harvesting.
- Rule PA-8011: the FreePBX admin page asked for by the "xfa1" recon bot (90). It asked both decoy servers for
  /admin/config.php every hour for two days and scored 85 every time. A browser on a real FreePBX is untouched.

### Fixed
- RHEL 8 and its rebuilds (Rocky, Alma, Oracle Linux 8) and Ubuntu 20.04, which ship nftables 0.9.3: the firewall
  table failed to load as soon as a threat-intel or country list had entries, the nft-ingress fast path failed
  with any deny entry, and the DoS guard never loaded (its error blamed the kernel). nft 0.9.x cannot add elements
  to a set created in the same transaction that deletes the old table; the elements are now written inline.
- Alpine: SSH brute-force detection sat idle with the default settings. busybox syslogd writes sshd to
  `/var/log/messages`, which was not read; it now is when neither `/var/log/auth.log` nor `/var/log/secure`
  exists. Mail logs are also found in `/var/log/mail` (openSUSE/SLES).
- Installer: openSUSE Leap 16 failed when python3 was not installed yet (it asked for python311, which Leap 16
  does not have); Ubuntu 20.04 failed with "no Python >= 3.9" (python3 is 3.8 there; `python3.9` is installed now);
  Oracle Linux 8 and 10 did not enable their CodeReady Builder repository, so packet inspection was skipped; on
  Arch it ran `pacman -Sy` (a partial upgrade, unsupported there) and now installs without refreshing; the
  harmless "skip creation of man page" warnings from images without man pages are no longer shown.
- `.rpm` package: could not be installed on RHEL 8 and its rebuilds or SLES/openSUSE Leap 15 (it required
  python3 >= 3.9, and python3 is 3.6 there); it now also accepts python3.11 / python311. The `.deb` accepts
  python3.9 on Ubuntu 20.04. Python 3.14 is preferred where it is installed.
- CI: Python 3.14 (Fedora 43+, Ubuntu 26.04, Arch) joins the test matrix, and a new weekly workflow
  (`distros.yml`) runs the installer, the whole suite as root (live nftables tests with each release's own nft)
  and a probe on 30 distribution releases, and installs the built packages with each package manager.
- Alerts no longer show an entropy of "-0.0 bits/byte" for a payload of one repeated byte.
- eBPF connection checks no longer report connects to port 0 as "unusual connection". glibc's getaddrinfo()
  makes them to pick a source address and sends nothing; Postfix smtpd set it off on the live decoy.
- `port-authority ebpf status` no longer prints the whole BPF verifier log when site boundaries use the
  bounded-loop walk; it says why in one line ("bounded loop (no bpf_loop on this kernel)").
- Saving setup again on the dashboard dropped the alert channels and web logs that the first run set up, and
  turned the dashboard off at the next restart. The form now starts from the earlier answers, and an empty
  secret field keeps the stored secret. In the terminal, the logs setup added are offered again.
- The installer's last screen said "Mode: MONITOR" and "then enforce" whatever protection was chosen. It now
  says what the chosen setting does.
- The installer no longer prints the package manager's progress (it goes to
  `/var/log/port-authority-install.log` and is shown only on failure).
- The packet inspection warning now says it is optional, why it is off and how to turn it on, instead of the
  raw nftables error.
- The dashboard's setup result is a short list (each test alert, the AI helper, notes, the machine snapshot)
  instead of one run-on line, and the terminal setup shows each test alert result once.
- Site boundaries on kernels before 5.17: the 5.15 kernel refused the bounded-loop `lsm/file_open` program
  ("R1 unbounded memory access"), so site crossings could be reported but not refused. The compiler had dropped
  the bounds masks on the path buffer offset; they are now kept.
- Requests through Cloudflare (or another trusted proxy) that score below the blocking threshold now name the
  visitor in the event ("via shared proxy (cloudflare) for visitor ..."), and the event's country is the
  visitor's, not the edge's. Before, such events named only the Cloudflare edge address.
- eBPF site boundaries on kernels before 5.17 (Ubuntu 20.04/22.04 HWE 5.15, Debian 11/12): the blocking
  hook was refused ("invalid func unknown#181", `bpf_loop`), so `site_block` could never refuse an open. A
  bounded-loop version now loads there instead, and CI runs the live test with it too.
- eBPF site boundaries in Docker found no sites, because site discovery read the image's own `/`. It now
  uses `[compliance] host_root`; the compose file has a commented `/:/host:ro` line for it. Both found on
  the live test server (Plesk, Ubuntu 20.04, kernel 5.15).
- eBPF: running a setuid-root program was reported as "kernel-level privilege escalation" (score 95) when
  port.authority runs in a container, because the program's file is not visible there and `/proc/<pid>/exe` of
  a setuid process cannot be read without `CAP_SYS_PTRACE`. Seen on the live test server for every Plesk panel
  action (`/opt/psa/admin/bin/filemng`, `osdetect`). The agent now checks the program file in the kernel
  (`setuid_exe`), and a task that is already root (real or effective uid) gaining uid 0 is no longer reported.
- Docker: kernel blocking stayed off with "BPF LSM not loaded" even where the host loads it, because the
  container could not read `/sys/kernel/security/lsm`. The compose file now mounts `/sys/kernel/security`
  read-only, and when that file is missing `port-authority ebpf` says to add the mount instead of pointing at
  the kernel command line. Found while turning on kernel blocking on the live test server (Ubuntu 20.04, 5.15).
- A visitor banned on web-log evidence (the log names the real address behind Cloudflare) kept reaching the
  site: the kernel ban never sees them, because their packets come from Cloudflare's addresses. Their requests
  through any Cloudflare edge are now dropped too.
- "connection flood" is reported once per source per minute instead of for every connection past the limit
  (one source opening 306 connections in 10 seconds logged 29 identical events in the same second).
- Bans on shared egress addresses (Cloudflare WARP, 104.28.0.0/16) are no longer escalated. Many unrelated
  people browse from each, so the 24-hour, 7-day and then permanent bans meant for a returning attacker would
  have shut all of them out. They are still banned for the normal duration.

### Changed
- Kernel-level blocking by the pa-ebpf agent turns itself on: `[ebpf] block` now defaults to `"auto"`. Where
  the BPF LSM is loaded, the agent's learning period (`learn_period`, 1 hour, counted from the agent's first
  start) is over and the daemon is in selective or enforce mode, the kernel denies executable memory to
  services that never needed it while learning (never JIT runtimes) and memory access to services from
  anything but root-run debuggers. In monitor mode it only reports. `port-authority ebpf` says whether it is
  active and why not. `block = false` and `port-authority reload` lift every block within `sync_interval`
  (10 s), without a restart. `block = true` keeps its old meaning. When the agent cannot start, the status says
  why instead of "unavailable".
- On a kernel before 5.8 the pa-ebpf agent is not started at all (its BPF ring buffer needs 5.8; it used to
  retry and log an error every few minutes). `port-authority ebpf` says "the eBPF agent needs Linux 5.8 or
  newer". The other sensors are not affected.
- Docker compose file: the pa-ebpf agent's capabilities (`BPF`, `PERFMON`, `SYS_RESOURCE`) and
  `memlock: -1`, which kernels before 5.11 need for eBPF maps. Without them the agent did not start in
  the container.
- Fewer switches to flip at setup: seven local, detection-only features are now on by default. None of them
  bans, kills or quarantines anything by itself, and none contacts an outside service. Set
  `enabled = false` in a section to turn one off again.
  - `[sensors.authlog]` SSH brute-force detection. On a host with no auth log (no journald, no
    `/var/log/auth.log` or `/var/log/secure`) it stays idle with an info line instead of a warning.
  - `[scenarios]` application packs (`packs = ["auto"]`: only the applications found on the host).
  - `[deception]` decoy URLs. Decoy files and canary credentials are still created by hand.
  - `[fim]` file integrity monitoring, and `[malware]` web-shell scanning (quarantine stays off).
  - `[memory]` memory-map scanner. Without the host-defense drop-in it reads only what it may and says so
    in `port-authority memory`.
  - `[ebpf]` the pa-ebpf agent. Where the agent is not installed (pip or source installs without
    `--with-ebpf`) it stays idle with an info line instead of retrying and logging an error.
- Runtime exploit detection (`[runtime]`) is now on by default. (At first it was alert-only; see Added for
  blocking.) It needs root in the host's PID and network namespaces; the Docker
  compose file now sets `pid: host`, and without them the monitor logs a warning explaining what is
  missing and stays off. Checked on Debian 12, Ubuntu 22.04 and 24.04, Rocky Linux 9 and AlmaLinux 9
  with `scripts/distro-check/run.sh`: no alerts for normal activity, and all five attack-like tests
  caught.

### Security
- The audit log also redacts passwords, tokens and webhook URLs nested inside a command's arguments.

### Fixed
- eBPF site boundaries on kernels before 5.17 (Ubuntu 20.04/22.04 HWE 5.15, Debian 11/12): the blocking
  hook was refused ("invalid func unknown#181", `bpf_loop`), so `site_block` could never refuse an open. A
  bounded-loop version now loads there instead, and CI runs the live test with it too.
- eBPF site boundaries in Docker found no sites, because site discovery read the image's own `/`. It now
  uses `[compliance] host_root`; the compose file has a commented `/:/host:ro` line for it. Both found on
  the live test server (Plesk, Ubuntu 20.04, kernel 5.15).
- eBPF: running a setuid-root program was reported as "kernel-level privilege escalation" (score 95) when
  port.authority runs in a container, because the program's file is not visible there and `/proc/<pid>/exe` of
  a setuid process cannot be read without `CAP_SYS_PTRACE`. Seen on the live test server for every Plesk panel
  action (`/opt/psa/admin/bin/filemng`, `osdetect`). The agent now checks the program file in the kernel
  (`setuid_exe`), and a task that is already root (real or effective uid) gaining uid 0 is no longer reported.
- Docker: kernel blocking stayed off with "BPF LSM not loaded" even where the host loads it, because the
  container could not read `/sys/kernel/security/lsm`. The compose file now mounts `/sys/kernel/security`
  read-only, and when that file is missing `port-authority ebpf` says to add the mount instead of pointing at
  the kernel command line. Found while turning on kernel blocking on the live test server (Ubuntu 20.04, 5.15).
- A visitor banned on web-log evidence (the log names the real address behind Cloudflare) kept reaching the
  site: the kernel ban never sees them, because their packets come from Cloudflare's addresses. Their requests
  through any Cloudflare edge are now dropped too.
- "connection flood" is reported once per source per minute instead of for every connection past the limit
  (one source opening 306 connections in 10 seconds logged 29 identical events in the same second).
- Bans on shared egress addresses (Cloudflare WARP, 104.28.0.0/16) are no longer escalated. Many unrelated
  people browse from each, so the 24-hour, 7-day and then permanent bans meant for a returning attacker would
  have shut all of them out. They are still banned for the normal duration.
- Runtime monitor: a shell or `curl`/`wget` run as a service user (www-data, nobody...) from cron, `su`,
  `sudo` or ssh was reported as post-exploitation at 95. A WordPress cron line in www-data's crontab
  did this on every run. Such a process is no longer reported when it was started by one of
  `runtime.launchers` and no network service (nginx, php-fpm...) is in its ancestry.
- Runtime monitor: when port.authority runs in a container with `pid: host`, setuid-root programs that only
  exist on the host (Plesk's `/opt/psa/admin/bin/*` helpers, for example) were reported as "privilege
  escalation without exec" at score 85. The setuid check now looks through `/proc/<pid>/exe` first. A
  uid change from a process that exited before it could be inspected is now logged at a low score instead.
- Runtime monitor: an exec of a setuid-root program reports its uid change just before the exec event, and a
  wrapper that execs again at once (Plesk's `/opt/psa/admin/sbin/wrapper` runs `postconf`, `journalctl`,
  `sd-run` and others this way many times a minute) beat the setuid check, so each run was flagged at 85.
  A non-root to root change is now held for half a second, with a `/proc` snapshot taken at once, and is
  treated as an exec-time change when an exec of the same process follows. A change with no exec, or one
  from a process that exits first, is judged as before.
- Runtime monitor: a root process that moves its real uid to a user while keeping euid 0 was reported as
  "privilege escalation without exec" at 85. `su` run by root does this in its PAM session (pam_keyinit's
  `setreuid(user, -1)`), so Plesk's spam training, which runs `su - popuser -c sa-learn ...` for every
  mailbox, raised about 20 alerts a run. A process already known to be root is no longer flagged for
  this; one that dropped to a user and then regains root without an exec still is.

## [0.1.1] - 2026-12-24

### Fixed
- The .deb, .rpm, .apk and Arch packages failed to install on Python 3.9 and 3.10 (RHEL/Rocky/Alma 9,
  Debian 11, Ubuntu 22.04): they carried a tomli wheel built for CPython 3.12 instead of the pure-Python one.
  The release build now also installs the .deb on Ubuntu 22.04.

## [0.1.0] - 2026-12-23

First public alpha, field-tested against 3.5 million requests of old web logs and a live server running in enforce
mode.

### Added (field testing, 22–23 Dec 2026)
- `port-authority rules test`: run rules against old access logs (combined format or bare request lines, `.gz`)
  and see hits per rule, sources, status codes and how many were answered 2xx
- Secret-file harvesting detection: 5 different secret/config files from one source in 60 s bans
  (`secret_probe_limit`, `secret_probe_window`, `secret_probe_score`); URL-encoded paths such as `/%2eenv` count
- Visitors behind a trusted proxy (Cloudflare) are judged by the forwarded visitor address from the proxy's own
  packets: a harvester spread over many edges is caught and its later requests are dropped; edges are never banned
- Rules: PA-5007 React Server Components RCE (React2Shell), PA-6005 Node.js code injection, PA-8008 AI agent
  credential/config harvest, PA-8009 MCP server probe, PA-8010 open proxy probe; Jira path traversal
  (CVE-2021-26086) in PA-8004; zmap and SIP scanners in PA-8002
- Binary protocol identification on plaintext ports (TLS, split ClientHellos, SSH key exchange, DNS, RDP, SMB,
  databases, SOCKS, MQTT, null-byte probes and more), with malware protocols (Gh0st, Java serialization) scored
  higher than ordinary protocol-confusion scans
- Daily digest highlights: bans, near misses and attack types first seen this week; the digest is on by default
- XDP fast path falls back to the nftables ingress fast path when XDP cannot load
- OpenSSH 9.8+ "drop connection ... penalty" lines count as SSH failures (sshd's own PerSourcePenalties)
- Kubernetes DaemonSet has a readiness probe: a pod is ready once the daemon answers
- Dovecot 2.4 log lines: "Login aborted ... (auth_failed)" and "auth(<name>,<address>,sasl:...)<session>: <passdb>:"
- Exim 4.99 "authenticator failed for H=(helo) [address]" lines (the "H=" is new)

### Changed
- Retrained payload model: ordinary page requests flagged on old logs fell from 12.7% to 4.1%
- A browser/TCP fingerprint mismatch is now a small tie-breaker (+5 within the review band) instead of a score of
  its own (`fingerprint.mismatch_score = 0`, `mismatch_boost = 5`)
- Let's Encrypt (ACME) validation requests are never scored by the model, so certificate renewals cannot be blocked
- The eBPF agent stops retrying with one warning when the kernel refuses it (no endless error loop)
- Forensic snapshots work on hosts without `ps` (the process list is read from /proc)
- Shipped Wazuh rules load in Wazuh 4.9 (`<action>` instead of a `<field>` on a static field)
- IPv4-mapped addresses are written `::ffff:1.2.3.4` on every Python version in investigation queries

### Added (initial)
- nftables backend: a dedicated `inet port_authority` table; allow, deny and ban sets; atomic apply; incremental updates
- NFQUEUE sensor that inspects the first N packets of each inbound connection on all ports or a chosen list (TCP/UDP, IPv4/IPv6)
- Web-log sensor for nginx/Apache (combined and JSON formats, rotation-aware) for HTTPS visibility
- Tier 1: 31 built-in signature rules, plus custom rules in `rules.d/*.toml`
- Tier 2: bundled hashed n-gram model (seed baseline: 0% FPR and ~79% recall on held-out attack families), `port-authority train`, and behavioral detection (port scans, floods, 4xx storms, payload anomalies)
- Tier 3: asynchronous LLM review with Anthropic, OpenAI, Gemini, Ollama and OpenAI-compatible providers; redaction, rate limits, daily budget, caching and prompt-injection fencing; opt-in auto-ban
- Unix-socket control plane with `SO_PEERCRED` roles (root / admin group / viewer group), root-only commands, `require_sudo_for_admin`, and an audit log
- CLI: status, events, allow/deny/ban management, mode, analyze, llm, reload, audit, firewall, doctor, panic, train
- Installer for Debian/Ubuntu, Fedora, RHEL-family 8+, openSUSE/SLES, Arch and Alpine; systemd (sandboxed) and OpenRC services; optional sudoers policy
- Honeypot ports (handshake-verified) with 24h bans
- SSH / Postfix / Dovecot brute-force sensor (journald with trusted fields, or log files), plus alerts on success-after-failures
- Escalating bans (1h → 24h → 7d → permanent deny) with persisted offense history
- Threat-intel feeds (Spamhaus DROP v4/v6, FireHOL level 1, abuse.ch Feodo C2, custom) with sanitizing, caching and conditional downloads
- Country and ASN block lists and allow-only-countries per port (ipverse + RIPEstat data), plus optional `.mmdb` enrichment
- Kernel per-source rate limits (`[[ratelimit]]`) and review-band throttling
- Fast paths: nftables netdev ingress, and an experimental XDP program with a bpftool loader
- JA4 TLS client fingerprints with block/flag lists and a `ja4` top list
- Outbound monitoring: C2 feeds, webshell/reverse-shell and fan-out heuristics, `/proc` process attribution, optional blocking
- Alerts: Slack, Discord, ntfy, Telegram, email, webhook, with dedup, rate limiting and one alert per incident
- SIEM export (JSON lines with rotation; syslog JSON/CEF over UDP/TCP or /dev/log)
- Prometheus `/metrics` plus a Grafana dashboard, and a daily digest (LLM-written or template)
- False-positive / true-positive feedback: rule suppressions, training samples, LLM labels, `train --with-seed --feedback`
- Replay / dry run over access logs, auth logs and pcaps
- Local web dashboard with one-time login links, CSRF protection and role-aware actions
- Fleet mode: HMAC-signed ban sharing between servers
- Packages: nfpm spec for .deb/.rpm/.apk/Arch, AUR PKGBUILD, Docker image and compose file; release workflow builds and smoke-tests them
- LLM cost guard: daily/monthly token budgets, optional monthly USD limit, per-source and per-minute caps, per-call token limits, admin reserve, circuit breaker, persisted usage, budget alerts, `llm usage|pause|resume`
- Runtime exploit detection (process-events connector): services spawning shells/downloaders, executions from temp dirs
- pa-ebpf kernel agent (Go + CO-RE eBPF, amd64/arm64): real-time shellcode/executable-memory detection with caller attribution, memory injection and dumping, commit_creds privilege escalation, sensitive file and persistence access, unusual connections; fentry with per-hook kprobe fallback; optional BPF-LSM blocking; `port-authority ebpf`, `pa-ebpf --check`; live attack test in CI; per-architecture packages
- In-memory (fileless) attack detection: privilege escalation without exec, ptrace injection and masquerading from kernel process events; memory-map scanner for memfd/deleted/temp-dir code, injected libraries, LD_PRELOAD and /etc/ld.so.preload rootkits, bind shells and unexpected writable+executable memory; "restart needed" list for services running upgraded libraries; `port-authority memory`
- Deception: decoy URLs, canary credentials (web and SSH), watched decoy files
- Attack-chain correlation (incidents) with post-exploitation linking and campaign clustering
- LLM-written virtual patches with ReDoS/false-positive validation and approval workflow
- `ask` (natural-language questions over a read-only query DSL) and `investigate <ip>`
- Active learning with poisoning-resistant, guarded retraining
- Suricata / Emerging Threats rule import (buffer-aware translator)
- Client fingerprints: HTTP header order (`pah1`) and TCP SYN OS mismatch, headless-browser detection
- Outbound DNS monitoring: blocklists, DGA heuristic, tunnelling detection
- CVE awareness: OSV + CISA KEV, mapped to listening ports, with stricter scoring on exposed services
- Response playbooks (ban, kill, suspend, forensic snapshot, script, notify) with approvals
- SSH and HTTP tarpits, optional redirection of banned sources
- Self-hosted hub console with signed policy distribution and opt-in community feed
- Kubernetes DaemonSet manifests, forwarded-traffic protection, pod/workload enrichment
- Dashboard: LLM budget (with pause button) and incidents panels; new Prometheus gauges
- Reverse-proxy decision hook (`[proxy]`) for nginx (tested), Caddy, Traefik, Envoy and HAProxy: HTTPS requests inspected after the proxy decrypts them; proof-of-work browser challenges with signed pass cookies, waiting room, password pages, block page; `port-authority proxy`
- OWASP Core Rule Set import (`[crs]`, `port-authority crs` / `rules import-crs`): SecRule translator with chains, paranoia levels, CRS anomaly scoring, `.data` files, release archives
- OpenAPI 3 enforcement and API discovery (`[api]`, `port-authority api`), including shadow-API listing and OpenAPI skeleton export
- File integrity monitoring (`[fim]`): hashed baseline, inotify real-time checks, package-checksum verification (dpkg, rpm, apk, pacman), setuid/persistence scoring
- Malware/web-shell scanning (`[malware]`): built-in heuristics, YARA, ClamAV (clamd INSTREAM), VirusTotal hash lookups with rate limits; quarantine and restore
- MITRE ATT&CK tags on every event (`events --technique`, `port-authority attack`), CEF field and Elastic Common Schema export (`format = "ecs"`)
- Configuration assessment (CIS-inspired host checks, daily, alerts on new failures) and compliance evidence reports for PCI DSS 4.0, HIPAA, NIST 800-53, ISO 27001 and SOC 2 (`port-authority compliance`)
- Application scenario packs (`[scenarios]`): WordPress, Nextcloud, mail, databases, FTP, VPN, Jenkins, Grafana, Gitea, phpMyAdmin, web scans; auto-detection; custom JSON/TOML scenarios; journald fallback
- Edge ban push (`[edge]`): Cloudflare IP lists, AWS WAF v2 IP sets (SigV4), signed webhooks; reconcile loop that keeps foreign entries
- Seventh review pass (what the tool writes into pages, headers, prompts and generated rules from text it did not choose), fixed:
  - **the challenge pages could be used against the site they protect.** They are served under the site's own name, and the return address (`back`) went unchecked into a script (`</script><script>...` and `javascript:` addresses ran there), into the Location header (a line break added headers of the sender's choosing; `/\evil.example` left the site), and a character outside latin-1 crashed the handler. The address must now be a plain path on the same site, and it is escaped for the place it is written to
  - **the hub's status page ran what a node reported**: a string where a counter belongs went into the page unescaped. Node status is cleaned at intake (short names, whole numbers) and everything on the page is escaped
  - a journal message with a line break in it was read as two messages (`journalctl -o cat` prints it that way; confirmed with a real journald), so the second line could imitate a failed login from any address; and the short text form shows the program name the sender claimed. The journal is now read as records (`-o json`): one message is one record, the program name is the kernel's, and a message with a line break is not counted
  - the daily digest and the readiness explanation sent rule reasons (which can quote an attacker) to the LLM without the fence every other prompt uses
  - an imported rule archive could unpack without limit in the daemon's memory
  - name checks that ended in `$` accepted a trailing line break (hot-patch class and function names)
- `doctor` says when PostgreSQL's logging cannot show who failed to log in, and what to set
- Fleet: a ban on an IPv6 prefix travels as the address that was seen, so every node covers it by its own `firewall.ipv6_ban_prefix` (it used to arrive as the prefix's first address, which is nobody)
- **Autonomy level `full` builds and applies its own patches, and only where that cannot break a working application** (docs/autonomy.md, "Patches of its own"):
  - hot patches: for each known-exploited CVE the CVE scan finds, the LLM is asked for a draft; the drafted method gets a call counter (`observe`: nothing else changes) for `hotpatch_soak`; one call and the draft is held for a person; never called, and the patch goes into each process that was itself watched for `hotpatch_restart_soak` without a call (later-started ones too); a process that calls it while watched takes it out everywhere; a patched program that dies rolls it back and stops further hot patches. It handles only drafts it made itself
  - virtual patches: promotion now also needs that the rule matched no request that nothing else found suspicious and the server answered normally, such requests from at most `patch_max_clean_sources` sources, and the LLM calling each of them an attack; for `patch_watch` after promotion a rule the LLM then calls wrong is taken out again (the counts alone never do that: an attacker could produce them)
- `hotpatch observe <id>` and `mode = "observe"`: count the calls of a method in running JVMs (a bytecode prefix, verified for Java 8 to 21 class files) and Python 3.14+ programs before deciding to switch it off
- `port-authority llm eval`: the configured LLM measured with the reviewer's own prompt on 60 cases whose answer is known (attacks, harmless requests that look odd, attacks carrying a prompt injection), on your own labelled events (`--mine`) or your own cases (`--file`); reports missed attacks, false alarms, what `auto_block` would have banned, injection resistance, unusable answers, latency, tokens, and what the inline engine does alone on the same cases
- Eighth review pass (the new autonomous paths, and what else acts on a number an attacker can move), fixed:
  - a hot patch switched from `apply` back to `check` in config.toml stayed in the processes that had it
  - one stored hot-patch draft that no longer validates stopped every other hot patch from being applied; a damaged proposals file could stop `hotpatch status` and the autonomy loop
  - one failing step of the autonomy loop kept the later ones (among them the ones that take things back) from running
  - the scheduled pass, an admin's `hotpatch run` and a rollback could attach to the same process at the same time
  - `hotpatch draft --file` sent up to 200 KB to a control socket that takes 64 KB
  - two JVMs under different users sharing one `/tmp` refused each other's agent jar
  - **the review prompt showed its answer format with a text value that had no quotes** (`"reasoning": one or two sentences`). Found by running `llm eval` against a real small model (Llama 3.2 3B), which copied it: 8 of its first 9 answers were not JSON and counted as "uncertain". The format is now shown as valid JSON with each field described underneath; the same model then answered in the format every time
  - two threads saving the same state file at once left a stray `<file>.<pid>.<thread>.<n>.bak.tmp` behind each time, each one holding an old copy of the state (renaming a file onto another name of itself does nothing). Found in the stress run's state directory
  - the LLM's second look at what a shadow rule matched sent those requests without the redaction every other review gets
  - a request that only a CVE shield or a CRS rule had flagged counted as "ordinary traffic" against a shadow rule
  - an advisory fetched from OSV filled the draft prompt with version lists; the summary, details, package names and references are now what is sent (61 KB became 2 KB for CVE-2021-44228)
- Sixth review pass (running the real services instead of trusting their documentation: MariaDB, PostgreSQL, exim, Dovecot, vsftpd, ProFTPD, nginx, Apache; `tests/live/service_logs_live.sh`, their lines kept in `tests/fixtures/live_logs/`), fixed:
  - **a request could be hidden from the web log sensors**: any client may send a Basic-auth user name, nginx writes it with its spaces, and a line with such a name was unreadable to the web log sensor and to every access-log scenario. A request sent with the user name `a b` (a SQL injection, a `/.env` probe, a WordPress login) was never inspected
  - a raw quote in a URL is written as `\x22` (nginx) or `\"` (Apache); the escapes were not decoded, so the rules that look for the quote did not match, and on Apache such a request also dropped out of the 404-scan count
  - one of the rewritten patterns could still be pointed at another address: Dovecot writes a line that ENDS with the user name ("... disallowed by auth_username_chars ... (username: NAME)"), and the pattern took the last address of the line
  - MariaDB failures for unknown users were missed (their line has no "(using password" part)
  - ProFTPD's "Root login attempted" was not counted
- PostgreSQL failures are read with the default log prefixes: with `log_connections = on` the address comes from the "connection received" line of the same process id (custom scenarios can do the same with `"link"`)
- The hub counts community reports for an IPv6 source per /64, and keeps at most 200,000 sources
- Read-only accounts get a share of the daemon, not all of it: `general.viewer_seconds_per_minute` (20) of command time and `general.viewer_parallel` (4) commands at once per uid, then "busy"
- The web log sensor reads Apache's vhost_combined format (Debian's `other_vhosts_access.log`)
- Fifth review pass (who writes which part of a log line, what a read-only account can set in motion, per-source counters under IPv6), fixed:
  - **a client could name somebody else in a log line and get that address banned.** Services write the client's own words into their logs, and the patterns took the first address they found: logging in to sshd as the user `x from 8.8.8.8 port 22 ssh2`, `EHLO [8.8.8.8]` to exim, a MySQL or PostgreSQL user name, a Dovecot, vsftpd, phpMyAdmin, Gitea or Nextcloud login name, or a URL in Grafana's request log each counted as a failure from 8.8.8.8, and one program's line quoting a client could pass for another's. Every pattern of the auth log sensor and the scenario packs now starts at the line header, belongs to one program and reads the address only where the client cannot write; formats with no such place are reported, never banned. Checked against a real sshd (`tests/live/sshd_log_live.sh`); PostgreSQL needs `log_line_prefix = '%m %h [%p] ...'` now (docs/scenarios.md)
  - an assessment somebody asked for (`compliance assess`, a report) became the baseline, so a check that had started to fail in between never raised its alert at the next scheduled run; and a viewer could start the scan and rewrite the file. Only the scheduled run moves the baseline now, and a viewer gets the latest result
  - banned IPv6 sources that were redirected to the tarpit met no listener there (it bound IPv4 only) and got a connection reset
  - the tarpit's per-source time table and the throttle list grew without limit
- Everything that counts per source uses the unit a ban covers (for IPv6 the /64): port-scan and rate tracking, failed logins, scenario thresholds, kernel throttles and `[[ratelimit]]` meters, the stored-events limit, the LLM's per-source budget, the proxy hook's rate, the tarpit's cap. Spreading over the addresses of one /64 no longer stays under a threshold
- Sources banned as a /64 are redirected to the tarpit like those banned by address
- Log lines that a forged UDP packet can produce (OpenVPN handshakes that never complete, strongSwan) are reported and alerted but never ban or throttle; custom scenarios can say `"source_proven": false`
- Fourth review pass (who can get whom banned, an authorization and secret-leak audit over every command, the Kubernetes pod reproduced locally, IPv6 corner cases), fixed:
  - **one forged packet could get any address banned**: a UDP packet, or a TCP SYN carrying data, with an attack string in it banned the address it claimed to come from (your DNS resolver, a payment provider, your office). A ban now needs a source proven by a completed TCP handshake: the kernel rules hand over only the opening SYN and packets of connections conntrack has marked `assured`; evidence from UDP or a SYN drops the packet but never bans, for the engine and for every later judge (LLM, autonomy, playbooks, incident linking). `engine.ban_unverified_sources` restores the old behaviour
  - **other people's credentials were kept in events**: a flagged request's excerpt (session cookies, bearer tokens, passwords, card numbers) was stored, shown to the viewer role, exported and sent in alerts. They are now masked first (`general.redact_events`); what looks like an attack stays readable
  - **IPv4 clients logged as `::ffff:a.b.c.d`** missed the allow list and were banned in the IPv6 set, where the ban matched nothing
  - commands run inside the Kubernetes pod read the image's example config instead of the ConfigMap (found by running the daemon exactly as the DaemonSet does, on a read-only root filesystem with the manifest's capabilities: `tests/live/pod_emulation.sh`)
  - a counter missing from the pipeline's table would have raised in the packet path; ban and list entries written by a newer version made a downgrade drop them all
- IPv6 bans cover the source's /64 (`firewall.ipv6_ban_prefix`, default 64): one customer rotating through their addresses is one ban, repeat offences count for the /64, and the ban stays on a single address for local networks, NAT64/Teredo ranges and any /64 holding an allowlisted or `never_ban` address. Masked hash-set lookup in nftables with a fallback for old nft; native in the XDP map
- Events, labels, audit lines and incidents wait in memory while the database cannot take writes (up to 10,000) and are stored afterwards with their ids: on a really full disk the live test now loses nothing
- The kernel's ban sets have a size limit (twice `firewall.max_bans`)
- Third review pass (memory growth with many sources, a really full disk, control-socket and fleet fuzzing, attacker text in outputs), fixed:
  - **the daemon stopped when the disk filled up**: the first failed save of `lists.json` ended the main loop. Periodic jobs are now isolated; state that cannot be saved is remembered and written when the disk allows; commands say when their change is not on disk; `status` and an alert (kind `storage`) report it; low free space is alerted before that (`general.min_free_mb`)
  - **memory grew without bound with many source addresses**: the per-source table of the event store kept one entry per address for ever and scanned the whole table on every event once it was large (a 150,000-source run took 340 s, now 51 s); the ban table, offence history and two smaller tables had no ceiling either. New `firewall.max_bans` (100,000) with early eviction and an alert
  - **a process name or request containing a line break could end alerting**: the mail subject raised an error that nothing caught, in the only thread that sends alerts. Titles and bodies are cleaned, any delivery error is contained, Slack text is escaped (`<!channel>`, links) and Discord mentions are off
  - **terminal escape sequences in attacker-chosen text reached the admin's terminal** through `events`, `event` and other commands; the daemon log could be given forged lines the same way. Control characters are written out, log messages stay on one line
  - an OWASP CRS chain with an unreadable link kept its other conditions (a rule broader than written) and could swallow the next rule; a byte range that is not a number aborted the whole import
  - idle connections on the control socket had no limit (a viewer-group member could keep an admin's commands out); the hub stored events from nodes without checking their types (one node could break the console's overview); fleet bans with a non-finite `ttl` dropped the connection; a damaged database or full disk made every write raise into the detection path
- Event database: runtime integrity check (`general.db_check_interval`, `doctor --check-db`), replacement without a restart, salvage of readable rows (labels, audit, incidents) with ids continuing, memory-only mode when the disk keeps failing
- `port-authority doctor --repair` (`--restore FILE [--from bak|damaged]`, `--clean`): look at and restore state files that were set aside
- Type checking now covers every module with no exemption list (201 findings cleaned up)
- Second review pass (concurrency stress, damaged-state starts, config and HTTP fuzzing, real CrowdSec/systemd/Kubernetes checks), fixed:
  - **a quoted boolean switched features on**: `enabled = "false"` is text, and text counts as true. No setting's type was checked for booleans, lists or sub-tables (`service_users = "www-data"` was read letter by letter; `firewall = 5` was accepted). Every value is now checked for its kind and refused with a message that names the setting; a further 138 setting/error combinations that ended in a Python traceback are plain errors now
  - **one damaged state file kept the daemon from starting** (an empty `lists.json` after a power cut was enough; also `virtual_patches.json`, `campaigns.json`, `suppressions.json`, `deception.json`, imported rule files, `events.db`, a retrained model). Damaged files are now set aside as `*.damaged`, said in `status` and `doctor`, and the daemon starts; the lists, the chosen mode and six other files fall back to their previous version (`*.bak`)
  - **with TLS on, one idle connection stopped the dashboard, the fleet listener and the hub** (the handshake ran in the accepting thread); and no listener had a timeout or a connection limit, so silent clients held a thread each for ever. All listeners now share a guarded server (timeouts, limits in total and per client, handshake per connection)
  - **the model promoted by guarded retraining was dropped at every restart** until the next config reload (the learner is created after the first pipeline)
  - the Kubernetes DaemonSet started the container with a command that does not exist (`run`; the pod would crash-loop), and an optional Secret mounted with `subPath` left a directory where `secrets.toml` should be, which crashed the secrets loader
  - state files were saved through one shared temporary name: two saves at once made one of them fail (`crs disable` answered "internal error") and could publish a half-written file; saves were not flushed to disk before the rename. All saves now go through one helper (own temporary file, fsync, rename)
  - an unreadable `secrets.toml` was treated as "no key set" by the proxy hook, which then accepted requests without its shared key; it now refuses them. Invalid UTF-8 in the file broke `status`; set-key commands no longer overwrite a file they cannot read
  - numbers too large for the database (`events --min-score 9223372036854775808`), a `Content-Length` of `-1` or `abc`, non-object JSON sent to the hub, an unknown quarantine id, and two `crs clear` at once answered with "internal error", a dropped connection or a hang
  - half a line left in `feedback.jsonl` by a crash made retraining fail, and the next sample was glued to it
  - hub heartbeats are validated before any state is changed
- Type annotations for the daemon's shared parts (`daemon_types.py`) and a `mypy` gate in CI: the daemon assembly and all new modules are checked in full, older modules are listed for clean-up. It found nothing as serious as the bugs above, but removed the class of mistake behind two earlier "internal error" bugs
- Real-environment checks: `systemd-analyze verify`/`security` on the unit and every drop-in, Kubernetes manifests against the official schemas, the CrowdSec bouncer against a real Local API (`tests/live/crowdsec_live.py`), Wazuh rules over real exported records; CI jobs for a real systemd service, a kind cluster and a Wazuh manager
- CVE-2026-143204 shield: on kernels with the BPF LSM, `listen()` on a socket that has connected is refused with an error instead of killing the caller (compiled, not run: see docs/shields.md)
- CVE monitor: the running kernel is included, and `status`, `cve` and `doctor` flag a kernel that is installed but not running yet ("REBOOT PENDING")
- File integrity: scheduled re-hash of critical files and setuid programs, which catches a change that restored the timestamps (`[fim] rehash_interval`, `rehash_paths`)
- Review pass, fixed:
  - credentials could follow an HTTP redirect to another host (LLM keys, the CrowdSec bouncer key, feed passwords, edge tokens, webhook secrets): requests with a body are no longer redirected, https never downgrades, and only harmless headers cross to a different host
  - hot patches could not work under the shipped systemd unit (no CAP_SETUID/CAP_SETGID/CAP_SYS_PTRACE): new drop-in `hotpatch.conf`, `install.sh --with-hotpatch`, and `port-authority hotpatch` now says what is missing; the attach helper no longer needs the target user to read port.authority's install directory
  - `port-authority dns update` (DNS monitoring off) and `cve scan` (network down) answered "internal error"; a new test calls every daemon command to catch this class of bug
  - docs said `port-authority secrets set`; the command is `secret` (`secrets` is now an alias); the README showed a `hub ui-token --generate` flag that does not exist
  - one malformed rule aborted a whole OWASP CRS import; it is now skipped and counted
  - autonomy counted an admin moving to a stricter mode as a reversal, and emergency enforce started under autonomy was missing from its ledger (now recorded and undoable)
  - `runtime.json` (chosen mode, emergency, autonomy state) could be corrupted when two threads saved at once
  - hot patch status could fail while a pass was running; redrafting an approved draft lost track of the applied patch; rows of deleted patches lingered
  - Wazuh rule 100703 listed action names that do not exist and missed `throttled`
  - prompting commands run without a terminal ended in a traceback
- Partial CVE shield for CVE-2026-143204 (TCP socket role change, the second "Use-After-Rebirth" bug): `connect()` on a socket that has listened is refused; a process calling `listen()` on a socket that has connected is killed and that listener is silenced; turns itself off on kernels that carry the fix (read from kernel type information); needs kernel 5.11+ and cgroup v2
- CVE shield for CVE-2026-143466 ("Use-After-Rebirth", IPV6_ADDRFORM): the agent refuses `setsockopt(IPPROTO_IPV6, IPV6_ADDRFORM)`, which the fixed kernels removed; exemptions and count mode as for the other shields
- Hot patch drafts: `port-authority hotpatch draft --url|--file` asks the LLM to read an advisory and name one method to patch; the draft runs in check mode on matching processes until an admin approves it (`hotpatch proposals|approve|reject`); never approved by autonomy
- Hot patches (`[hotpatch]`, off by default): replace one method of a running Java 8+ program (through the JDK attach mechanism and a small agent, `data/pa-hotpatch.jar`) or Python 3.14+ program (`sys.remote_exec`) so it throws or returns an empty value; presets `log4shell` and `text4shell`; `check` mode; re-applied to restarted processes; `port-authority hotpatch [run|remove]`. [docs/hotpatch.md](docs/hotpatch.md)
- Autonomy level `full`: selective -> enforce after `enforce_after` (7d) with a clean readiness report and no recent reversals; a 48h probation rolls back to selective on the first blocked event you mark as a false positive
- Fixed: virtual-patch validation and `investigate` used the label "false_positive", but marks are stored as "fp", so your false positives were never part of the benign corpus
- Graduated autonomy (`[autonomy] level = manual|assisted|autonomous`, default manual): 1h bans only when the LLM and a signature or the model agree; LLM-written virtual patches run in shadow for 24h, then are promoted only if they revalidate and stayed narrow; guarded retraining with the previous model kept; monitor -> selective when readiness says ready (never full enforce); a ledger with undo for every action, an hourly cap, and a breaker that drops back to manual when you reverse its actions. `port-authority autonomy [undo|off|resume]`. [docs/autonomy.md](docs/autonomy.md)
- CrowdSec: use a CrowdSec engine's ban decisions as a read-only bouncer (`[crowdsec]`, `port-authority crowdsec`), and CrowdSec Console "Raw IP List" blocklists as authenticated feeds (`[[intel.custom]] auth_secret`, per-feed `refresh`, gzip). [docs/crowdsec.md](docs/crowdsec.md)
- Kubernetes/Docker container logs: `[[sensors.weblog]] path` takes a glob, CRI and Docker JSON wrappers are removed (partial lines joined), new pods are followed, and events name the pod
- Coexistence: `doctor` and the daemon detect CrowdSec, fail2ban, Suricata, Falco, Tetragon, Shirudo, Wazuh, OSSEC, ClamAV and auditd and say what overlaps; NFQUEUE numbers move off queues another program uses; Wazuh rules and localfile in `packaging/wazuh/`; exported JSON carries `"product": "port.authority"`. [docs/coexistence.md](docs/coexistence.md)
- DoS guard (`[dos]`, on by default, counts only in monitor mode): per-source cap on open TCP connections (contains Slowloris-style attacks from one address), per-source limit on new connections, and an alert during SYN floods; own nftables table so counts survive list and mode changes; exemptions for private ranges, trusted proxies and the allow list; `port-authority dos`, alert kind `dos`, `pa_dos_*` metrics. [docs/dos.md](docs/dos.md)
- AI safeguards and economy ([docs/ai.md](docs/ai.md)): LLM "benign" labels wait for an admin before they can train the model (`port-authority feedback pending|approve|reject`, `feedback.llm_benign_needs_review`); model report card against your fp/tp marks (`port-authority model report`); one LLM review per group of similar events (`grouped` in `llm status`); resource profile that turns heavier scanners down on small servers (`[general] profile`, `port-authority profile`); optional LLM summary of the readiness report (`port-authority readiness --explain`)
- Opt-in update check (`[updates]`, `port-authority update`, alert kind `update`); it never installs. Design for signed automatic installs in [docs/updates.md](docs/updates.md)
- `selective` mode (blocks only signature rules at or above `automode.selective_min_score`, the CVE shields and the deny list), a readiness report and prompt (`port-authority readiness`), and opt-in, time-boxed emergency enforce after a confirmed incident (`[automode]`); the correlator now publishes `incident` events
- CVE shields (`[shields]`, `port-authority shields`): narrow blocks for CVE-2026-52910, CVE-2026-46300, CVE-2025-39682, CVE-2026-136270 (pa-ebpf: cgroup/setsockopt and exec programs, no BPF LSM needed, `--shields-only` agent mode), CVE-2026-139281 (nftables chain before defragmentation) and CVE-2026-53266 (modprobe block). Per-shield off / count-only, auto mode that follows monitor/enforce, exemptions by user, cgroup and IPv6 network
- Kubernetes `PortAuthorityPolicy` CRD: per-workload exec deny/allow (alert or kill), egress allowlists (nftables forward rules with counters), pa-ebpf memory blocking flags per pod
