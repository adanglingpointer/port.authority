# Threat model

## What port.authority helps with

| Threat | Mechanism |
|---|---|
| Opportunistic exploitation of known bug classes (SQLi, RCE, traversal, Log4Shell…) over plaintext protocols | Rules and the model on the first packets of each connection, followed by a ban |
| The same attacks against HTTPS sites | The web-log sensor bans the source after its first malicious request |
| Port scans, connection floods, content discovery (404 storms) | Behavioral thresholds |
| Slowloris-style attacks and connection floods from one address | DoS guard: per-source cap on open connections and on new connections, in the kernel ([dos.md](dos.md)) |
| Novel payloads that resemble known attack families | The inline model generalizes beyond exact signatures |
| Novel or ambiguous payloads | Anomaly scores route them to LLM (or human) review |
| Known-bad networks | Deny list, threat-intel feeds, country/ASN rules enforced in the kernel |
| Credential brute force on SSH / mail | Auth-log sensor, escalating bans |
| Opportunistic scanners | Honeypot ports (handshake required), escalating bans, fleet-wide sharing |
| A compromised host calling home | Outbound monitor (C2 feeds, webshell and fan-out heuristics), optional blocking |
| Known-malicious TLS clients | JA4 block / flag lists |
| In-memory attacks, in real time (eBPF agent) | Shellcode making memory executable (caller in anonymous memory, works inside JIT runtimes), memfd code, memory access into services (ptrace/process_vm/proc mem), `commit_creds` privilege escalation, secret reads and persistence writes, unusual connections; optional BPF-LSM blocking |
| In-memory (fileless) attacks | Kernel process events: root without exec, ptrace injection, kernel-thread/daemon masquerading. Memory-map scans: memfd/deleted/temp-dir code, injected libraries, `LD_PRELOAD`, `/etc/ld.so.preload`, bind shells, new writable+executable memory |
| Successful exploitation (code running on the host) | Runtime monitor: services spawning shells/downloaders, executables from temp dirs; correlation links it to the exploit source and bans it; playbooks can suspend/kill and snapshot |
| One hacked site reaching into the others on a shared host (reading their `wp-config.php` or `.env`, planting code) | Site boundaries (eBPF agent): a process of one site's user opening another site's files is reported, and refused in the kernel with `site_block`; the configuration assessment (PA-SCA-060..068) checks that sites have separate users and private secrets to begin with |
| Intruders exploring after a foothold | Decoy files and canary credentials (inotify, auth log, request scoring) |
| Botnet campaigns hitting many sites with one exploit | Campaign clustering blocks later sources on their first request |
| Newly published exploits | Imported ET rules (refreshed daily), LLM-written virtual patches, CVE-aware stricter scoring on exposed vulnerable services |
| Malware on the host resolving C2 / DGA domains, DNS exfiltration | DNS monitoring (blocklists, DGA heuristic, tunnelling patterns) |
| Attacks inside HTTPS, before they reach the app | Reverse-proxy hook: the full pipeline plus OWASP CRS and OpenAPI checks on decrypted requests; block, challenge or allow per request |
| Bots and floods that a hard block would turn into false positives | Proof-of-work challenges, waiting room, rate limits in the proxy hook |
| Abuse of undocumented or out-of-spec API calls | OpenAPI enforcement; discovery of shadow endpoints |
| Trojaned binaries, persistence, new setuid files | File integrity monitoring with package-checksum verification |
| Web shells and dropped malware | Malware scanning (heuristics, YARA, ClamAV, VirusTotal hashes), quarantine |
| Brute force against applications whose failures are only in their own logs | Scenario packs (WordPress, mail, databases, FTP, VPN, CI and admin tools) |
| Attackers hitting other servers behind the same CDN/WAF | Edge push of bans to Cloudflare / AWS WAF |
| Local privilege escalation through kernel/glibc bugs, known ones and their unknown relatives, before the fix is installed | Shields by attack class: refuse what a whole family of bugs needs (kernel socket protocols for non-root users, dangerous variables in setuid programs, rarely used kernel modules...) and catch page-cache tampering of setuid programs and account files (Dirty Pipe, Dirty Wrap and the next one), dropping the poisoned copy (they do not fix the bug; other routes may exist) |
| A container started with the power to take over the host (CI jobs or apps with the Docker socket mounted: GitRoot) | Container guard: privileged containers, host mounts and host namespaces scored at start, learned per image, paused in enforce mode; services connecting to the runtime socket reported (eBPF) |
| Dependencies that install-time scripts turn into malware (typosquatting, abandoned names re-registered: Skill Rotsquatting) | Runtime monitor: an install script that downloads code is reported, one that pipes it into a shell is blocked; coding agents are not mistaken for network services |
| A compromised container doing things its workload never should | PortAuthorityPolicy exec deny/allow, egress allowlists, memory blocking |

## What it does not help with

- **Credential-based attacks** with valid passwords or stolen tokens, which look like normal logins
- **Business-logic and authorization flaws** (IDOR, privilege escalation inside the app)
- **Supply-chain compromise** and malicious updates, beyond install scripts that fetch and run code: a malicious
  package whose code only runs when your program imports it looks like your program
- **Encrypted protocols other than HTTP-with-logs** (SSH, TLS to non-web services, VPNs): only metadata and behavior are visible
- **Attacks from allowlisted sources**, which bypass inspection by design
- **Volumetric DDoS**: upstream filtering is needed
- **Distributed slow or low-rate attacks** in which every address stays under the DoS guard's limits: use server timeouts, the proxy hook's challenges, or a CDN
- **Spoofed SYN floods**: the kernel's SYN cookies keep the service reachable and the DoS guard alerts, but spoofed sources cannot be filtered on the host
- **Outbound C2 using legitimate services** (cloud storage, popular APIs): the outbound and DNS monitors only know threat feeds and heuristics; DNS tunnelling to a resolver other than the host's is not seen
- **Short-lived or well-hidden in-memory code**: the memory scanner takes snapshots every `memory.interval`, so code that is injected, runs and is unmapped in between is missed; code inside a JIT runtime's legitimate executable memory, or that never escalates privileges, injects, renames itself or opens a port, looks normal

## Risks introduced by port.authority, and their mitigations

| Risk | Mitigation |
|---|---|
| Locking yourself out | Starts in `monitor` mode. `fail_open` defaults to true. The CLI refuses to deny or ban your own SSH client address without `--force`. Denies broader than /8 (IPv4) or /16 (IPv6) need `--force`. `never_ban` covers private ranges. `sudo port-authority panic` removes everything. |
| False positives blocking customers | The model alone can't block (capped at 85). Bans are temporary (`ban_duration`). LLM auto-block is opt-in. Every block is visible in `port-authority events`. |
| Daemon crash or overload | Queue `bypass` (fail-open). Packet-handler exceptions accept the packet. Bulk traffic never leaves the kernel. |
| Attacker-controlled data reaching the LLM (prompt injection) | The excerpt is fenced with random nonce markers. The system prompt treats it as data, and injection attempts as evidence of malice. Output must match a strict JSON schema. The *only* action a verdict can take is a temporary ban of the source it is judging, which never applies to allowlisted or `never_ban` addresses. It can't allowlist, unban, or touch anyone else. |
| An attacker using the LLM to ban third parties | Only the *observed source address* of the traffic can be banned, and only when that address is proven: evidence from a UDP packet or a TCP SYN is never enough for a ban, for the engine, the LLM, autonomy, playbooks or incident linking (see "Forged source addresses" below). |
| Leaking secrets to the LLM provider | Redaction (Authorization, cookies, passwords, tokens, JWTs, API keys, card numbers). `send_payload = false` sends metadata only. The source IP isn't sent by default. Local models via Ollama are supported. |
| API key theft | `secrets.toml` is 0600 root. Keys are never logged, never returned over the socket (only masked), never accepted on the command line, and redacted from the audit log. Setting keys is root-only by default. systemd credentials are supported. |
| Privilege escalation via the control socket | Identity comes from `SO_PEERCRED` (kernel-verified). Socket mode is 0660 `root:port-authority`, and the directory is 0750. Requests are limited to 64 KB. Every admin action, including denied attempts, is audited. |
| Daemon compromise via a malicious packet | Hand-written bounds-checked parsers. No shell invocations (`nft` gets its input on stdin, and every address is validated by `ipaddress` before being written into a script). systemd sandboxing: capability bounding set, `ProtectSystem=strict`, `NoNewPrivileges`, syscall filter. |
| Autonomy acting on a wrong judgement | Off by default. Bans need the LLM *and* a signature or the model, and last 1h; AI-written rules prove themselves in shadow; never full enforce, never kernel rules, never allowlisting; hourly cap; every action undoable; reversing two of its actions in a day stops it |
| Hot patches as a way into other processes or the host | Off by default; only methods from config.toml, vetted presets, or LLM drafts that an admin approved or (autonomy `full`) that the running programs were watched never calling; the LLM names a method and nothing else, it writes no code; the attach helper runs as the target's user; nothing from the target (its java/python) is executed; files in the target's /tmp via O_EXCL\|O_NOFOLLOW on a directory handle; the attach socket must be a socket owned by the JVM's user; SIGQUIT only to JVMs that handle it |
| An LLM hot-patch draft that switches off a method the application needs (a wrong draft, or an advisory written to cause one) | Autonomy applies a draft only at level `full`, only its own, and only after the method carried a call counter for `hotpatch_soak` and was never called; every process is watched itself before it gets the patch, later-started ones too; one call anywhere takes it back to a draft; a patched program that dies rolls it back everywhere and stops further hot patches. Not covered: a method used less often than the watch lasts (docs/autonomy.md) |
| An AI-written rule that blocks ordinary requests | Promotion needs, on this host's own traffic: no match on a request nothing else found suspicious and the server answered normally, such matches from at most 3 sources, and the LLM calling each one an attack; watched for 24h after promotion |
| An attacker getting a promoted rule switched off again (sending the attack from several addresses so that it looks like ordinary traffic) | Counts alone never take a rule out of force; the LLM must call one of the matched requests harmless (they are sent fenced and redacted, like any review). If it cannot be asked, the rule stays and the admin is alerted. A prompt injection that gets a "benign" out of the model remains possible: `port-authority llm eval` measures how easily your model is talked round |
| Autonomy at level `full` enforcing on a wrong judgement | Opt-in; a week in selective plus a clean readiness report and no recent reversals first; a 48h probation that rolls back on one marked false positive and does not retry until an admin re-arms it |
| A poisoned or hijacked CrowdSec LAPI (or Console list) pushing bans for your own addresses | Allow list, `never_ban`, internal ranges and anything wider than /8 (IPv4) or /16 (IPv6) are never dropped; read-only key; HTTP only to loopback |
| The DoS guard used against a legitimate address (forged SYNs filling its connection slots) | Half-open connections count for at most two minutes; allowlisted addresses are never limited; counts only in monitor mode |
| Event log flooding | Events are rate-limited per source (30 per minute) and kept for `event_retention`. The LLM queue is bounded at 1000, then dropped. |
| Memory exhaustion via many source IPs | Everything kept per source has a ceiling: the behavior tracker (`max_tracked_sources`), the ban table (`firewall.max_bans`, also the size of the kernel sets), offence history, event rate limits, LLM and scenario counters, the auth tracker, alert dedup and fleet replay caches. IPv6 bans cover the source's /64, so one customer rotating addresses is one ban. docs/resilience.md |
| Getting innocent addresses banned through a log line | Services write the client's own words (user name, HELO name, URL) into their logs, and a name such as `x from 8.8.8.8 port 22 ssh2` used to be read as a failure from 8.8.8.8. Every log pattern now starts at the line's header, belongs to one program, and reads the address only where the client cannot write; formats without such a place are reported, never banned. Checked against real servers (sshd, MariaDB, PostgreSQL, exim, Dovecot, vsftpd, ProFTPD, nginx, Apache: `tests/live/sshd_log_live.sh`, `tests/live/service_logs_live.sh`); docs/scenarios.md says which were not. Local users who can write to a plain log file can still forge whole lines: use journald. |
| Using the tool's own pages against the protected site | The proxy hook's challenge, password and waiting pages are served under the site's name. The return address they carry must be a plain path on the same site (no scheme, `//`, backslash, control or non-ASCII characters), is JSON-escaped with `<`, `>`, `&` as escapes where it enters a script, and header values are stripped of line breaks. The dashboard builds its page with `textContent` only under a strict Content-Security-Policy; the hub's page escapes every value and cleans what nodes report. |
| A message that pretends to be several | The journal is read as records (`journalctl -o json`), so a line break inside a message cannot start a "new" message, and the program name is the one the kernel supplies (`_COMM`), not the one the sender claimed. Messages with line breaks are not counted as login failures. |
| Hiding a request from the web log sensors | A Basic-auth user name with a space (any client may send one; nginx writes it as it came) made the access-log line unreadable, and a raw quote in the URL was written escaped and missed the rules that look for it. The line format is read with the user name as free text, and the server's escapes are decoded before inspection. Found and checked with a real nginx and Apache. |
| A read-only account slowing the daemon down | Commands of the viewer role run in the process that judges packets. Each uid gets a share: `general.viewer_seconds_per_minute` of command time and `general.viewer_parallel` commands at once, then "busy". Admins are not limited. |
| Getting innocent addresses banned by spoofing | A source address counts as proven only after a completed TCP handshake. The kernel hands the payload engine a TCP connection's packets only once conntrack has seen the handshake complete; packets whose source can be forged (UDP, a TCP SYN with or without data) are dropped when they look hostile but never ban the address (`engine.ban_unverified_sources = false`). The honeypot bans only after `accept()`. The auth sensor prefers journald's trusted `_COMM` fields. See "Forged source addresses" below. |
| A malicious or compromised fleet peer | Received bans still respect the local allowlist and `never_ban`, are capped in duration and rate, are never re-shared and never escalate to permanent denies. |
| A poisoned or broken threat feed | HTTPS only, 50 MB cap. Entries are sanitized: no private, reserved, loopback, multicast, allowlisted or `never_ban` ranges, nothing broader than /8 or /16. A failed download keeps the cached list and raises an alert. |
| A geo download failure locking everyone out | Allow-only country rules are installed only when every allowed country has data. |
| Dashboard attacks (CSRF, XSS, session theft) | Bound to localhost by default, client allowlist, single-use login links, HttpOnly SameSite=Strict cookies, a CSRF header on every POST, strict CSP with no inline script, no root-only commands exposed. |
| Secret leakage through alerts, audit or exports | Webhook URLs, tokens and SMTP passwords live in `secrets.toml` (root, 0600). Values are never returned (only masked) and are redacted from the audit log. Request excerpts in events have other people's credentials masked before they are stored, exported or alerted (`general.redact_events`): cookies, bearer tokens, passwords, JWTs, API keys, card numbers. Text that looks like an attack is deliberately left readable, so a credential made of quote, bracket or dollar characters is not masked. |
| Alert storms | Per-incident dedup (5 min), ban + detection merged into one alert, per-minute rate limit with a "N suppressed" summary. |
| **LLM bills** (an attack flood triggering thousands of paid calls) | One budget for every LLM call: daily/monthly token limits, optional monthly USD limit, per-minute and per-day request caps, per-source hourly caps, max tokens per call, a reserve for admins, a circuit breaker on provider errors, persisted usage, alerts at 50/80/100%, and a pause switch. Calls over the limit are refused *before* anything is sent. |
| LLM-written signatures causing outages | Static checks (length, nested quantifiers, back-references, empty/trivial matches), a time-limited sandbox process against pathological input (ReDoS), zero matches allowed on thousands of benign samples plus your logs and false positives; pending until an admin approves; expire after 30 days |
| `ask` being turned into a data-modification or exfiltration tool | The LLM only emits a JSON query in a whitelisted, type-checked language that maps to read-only store calls; results go back fenced as untrusted data; admin-only |
| Poisoning the model through active learning | LLM "benign" labels wait for an admin's approval before any retrain can use them (`feedback.llm_benign_needs_review`, on by default). LLM "benign" labels that contradict a signature are refused at labelling time and dropped again at training time; a retrained model is promoted only if recall and false-positive rate do not get worse on held-out seed, known-attack and admin-labelled sets |
| Playbooks killing the wrong process | Approval required by default; never PID 1, the daemon itself or `protect_processes`; `/proc/<pid>/comm` must still match the recorded name (PID reuse); snapshots never copy `environ`; scripts must be root-owned and not group/world-writable, run without a shell with a 30 s timeout |
| Memory scanner false positives | JIT runtimes are exempt from the learned checks; upgraded system libraries count as "restart needed", not attacks; container runtimes and .NET memfd use are allowlisted (`allowed_memfd`); weak signals are learned per program for `learn_period`; only the `LD_PRELOAD` value is read from a process environment, never other variables |
| The eBPF agent as an attack surface or outage risk | Separate least-privilege process (CAP_BPF/PERFMON only via its drop-in); programs pass the kernel verifier; blocking only for services whose learned behaviour never needed what is denied, never for JIT runtimes, and dropped on exec; the agent exits when the daemon does and the kernel then detaches everything; per-hook fentry→kprobe fallback and a clean "unavailable" report instead of failing the daemon |
| Tarpits as a resource-exhaustion vector | Global and per-IP connection caps; allowlisted sources are never trapped |
| Hub compromise or a malicious node | Per-node HMAC keys from one-time enrollment tokens (stored hashed); timestamps + nonces + replay cache; revocation; a node's local allowlist wins over hub policy; community entries need several distinct nodes (an IPv6 source is counted as its /64, as a ban would be), are rate-limited per node and never include private/reserved/hub-allowlisted addresses |
| Kubernetes permissions | ClusterRole limited to get/list on pods and PortAuthorityPolicy; no secrets access; capabilities dropped to the minimum |
| Proxy hook as a bypass or an oracle | Listens on loopback by default; the client IP is taken from `X-Real-IP`/`X-Forwarded-For` only when the peer is in `trusted_proxies`; optional shared key (`X-PA-Key`); passes are HMAC-signed, expire, and are bound to the client's /24 (/48) and User-Agent; a pass never skips inspection; redirects after a challenge only go to local paths |
| Challenge pages being abused | The PoW token is signed, bound to the client network and expires; the password page sleeps 1 s after a wrong password; API paths never get JavaScript challenges |
| Imported CRS rules causing outages or ReDoS | Rules are compiled with Python `re` (regexes it cannot compile are skipped); protocol-shape rules that misfire on reconstructed requests are off by default; per-rule disable and false-positive suppression; monitor mode first |
| FIM baseline tampering | Baseline is root-only (0600) in the state directory; changes are reported before the baseline is updated, and events should be exported off the host |
| Quarantine destroying a needed file | Enforce mode only and opt-in; mode 0400 copy with original owner/mode recorded; `malware restore`; a restored file is not re-quarantined unless it changes |
| Leaking files or secrets to VirusTotal / edge providers | Only SHA-256 hashes go to VirusTotal; API tokens live in `secrets.toml` (`integrations` table) and are masked out of error messages; private and allowlisted addresses are never pushed to an edge |
| Edge push removing someone else's blocks | AWS WAF: only addresses port.authority added are removed; Cloudflare: use a dedicated list |
| Policy kill actions hitting the wrong process | Enforce mode only; process attributed by its cgroup pod UID; container entrypoints exempt; egress rules live in their own nftables table, removed on stop |
| An attacker (or a false positive) flipping the host into blocking | The mode never changes on suspicion. Emergency enforce is opt-in, needs a correlated incident (by default an attack followed by post-exploitation on the host), is time-boxed, limited per day, audited, and ended by any admin mode command |
| Shields breaking legitimate software | Each refuses one narrow operation; count-only in monitor mode; per-shield off and count-only switches; exemptions by user, cgroup and network; the module block is never applied while the module is in use |
| Shield exemptions as a bypass | Exemptions match the real host uid and the kernel's cgroup id, not process names an attacker can choose; exempting a user or service is an explicit admin decision |
| Compliance reports misread as certification | Every report states it is technical evidence, not an attestation; checks are "CIS-inspired" with port.authority's own IDs |
| XDP program bugs | Experimental and off by default. Bounds-checked per the verifier. Swapped atomically; `panic`/`teardown` detach it. |

## Forged source addresses

Anyone can put any source address on a UDP packet or on a TCP SYN. A ban based on such a packet is a tool
for the attacker: one packet "from" your DNS resolver, your payment provider or your own office, and the
server stops talking to it. Until this was fixed, a single UDP packet or a SYN carrying data, with an attack
string in it, banned whatever address it claimed to come from.

What counts as proof is a completed TCP handshake: the client can only finish it if it receives the
server's reply.

- **In the kernel.** The inspection rules queue a TCP connection's opening SYN (for scan detection and the
  client's TCP fingerprint) and after that only packets of connections that conntrack marks `assured`,
  which it does when it has seen the handshake complete with correct sequence numbers. A lone packet that
  claims to belong to a connection that was never opened is not inspected.
- **In the engine.** Evidence from UDP or from a SYN drops that packet in enforce mode and is logged
  ("source address not proven"), but does not ban or throttle the address. The address is remembered as
  unproven, and the slower judges that work from stored events (LLM review, autonomy, playbooks, incident
  linking) may not ban it either. Proof (any packet after a handshake, or an application-level sensor)
  clears the mark. A ban you add yourself is not affected.
- `engine.ban_unverified_sources = true` brings the old behaviour back, for a network where source
  addresses cannot be forged (strict reverse-path filtering upstream).

Limits, stated plainly:

- A UDP-only service (DNS, QUIC, WireGuard) under attack gets its hostile packets dropped one by one, not
  its attackers banned.
- A port scan made of bare SYNs is detected and scored (85 by default, below the blocking threshold) but
  never bans by itself; that was already so with the default thresholds, and now holds whatever they are.
- With `net.netfilter.nf_conntrack_tcp_be_liberal = 1` conntrack accepts packets it cannot place, and
  `assured` stops being proof. `port-authority doctor` warns about that setting.
- Log-based scenarios for UDP services: a line that a forged first packet can produce (an OpenVPN
  handshake that never completes, an IKE request without a config) is reported and alerted but never
  bans or throttles, and the later judges are refused too. OpenVPN authentication failures need the
  client to have answered the server and do ban. Your own scenarios for UDP services (SIP, for instance)
  should say `"source_proven": false` (docs/scenarios.md).
- Not exercised on live traffic: the build machine has no NFQUEUE. The rules load in a real kernel
  (`tests/test_nftables.py`), and the engine's side is unit-tested.

## IPv6 sources

An IPv6 customer usually has at least a /64 and can send from any address in it. A ban on one address
bans nothing, so an IPv6 ban covers the source's /64 (`firewall.ipv6_ban_prefix = 64`; 48 to 64, or 128 for
one address at a time). `ban list` shows `2001:db8:1:2::/64`; `ban remove` takes that, or any address
inside. Repeat offences are counted for the /64.

Everything else that counts "per source" uses the same unit, so that spreading over the addresses of a
/64 does not stay under a threshold: port-scan and connection-rate tracking, failed logins in the auth
log, scenario thresholds, throttling and `[[ratelimit]]` rules in the kernel, the stored-events limit,
the LLM's per-source budget, the proxy hook's request rate and the tarpit's connection cap. A source
banned as a /64 is redirected to the tarpit like one banned by address (the tarpit listens on IPv6 as
well when it binds to every address).

A ban stays on the single address when a /64 would be too wide or would hit someone you protected:

- local addresses (`fc00::/7`, `fe80::/10`): one /64 there is a whole office network;
- translated IPv4 clients: behind NAT64 (`64:ff9b::/96`) every IPv4 host is an address in the same /64, and
  so is every client of one Teredo server (`2001::/32`);
- any /64 that holds an address on your allow list or in `never_ban`. Allowing an address later lifts a
  prefix ban that covers it.

An IPv4 client that a dual-stack program logged as `::ffff:203.0.113.5` is treated as 203.0.113.5
everywhere. (Before, such a client missed the allow list, and its ban went into the IPv6 set where it
matched nothing.)

In the kernel the source address with its host bits cleared is looked up in a hash set, one lookup per
packet however many prefixes are banned. An nft too old for that expression falls back to per-address IPv6
bans, and `status` says so. The XDP fast path takes prefixes natively. The sandbox this was built in has
no IPv6, so the rules were loaded in a real kernel but no IPv6 packet was ever matched against them.

## Reporting

See [SECURITY.md](../SECURITY.md).
