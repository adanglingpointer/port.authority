# Architecture

## Components

| Module | Role |
|---|---|
| `firewall/nftables.py` | Renders and atomically applies the `inet port_authority` table; mirrors list changes into nftables sets |
| `lists.py` | Source of truth for allow, deny and bans; persists them to `/var/lib/port-authority/lists.json` |
| `sensors/nfqueue.py`, `sensors/packet.py` | Receive queued packets and parse IPv4/IPv6 with TCP/UDP, extension headers included |
| `sensors/weblog.py` | Tails nginx/Apache access logs (combined or JSON) and handles log rotation |
| `engine/rules.py` | Tier 1 signatures, plus custom TOML rules |
| `engine/model.py`, `engine/train.py` | Tier 2 hashed char n-gram logistic regression: inference and training |
| `engine/behavior.py` | Port scan, connection flood, HTTP error storm and payload-anomaly detection |
| `engine/pipeline.py` | Combines the scores and decides: accept, drop, ban or review |
| `llm/providers.py`, `llm/reviewer.py` | Tier 3 asynchronous LLM review (bring your own key) |
| `auth.py`, `control/` | Unix-socket control plane with `SO_PEERCRED` role-based access |
| `store.py` | SQLite event log and audit trail |
| `daemon.py`, `cli.py` | Wiring, lifecycle, signals and the `port-authority` command |
| `bus.py` | In-process event bus: `event`, `ban`, `unban`, `alert`, `audit` and `llm_verdict` topics |
| `sensors/honeypot.py` | Listeners on unused ports; bans after a completed TCP handshake |
| `sensors/authlog.py` | sshd/Postfix/Dovecot failures from journald (trusted `_COMM` fields) or files |
| `sensors/outbound.py` | Outbound NFQUEUE handler: C2 lookups, webshell/fan-out heuristics, `/proc` process attribution |
| `engine/ja4.py` | ClientHello parser and JA4 fingerprint (checked against the spec's worked example) |
| `intel.py`, `geo.py`, `netfetch.py` | Blocklist and country/ASN downloads, sanitizing, caching, bisect lookups |
| `fastpath.py`, `packaging/xdp/pa_xdp.c` | XDP program (LPM tries) and its bpftool-based loader/synchronizer |
| `alerts.py`, `export.py`, `metrics.py`, `digest.py` | Notification channels, SIEM export, Prometheus, daily digest |
| `feedback.py`, `replay.py` | FP/TP labels, rule suppressions, training samples; offline dry runs over logs and pcaps |
| `dashboard.py`, `web/` | Token-login web UI over the same dispatcher, RBAC and audit log |
| `fleet.py` | HMAC-signed ban sharing between servers |

## Event flow

```
sensor ──► Pipeline.evaluate() / Pipeline.report()
             ├─ ListManager.ban(escalate=True) ──► listeners: nftables sets · XDP maps · fleet push · bus "ban"
             ├─ ListManager.throttle()          ──► nftables throttle set
             ├─ EventStore.add_event()          ──► bus "event" ──► SIEM export · metrics · dashboard
             ├─ Reviewer.submit()               ──► LLM ──► bus "llm_verdict" · feedback samples · optional ban
             └─ bus "alert"                     ──► AlertDispatcher (dedup, ban-merge, rate limit) ──► channels
```

## nftables ruleset

```nft
table inet port_authority {
    set allow_v4 { type ipv4_addr; flags interval; auto-merge; }   # + allow_v6
    set deny_v4  { type ipv4_addr; flags interval; auto-merge; }   # + deny_v6
    set ban_v4   { type ipv4_addr; flags timeout; }                # + ban_v6

    chain input {
        type filter hook input priority -10; policy accept;
        iifname "lo" accept
        ip saddr @allow_v4 accept
        ip saddr @deny_v4 counter drop
        ip saddr @ban_v4  counter drop
        ct direction original ct original packets <= 8 meta l4proto { tcp, udp } counter queue num 0 bypass
    }
}
```

- **Atomic apply.** The whole table is replaced in a single `nft -f` transaction (`table X; delete table X; table X {...}`), so there's never a moment with no rules.
- **Bans** use kernel-side timeouts. The kernel expires them by itself, even if the daemon is stopped.
- **`ct direction original`** limits inspection to connections that remote hosts opened *to* this machine. Replies to this machine's own outbound connections are never queued.
- **`ct original packets <= N`** needs `nf_conntrack_acct=1`, which the installer and the daemon both set.
- **`accept` in this table doesn't override your other firewall.** Accepted packets still go through ufw, firewalld or your own chains. Only `drop` is final.
- **Order of operations at startup:** bind NFQUEUE, then apply the rules with queue statements only if the bind (and the kernel) accept them. A missing listener therefore can't blackhole traffic.
- **Additional sets and rules, all in the same atomic transaction:**
  - `intel_in` and `geo_block` drop sets (large lists are collapsed with `ipaddress.collapse_addresses` and added in chunks of 5,000);
  - `geo_allow` with `tcp dport { … } ip saddr != @geo_allow_v4 drop`, installed only after every allowed country downloaded successfully;
  - per-source rate-limit meters (`update @rlN { ip saddr limit rate over … }`);
  - the `throttle` set with its meter;
  - an `output` chain for outbound monitoring (`outblock` set, intel-out rules, and a queue of new outbound connections).
- **`nft-ingress` fast path:** a `netdev port_authority_fast` table with one ingress chain per interface (priority -500), holding allow, block (deny + intel + geo) and ban sets. It's always rendered as delete-then-create, so turning it off removes it.

## Decision logic

```
score = max(behavior, rules, model)             each 0..100
  rules + model agree (p >= 0.5)  -> rule score + 10
  model alone                     -> capped at engine.model_max_score (85): can trigger review, never a block

score >= block_threshold (90):
    enforce: drop the packet (NFQUEUE) and ban the source for firewall.ban_duration (unless allowlisted/never_ban)
    monitor: log as "would-block"
review_threshold (50) <= score < 90:
    log; if [llm] enabled -> queue for asynchronous review
score >= log_threshold (40): stored in events.db (max 30 events/min per source)
```

## Threads

| Thread | Work |
|---|---|
| main | signals, 5 s sweep (expire entries, save state, re-apply nft if dirty), hourly purge |
| `nfqueue` | `NetfilterQueue.run()`; the per-packet callback runs the pipeline synchronously |
| `weblog:<path>` | one per log file; polls every 0.5 s |
| `llm-reviewer` | drains the review queue; rate-limited and budgeted |
| `control` + per-connection | `ThreadingUnixStreamServer` |

## Performance notes

- Per packet: parse plus rules (~0.1–0.5 ms). The model adds ~1–5 ms for 1 KB of text in CPython. Binary and TLS payloads skip the content scanners.
- Only the first 8 packets of each inbound connection are queued, so throughput is bounded by **new connections per second**, not by bandwidth.
- If the daemon can't keep up, the kernel queue (`queue_max_len`) fills and further packets on inspected ports are dropped. On very busy hosts, restrict `ports`, lower `inspect_packets_per_conn`, or disable `model_enabled`.
- Roadmap: an eBPF/XDP prefilter for the deny/ban sets and a compiled fast path for the rules and the model.

## Advanced subsystems

All are wired in `advanced.py` (a mixin of the daemon) and read their configuration through
getters, so `reload` applies most changes without a restart.

| Module | Hooks into | Notes |
|---|---|---|
| `llm/budget.py` | every LLM call (`LLMGateway.complete(purpose, …)`) | acquire → call → commit with real token usage; background purposes can't use `interactive_reserve`; state in `llm_usage.json` |
| `sensors/runtime.py` | `pipeline.report` (sensor `runtime`, direction `local`) | process-events connector (NETLINK_CONNECTOR / CN_IDX_PROC); pre-exec identity cache so "service replaced itself with sh" is caught |
| `sensors/ebpf.py` + `agent/` | `pipeline.report` (sensor `ebpf`) | runs `pa-ebpf` (Go, cilium/ebpf; kernel programs in `agent/bpf/pa.bpf.c`) as a child process; JSON lines both ways; pushes watch/protect/block flags per pid every `sync_interval`; learned per-program baseline in `ebpf_baseline.json` |
| `sensors/memwatch.py` | `pipeline.report` (sensor `memory`) | periodic `/proc/<pid>/maps` scans of service processes; learned per-program baseline in `memwatch_baseline.json`; uid/ptrace/comm kernel events live in `sensors/runtime.py` |
| `deception.py` | pipeline scorer, auth-log sensor, inotify → `report` | tokens in `deception.json` (0600) |
| `correlate.py` | bus `event` → incidents table, `alert` kind `incident`; campaign scorer | post-exploit linking within `post_exploit_window` |
| `patches.py` | pipeline scorer (`VP-n`), bus `llm_verdict` | validation in a separate `python -I` process with a timeout |
| `investigate.py` | control commands `ask` / `investigate` | read-only query DSL |
| `activelearn.py` | bus `event`, reviewer (`purpose=active_learning`) | guarded retrain → `model.json.gz` in the state dir |
| `suricata.py` | pipeline scorer (`ET-sid`) | buffer-aware translator, 4-char anchor index |
| `fingerprint.py` | pipeline observer (sees SYN + request on the same 4-tuple) | `pah1_` header-order hashes, p0f-style SYN signature |
| `dns.py` | own NFQUEUE (`dns.queue_num`) on `udp dport 53` in the output chain | fail-open (`bypass`) |
| `cve.py` | `pipeline.port_boost` | OSV querybatch + CISA KEV; `/proc/net/tcp*` → inode → pid → package |
| `playbooks.py` | bus `event` / `alert` | pending approvals in `playbook_pending.json` |
| `tarpit.py` | asyncio listeners; nft `tarpit_redirect` nat chain | banned sources only; accept rule placed before the ban drop |
| `hub.py` | separate process (`hub serve`) + node client thread | HMAC + nonce, policy → lists (`source = hub`), community feed → intel `hub-community` |
| `k8s.py` | pipeline annotator | in-cluster API, pods on this node only |

## Protection add-ons

Wired in `protect.py` (a second daemon mixin) the same way.

| Module | Hooks into | Notes |
|---|---|---|
| `proxyhook.py` | HTTP listener (`[proxy] listen`) → `pipeline.evaluate` (sensor `proxy`) | `/v1/check`, `/.pa/challenge`, `/.pa/verify`, `/.pa/password`, `/.pa/blocked`; HMAC passes keyed from the state dir; `web/pow.js` is the browser's SHA-256 |
| `crs.py` | pipeline scorer (`CRS-id`) | SecRule translator; rules + used `.data` lists in `crs_rules.json`; ~3 ms/request |
| `apiguard.py` | proxy hook (`api_guard.check`) | OpenAPI matcher + JSON-Schema subset; discovery in `api_discovered.json` (names and counts only) |
| `fim.py` | `pipeline.report` (sensor `fim`) | baseline `fim_baseline.json.gz` (0600); inotify via `deception.Inotify.read_named`; `PackageDB` reads dpkg/apk/pacman databases, `rpm -V` for rpm |
| `malware.py` | `pipeline.report` (sensor `malware`), FIM | quarantine dir `quarantine/` (0700), VirusTotal cache `virustotal_cache.json` |
| `attack.py` | `EventStore.add_event` (`techniques` column), exporters | keyword map → technique IDs; `to_ecs()` |
| `sca.py`, `compliance.py` | control commands, daily thread | checks read files under a root (testable with a fixture tree); reports render to md/html/json |
| `scenarios.py` | `FileTailer`s / `journalctl -f` → `pipeline.report` (sensor `scenario`) | leaky bucket per (scenario, IP) with cooldown |
| `edge.py` | bus `ban`/`unban` → reconcile thread | Cloudflare lists API, AWS WAFv2 JSON 1.1 + SigV4, HMAC webhook; state in `edge_state.json` |
| `k8spolicy.py` | runtime monitor `exec_hooks`, pa-ebpf `extra_flags`, own nftables table `inet port_authority_k8s` | PortAuthorityPolicy list via the in-cluster API; pod by `/proc/<pid>/cgroup` UID |
| `shields.py` | pa-ebpf (`shields` command, `shield` events), `NftablesFirewall.shield_frag`, one modprobe.d file | modes derive from `[shields]` + daemon mode (`effective_mode`); re-applied on reload and mode change; agent runs `--shields-only` when `[ebpf]` is off |
| `automode.py` | `Daemon.mode()` (emergency override in `runtime.json`), bus `incident`, `Pipeline.selective_match` | readiness report from "would-block" events and admin labels; governor thread ticks every 15 s |
