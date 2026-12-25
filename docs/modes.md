# Modes: monitor, selective, enforce

Most setups only need the protection setting (On, Monitor, Monitor then On, Off) in
[protection.md](protection.md), which picks the mode for you. This page is the detail behind it.

| Mode | What is blocked |
|---|---|
| `monitor` (the first 24 hours of Monitor then On) | Nothing new. Detections are logged as "would-block". Your own deny list is always applied. |
| `selective` | Only the near-certain: signature rules whose own score is at least `selective_min_score` (95: the named-exploit signatures such as Log4Shell, Shellshock, Spring4Shell, reverse shells), approved virtual patches and your own rules at that score, the CVE shields, and your deny list. Everything else is still only logged. |
| `enforce` | Everything at or above the block threshold: drops, escalating bans, challenges, quarantine, playbooks. |

```sh
port-authority mode                # show
sudo port-authority mode selective # or monitor | enforce | default (back to config.toml)
```

**port.authority never switches itself into blocking because something looked suspicious.** Monitor
mode is a promise that nothing is blocked; a single false positive must not start blocking
customers; and an attacker must not be able to flip the mode by sending bad traffic. Instead there
are three aids, all in `[automode]`.

## 1. Readiness prompt (on by default)

```sh
port-authority readiness
```

```
READY: 9 days in monitor mode, 412 would-be blocks from 37 sources, none marked as false positives
  in monitor mode for 9.2 days: would have blocked 412 requests from 37 sources
  reviewed: 0 false positives, 6 confirmed attacks, 406 not reviewed
  selective mode would block 58 of them
  most common:
       301  PA-1001 SQL injection: UNION SELECT
        58  PA-5001 Log4Shell JNDI lookup
  -> cautious step: port-authority mode selective (...)
  -> full protection: port-authority mode enforce
```

After `readiness_after` (7 days) in monitor or selective mode the daemon sends this as an alert
(kind `mode`) and repeats it every `readiness_repeat`. It only suggests; a person changes the mode.
The verdict is:

* **too early**: less than `readiness_after` in this mode;
* **not ready**: more would-be blocks were marked as false positives
  (`port-authority mark <event id> fp`) than `readiness_max_false_positives` (0). Suppress or fix
  those rules first;
* **ready**: otherwise. If none of the would-be blocks has been reviewed, it says so.

The clock restarts whenever you change the mode. `readiness = false` turns the alert off; the command
still works.

## 2. Selective mode

A step between watching and full enforcement. A detection is acted on only if a signature rule fired
whose id starts with one of `selective_rules` (built-in `PA-`, virtual patches `VP-`, your own
`LOCAL-`) **and** whose own score reaches `selective_min_score`. The machine-learning model, LLM
verdicts, imported rule sets (OWASP CRS, Emerging Threats), brute-force and scan detections,
scenarios, rate limits and challenges never block in this mode; they keep logging, so
`port-authority readiness` keeps showing what enforce mode would add.

## 3. Emergency enforce (off by default)

```toml
[automode]
emergency = true
emergency_severities = ["critical"]
emergency_duration = "1h"
emergency_max_per_day = 2
```

When the correlator raises an incident of a listed severity, the daemon behaves as in enforce mode
for `emergency_duration`, sends an alert, writes the audit trail, and then returns to the mode it had.

* *Critical* means a confirmed chain, not a suspicious request: an attack from a source followed by
  post-exploitation activity on this host (a service spawning a shell or downloader), or a decoy
  credential being used. `["high", "critical"]` also triggers on weaker chains (for example
  reconnaissance followed by an exploit attempt): more false alarms.
* It needs `[correlation]` (on by default) and the sensors that feed it; post-exploitation is seen by
  `[runtime]`/pa-ebpf.
* A second incident during an emergency does not extend it. At most `emergency_max_per_day` starts
  in 24 hours.
* `sudo port-authority mode monitor` (any explicit mode command) ends it immediately.
* It survives a daemon restart and still ends on time.
* Bans made during the emergency stay until they expire (`port-authority ban ls`). The never-ban list
  and the allow list apply as always.
* `port-authority status` and `port-authority mode` show an active emergency and when it ends.

What it cannot do: it reacts after the correlator has seen the chain, so the first exploit request
has already been served. It limits what the attacker can do next; it does not undo the compromise.
