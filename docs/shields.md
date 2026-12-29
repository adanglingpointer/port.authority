# Shields

A shield blocks a whole **class** of attack. It refuses (or watches for) what every bug of one family needs,
chosen so that ordinary software does not need it. The CVEs listed for each shield are known members of the
class. They are examples, not the reason the shield exists.

Until 0.2.1 each shield was written for one CVE and refused the one operation that exploit needed. The next bug
in the same code then needed a new shield. Dirty Wrap (CVE-2026-145930) showed the problem: it is the third
page-cache write through a kernel socket protocol in a year, and the shield for the previous one did not stop it.

**A shield does not fix a bug.** Only the kernel or glibc update does. A shield closes the routes that the
known bugs of its class, and probably the next ones, take. Patch anyway.

```sh
port-authority shields             # what is active on this host, and hits
port-authority shields --explain   # what each one refuses, what it covers, why it should catch the next bug,
                                   # what it can break, how to opt out
```

| Shield | Refuses | Covers (examples) | Why it should catch the next one | Can break | Enforced by |
|---|---|---|---|---|---|
| `kernel-socket-protocols` | switching a TCP socket to an upper-layer protocol (`TCP_ULP`: kernel TLS, ESP-in-TCP, any other) and every `SOL_TLS` option, for processes that are not root on the host | CVE-2026-145930 (Dirty Wrap), CVE-2026-46300 (Fragnesia), CVE-2025-39682, CVE-2023-0461 | these protocols put large, rarely used kernel code between a socket and the page cache, and bugs there keep recurring. Ordinary programs never ask for them | non-root software that turns on kernel TLS itself. nginx and HAProxy configured for it are exempted automatically, by their own service's cgroup only. TLS libraries fall back to userspace encryption | pa-ebpf |
| `setuid-environment` | a setuid/setgid program started with a variable from `setuid_env` (`OUTPUT_CHARSET`, `GCONV_PATH`, `GLIBC_TUNABLES`, `LD_AUDIT`, `LOCPATH`, `NLSPATH`): killed before it runs | CVE-2026-136270, CVE-2023-4911 (Looney Tunables), CVE-2021-4034 (PwnKit), CVE-2010-3856 | glibc and the loader read these before the program's own code runs, and each has had its own secure-mode bug. sudo and su never need them | users who export one of these and then run sudo/su (they see "Killed") | pa-ebpf |
| `page-cache-integrity` | a setuid program, or an account, sudo, PAM, cron or SSH file, that reads differently from what was recorded while nothing about it on disk changed. The poisoned copy is dropped from the page cache, and the setuid program that was just started is killed with what it started | CVE-2026-145930 (Dirty Wrap), CVE-2022-0847 (Dirty Pipe), CVE-2016-5195 (Dirty COW) | every page-cache write bug is a different path to the same result. This checks the result, so the path does not matter | nothing expected: real changes go through the filesystem and change timestamps | the daemon |
| `socket-programs` | replacing or detaching a classic-BPF `SO_REUSEPORT` program while one is attached | CVE-2026-52910 | freeing a program that packets may still run is a lifetime race; the swap itself is refused | software that swaps such a program at runtime; a first attach and eBPF programs still work | pa-ebpf |
| `socket-conversion` | `IPV6_ADDRFORM`, for every user including root | CVE-2026-143466 | a socket that changes family carries state into code written for the other family. This is the only option that does that | nothing expected: obsolete since 1999, removed by the fixed kernels | pa-ebpf |
| `socket-roles` | a TCP socket switching between listener and connection | CVE-2026-143204 | listeners and connections live in different kernel tables, so any move between them can leave stale entries | software that reuses one socket for both roles (fixed kernels refuse it too) | pa-ebpf |
| `ipv6-header-chains` | IPv6 fragments with an extension header before the Fragment header, and type 0 Routing Headers | CVE-2026-139281, CVE-2007-2242 | reassembly and firewall matching assume the usual header order, and chains that real traffic never uses are where that breaks | SRv6, Mobile IPv6, RPL fragmented traffic (`fragment_exempt_networks`) | nftables |
| `kernel-modules` | loading the modules in `modules` (`ebt_snat`, `tls`, `dccp`, `sctp`, `rds`, `tipc`, `n_hdlc`) while they are not loaded, not built in and no other module needs them | CVE-2026-53266, CVE-2026-145930, CVE-2017-6074, CVE-2021-43267, CVE-2010-3904, CVE-2017-2636 | the kernel loads protocol modules when any user opens such a socket, which makes old, little used code reachable for everyone | setting up one of these protocols later: remove it from `modules` first | modprobe |

## Modes

```toml
[shields]
enabled = true
mode = "auto"      # auto | count | block
```

* `auto` (default): shields **block while the daemon is in enforce or selective mode and only count in
  monitor mode**. `port-authority mode selective` (or `enforce`) switches them over.
* `count`: report what a shield would have stopped, never block. Use this first if you are unsure.
* `block`: block regardless of the daemon mode.

Every hit is an event (sensor `shield`, alert kind `shield`, ATT&CK T1068 for the local ones), shown in
`port-authority events`, the dashboard and `pa_shield_hits` in the metrics (label `shield` is the class id).

## Opting out

All of these take effect with `sudo port-authority reload`.

```toml
[shields]
enabled = false                                   # no shields at all
disabled = ["ipv6-header-chains"]                 # turn single shields off
count_only = ["kernel-socket-protocols"]          # keep reporting these, never block
exempt_users = ["vpn", 1001]                      # the agent shields skip these users
exempt_cgroups = ["/system.slice/strongswan.service", "/machine.slice"]   # ... and these services/containers
fragment_exempt_networks = ["2001:db8:5::/48"]    # IPv6 peers that may send such fragments
setuid_env = ["OUTPUT_CHARSET", "GCONV_PATH", "GLIBC_TUNABLES", "LD_AUDIT", "LOCPATH", "NLSPATH"]
modules = ["ebt_snat", "tls", "dccp", "sctp", "rds", "tipc", "n_hdlc"]
ktls_auto_exempt = true                           # nginx/HAProxy with kernel TLS keep it (their service only)
page_cache_interval = "1m"                        # "0": check only when a setuid program starts
```

**Old CVE names still work.** `disabled = ["CVE-2026-139281"]` and the other CVE ids from 0.2.x are read as
the class that covers them now (`ipv6-header-chains` in this case). A CVE id is accepted for any CVE a shield
lists, so `count_only = ["CVE-2025-39682"]` means `kernel-socket-protocols`, which is wider than before.

Which opt-out fits which setup:

| Your setup | Opt-out |
|---|---|
| nginx or HAProxy with kernel TLS (`ssl_conf_command Options KTLS;`, `ktls on`) | nothing to do: found in their configuration, and their own service cgroup is exempt. PHP-FPM and everything else stay covered |
| Other software that turns on kernel TLS as a non-root user | `exempt_cgroups` with its service (better than `exempt_users`: a web shell in another service stays covered) |
| An IPsec gateway with TCP encapsulation in a rootless container | `exempt_cgroups` with that container's cgroup |
| A server that reloads a classic reuseport program at runtime | `exempt_cgroups` with its service, or `exempt_users` with its user |
| Old software that still converts IPv6 sockets with `IPV6_ADDRFORM` | `exempt_users` / `exempt_cgroups` for it; better, update it |
| Software that listens and connects on the same TCP socket (rare) | `exempt_users` / `exempt_cgroups`, or `count_only = ["socket-roles"]` |
| Users who export `GLIBC_TUNABLES` (or another listed variable) system-wide | remove it from `setuid_env`, or `exempt_users` |
| SRv6, Mobile IPv6 or RPL traffic | `fragment_exempt_networks` with the peers' prefixes |
| A host that will run SCTP, TIPC, RDS or DCCP services, or kernel TLS outside nginx/HAProxy | remove those from `modules` before you set them up. Modules that are already in use are never blocked |
| A bridge that uses ebtables MAC SNAT | nothing to do: the module is in use and is not blocked |

Notes on exemptions:

* `exempt_users` matches the real user id on the host. A "root" inside a user namespace is its
  mapped host user, not root. Root inside a user namespace is never "root on the host" for
  `kernel-socket-protocols`.
* `exempt_cgroups` are paths below the unified (v2) cgroup mount, as shown in
  `systemctl status <unit>` (CGroup:) or `/proc/<pid>/cgroup`. Sub-cgroups are included; the list is
  refreshed every minute, so a service started later is picked up within a minute.
* Exempt processes are neither blocked nor counted.

## What each shield needs

* The five **pa-ebpf** shields need the agent (`install.sh --with-ebpf`, or a package that ships
  `/usr/lib/port-authority/pa-ebpf`) and its systemd drop-in for the BPF capabilities. They do **not**
  need `[ebpf]` detection (with `[ebpf] enabled = false` the agent runs for the shields alone) and do **not** need the BPF
  LSM. Kernel: 5.8 or newer for the socket shields (unified cgroup hierarchy mounted), 5.17 or newer
  for `setuid-environment`. They exist only while the daemon runs.
* **page-cache-integrity** runs in the daemon. It checks setuid programs as they start through the runtime
  monitor (`[runtime] enabled = true`, the default); without it, only every `page_cache_interval`. It uses the FIM
  baseline (`[fim]`) as the older record where there is one, and otherwise what it saw at start.
* The **nftables** shield needs `[firewall] enabled = true`. It sits at priority -450, before the
  kernel reassembles fragments. It does not cover Open vSwitch or bridge-family conntrack, which
  reassemble on their own path.
* The **modprobe** shield writes `install <module> /bin/false` lines to `/etc/modprobe.d/port-authority-shields.conf`
  (the only file outside its own directories the sandboxed service may write). It persists while the daemon is
  stopped, and is removed when the shield is turned off or the package is uninstalled. It reads
  `/lib/modules/<kernel>/modules.dep` and never blocks a module another module needs: on Ubuntu, for example,
  `bonding` and `mlx5_core` need `tls`, so `tls` is left alone there and `kernel-socket-protocols` covers it.
  It cannot count attempts, so in count mode it does nothing.

In containers (Docker, the Kubernetes DaemonSet): `setuid-environment` is host-wide; the socket
shields cover the cgroup tree the agent can see, so mount the host's `/sys/fs/cgroup`; and point
`modprobe_file` at a mount of the host's `/etc/modprobe.d`.

## How they were checked

* The pa-ebpf shields: `agent/test/shields_live_test.py` runs the real agent on a real kernel and
  performs each refused operation (not an exploit): refused in block mode, allowed and reported in
  count mode, allowed for exempt users and cgroups, with neighbouring operations untouched. It passes
  on Linux 6.18 (29 Dec 2026): `TCP_ULP` "tls", "espintcp" and an unknown name refused for a non-root user and
  from a user namespace, root keeps them, `TLS_TX` and `TLS_RX` refused for non-root, and a setuid program killed
  for each of `OUTPUT_CHARSET`, `GLIBC_TUNABLES`, `GCONV_PATH` and `LD_AUDIT`, with look-alike names left alone.
  Older kernels are untested.
* page-cache-integrity: unit tests with a stand-in for the poisoned page cache (`tests/test_pagecache.py`), and
  `posix_fadvise(DONTNEED)` on a real file. **Not tested against a real page-cache exploit.**
* The reasoning for each class comes from the upstream fixes and the published write-ups of its members.
* Not verified: no exploit was run against any shield. The fragment and RH0 rules are syntax-checked by `nft`
  but were not tested with packets. The modprobe shield was tested against fixture files only.
* The KERNEL column in `port-authority shields` compares the running kernel with the upstream fixed
  versions of the covered CVEs whose fixes are listed. It is a hint: distribution kernels backport fixes
  without changing the version, and are shown as "unknown".

Not shielded, on purpose: CVE-2025-39964 (kernel crypto sockets: an attack looks like normal use, so
only the whole feature could be blocked) and CVE-2026-99362 (NFS: restrict who can reach port 2049, or
disable NFSv4.1/4.2, until patched).

Related, outside `[shields]`: container launches that can reach the host ([containers.md](containers.md)),
package install scripts that download code and coding agents (`[runtime]`, [protection.md](protection.md)).

## socket-roles (CVE-2026-143204): what this shield does and does not do

It is a **partial** block; a patched kernel is the fix.

- It mirrors the upstream fix (`8cc3aef0cb19`), which refuses `listen()` after a connection attempt and
  `connect()` after listening. The role of each TCP socket is kept in socket-local storage from the moment
  the agent starts.
- `connect()` after `listen()`: refused cleanly (EPERM).
- `listen()` after `connect()`, kernel with the BPF LSM active: refused cleanly with EPERM from the
  `socket_listen` hook, exactly like the fixed kernels. Nobody is killed.
- `listen()` after `connect()`, no BPF LSM: there is no hook that can refuse it. The caller gets SIGKILL
  and the socket is marked so that packets for it are dropped.
- **It turns itself off on fixed kernels.** The agent reads the kernel's own type information; if the fix is
  there (also when a distribution backported it), the state is `not needed` and nothing is attached.
- Needs kernel 5.11 or later and a cgroup v2 hierarchy; otherwise the state is `unavailable`.
- Not covered: sockets that already changed role before the agent started.
