# CVE shields

A shield is a narrow block for one specific, known vulnerability, for the time until you install the
fix. It refuses the single operation an attack on that vulnerability needs and leaves everything next
to it alone.

**A shield does not fix the bug.** Only the kernel or glibc update does. A shield closes the known
route to the bug; other routes may exist. Patch, then turn the shield off if you like.

```sh
port-authority shields             # what is active on this host, and hits
port-authority shields --explain   # what each one refuses, what it can break, how to opt out
```

| Shield | Refuses | Can break | Enforced by |
|---|---|---|---|
| CVE-2026-52910 (reuseport) | replacing or detaching a classic-BPF `SO_REUSEPORT` program while one is attached | software that swaps such a program at runtime; a first attach, and eBPF programs, still work | pa-ebpf |
| CVE-2026-46300 (Fragnesia) | switching a TCP socket to ESP-in-TCP from inside a user namespace | an IPsec daemon using TCP encapsulation inside a rootless container; IPsec on the host is untouched | pa-ebpf |
| CVE-2025-39682 (kernel TLS) | kernel-TLS *receive* offload for non-root processes | nothing functionally: TLS libraries fall back to their own decryption (slower); transmit offload keeps working | pa-ebpf |
| CVE-2026-136270 (glibc) | a setuid/setgid program started with `OUTPUT_CHARSET` in its environment: it is killed before it runs | users who export `OUTPUT_CHARSET` and run `sudo`, `su`, `passwd`… see "Killed" | pa-ebpf |
| CVE-2026-139281 (IPv6 firewall bypass) | IPv6 fragments that carry an extension header before the Fragment header | fragmented traffic using routing or options headers (SRv6, Mobile IPv6, RPL); ordinary fragmentation is untouched | nftables |
| CVE-2026-143466 (IPV6_ADDRFORM, "Use-After-Rebirth") | `setsockopt(IPPROTO_IPV6, IPV6_ADDRFORM)`, for every user including root | nothing expected: the option has been obsolete since 1999 and the fixed kernels (6.1.194, 6.6.164, 6.12.121, 6.18.67, 7.3.8, 7.4) removed it, so software still using it fails the same way there | pa-ebpf |
| CVE-2026-143204 (TCP socket role change, "Use-After-Rebirth") | a TCP socket switching between listener and connection. `connect()` on a socket that has listened is refused. `listen()` on a socket that has connected is refused too where the kernel runs the BPF LSM; elsewhere it cannot be refused: the calling process is killed and the listener receives no packets | software that reuses one socket for both roles. The fixed kernels refuse both changes too, with an error instead of a kill | pa-ebpf |
| CVE-2026-53266 (ebtables SNAT) | loading the `ebt_snat` kernel module | adding an ebtables `snat` rule later; never applied while such a rule exists | modprobe |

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
`port-authority events`, the dashboard and `pa_shield_hits` in the metrics.

## Opting out

All of these take effect with `sudo port-authority reload`.

```toml
[shields]
enabled = false                                   # no shields at all
disabled = ["CVE-2026-139281"]                    # turn single shields off
count_only = ["CVE-2025-39682"]                   # keep reporting these, never block
exempt_users = ["vpn", 1001]                      # the four process shields skip these users
exempt_cgroups = ["/system.slice/strongswan.service", "/machine.slice"]   # ... and these services/containers
fragment_exempt_networks = ["2001:db8:5::/48"]    # IPv6 peers that may send such fragments
```

Which opt-out fits which setup:

| Your setup | Opt-out |
|---|---|
| An IPsec gateway with TCP encapsulation in a rootless container | `exempt_cgroups` with that container's cgroup, or `disabled = ["CVE-2026-46300"]` |
| A server that reloads a classic reuseport program at runtime | `exempt_cgroups` with its service, or `exempt_users` with its user |
| nginx/HAProxy tuned for kernel-TLS receive offload | `exempt_users = ["www-data"]` (or accept the fallback: it only costs CPU) |
| Old software that still converts IPv6 sockets with `IPV6_ADDRFORM` | `exempt_users` / `exempt_cgroups` for it; better, update it (`getsockopt(SO_DOMAIN)` replaces the read side) |
| Software that listens and connects on the same TCP socket (rare; some peer-to-peer code) | `exempt_users` / `exempt_cgroups` for it, or `count_only = ["CVE-2026-143204"]`. Watch monitor mode first: it shows up as a `tcp_role` shield event |
| Users who set `OUTPUT_CHARSET` for legacy terminals | `exempt_users`, or `disabled = ["CVE-2026-136270"]` once glibc is updated |
| SRv6, Mobile IPv6 or RPL traffic | `fragment_exempt_networks` with the peers' prefixes |
| A bridge that uses ebtables MAC SNAT | nothing to do: the shield sees the module in use and does not apply |

Notes on exemptions:

* `exempt_users` matches the real user id on the host. A "root" inside a user namespace is its
  mapped host user, not root.
* `exempt_cgroups` are paths below the unified (v2) cgroup mount, as shown in
  `systemctl status <unit>` (CGroup:) or `/proc/<pid>/cgroup`. Sub-cgroups are included; the list is
  refreshed every minute, so a service started later is picked up within a minute.
* Exempt processes are neither blocked nor counted.

## What each shield needs

* The four **pa-ebpf** shields need the agent (`install.sh --with-ebpf`, or a package that ships
  `/usr/lib/port-authority/pa-ebpf`) and its systemd drop-in for the BPF capabilities. They do **not**
  need `[ebpf]` detection (with `[ebpf] enabled = false` the agent runs for the shields alone) and do **not** need the BPF
  LSM. Kernel: 5.8 or newer for the socket shields (unified cgroup hierarchy mounted), 5.17 or newer
  for the `OUTPUT_CHARSET` shield. They exist only while the daemon runs.
* The **nftables** shield needs `[firewall] enabled = true`. It sits at priority -450, before the
  kernel reassembles fragments. It does not cover Open vSwitch or bridge-family conntrack, which
  reassemble on their own path.
* The **modprobe** shield writes one line to `/etc/modprobe.d/port-authority-shields.conf` (the only
  file outside its own directories the sandboxed service may write). It persists while the daemon is
  stopped, and is removed when the shield is turned off or the package is uninstalled. It only helps
  when `ebt_snat` is a loadable module that is not loaded; `port-authority shields` says so otherwise.
  This shield cannot count attempts, so in count mode it does nothing.

In containers (Docker, the Kubernetes DaemonSet): the `OUTPUT_CHARSET` shield is host-wide; the socket
shields cover the cgroup tree the agent can see, so mount the host's `/sys/fs/cgroup`; and point
`modprobe_file` at a mount of the host's `/etc/modprobe.d`.

## How they were checked

* The pa-ebpf shields: `agent/test/shields_live_test.py` runs the real agent on a real kernel and
  performs each refused operation (not an exploit): refused in block mode, allowed and reported in
  count mode, allowed for exempt users and cgroups, with neighbouring operations untouched. It passes
  on Linux 6.18. Older kernels are untested.
* The reasoning for each shield comes from the upstream fix: for CVE-2026-52910 the fix commit states
  that only the replace/detach path frees the program early; for CVE-2026-139281 the vulnerable loop
  only runs when an extension header precedes the Fragment header.
* Not verified: no exploit was run against any shield. The fragment rule is syntax-checked by `nft`
  but was not tested with packets (the test machine has no IPv6). The kernel-TLS fallback is how
  OpenSSL is designed to behave, not something tested here. The modprobe shield uses the same
  mechanism distributions recommend for blocking modules, and was tested against fixture files only.
* The KERNEL column in `port-authority shields` compares the running kernel with the upstream fixed
  versions. It is a hint: distribution kernels backport fixes without changing the version, and are
  shown as "unknown".

Not shielded, on purpose: CVE-2025-39964 (kernel crypto sockets: an attack looks like normal use, so
only the whole feature could be blocked) and CVE-2026-99362 (NFS: restrict who can reach port 2049, or
disable NFSv4.1/4.2, until patched).

## CVE-2026-143204: what this shield does and does not do

It is a **partial** block; a patched kernel is the fix.

- It mirrors the upstream fix (`8cc3aef0cb19`), which refuses `listen()` after a connection attempt and
  `connect()` after listening. The role of each TCP socket is kept in socket-local storage from the moment
  the agent starts.
- `connect()` after `listen()`: refused cleanly (EPERM).
- `listen()` after `connect()`, kernel with the BPF LSM active: refused cleanly with EPERM from the
  `socket_listen` hook, exactly like the fixed kernels. Nobody is killed. Check with
  `cat /sys/kernel/security/lsm`: if `bpf` is not in the list, the kernel needs `CONFIG_BPF_LSM=y` and
  `bpf` added to the `lsm=` boot parameter (which distributions do this by default varies; look, do not assume).
  `port-authority shields` shows "active (listen() is refused, nobody is killed: BPF LSM)".
- `listen()` after `connect()`, no BPF LSM: there is no hook that can refuse it. The caller gets SIGKILL
  and the socket is marked so that packets for it are dropped; a second process that still holds the
  socket has a listener nobody can reach.
- The LSM variant was compiled and vetted but **not run**: the build machine refused to load any BPF
  program on the day it was written. CI job `ebpf-agent` runs the live shield test on a runner that can.
- **It turns itself off on fixed kernels.** The agent reads the kernel's own type information; if the fix is
  there (also when a distribution backported it), the state is `not needed` and nothing is attached.
- Needs kernel 5.11 or later and a cgroup v2 hierarchy; otherwise the state is `unavailable`. The other
  shields are not affected.
- Not covered: sockets that already changed role before the agent started, and any way of reaching the
  stale state that does not go through these two call sequences.

Tested live: the refused `connect()`, the kill, events, count mode, exemptions, and that ordinary connections
and same-role reuse (listen again after shutdown, connect again after a failure) are untouched. **Not tested:**
the packet drop for a listener kept by a second process, and IPv6. The test machine's kernel already refuses
the role change itself, so that `listen()` never succeeds there. Loopback throughput and connection rate with
the shield on were within the noise of the test machine (2.7 against 2.7 to 2.9 GB/s).
