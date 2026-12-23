# DoS guard

`[dos]` adds three things, all on by default. Like the rest of port.authority it only **counts** in monitor
mode and starts **dropping** when you switch to enforce.

| | What it does | Where |
|---|---|---|
| Connection cap | One source may hold at most `max_connections` (100) open TCP connections. More are dropped until some close. | kernel (nftables `ct count`) |
| SYN-rate limit | One source may open at most `syn_rate` (100/second, burst 200) new connections. The excess is dropped before inline inspection and before your service. | kernel (nftables `limit`) |
| SYN-flood watch | Alerts while the kernel is answering a flood with SYN cookies, or dropping because they are off. | daemon reads `/proc/net/netstat` |

```
port-authority dos          # mode, limits, exemptions, who went over a limit, SYN-cookie state
```

## What it covers, and what it does not

| Attack | Covered? |
|---|---|
| Slowloris, slow POST, slow read **from one address** | **Yes.** The attacker cannot hold more sockets than the cap. |
| Connection flood from one address | **Yes.** The SYN-rate limit cuts it in the kernel; flood detection (`engine.behavior`) then bans the source in enforce mode. |
| Spoofed SYN flood | **Partly.** The kernel's SYN cookies keep the service reachable; the guard tells you it is happening. Nothing on the host can filter spoofed sources. |
| Slowloris or floods **spread over many addresses**, each under the limits | **No.** Use server timeouts (nginx `client_header_timeout`, Apache `mod_reqtimeout`), the proxy hook's challenges, or a CDN. |
| Volumetric DDoS that fills the link | **No.** Only your provider or a CDN can absorb it. `[edge]` can push bans to Cloudflare or AWS WAF. |

With the default cap of 100, one address cannot exhaust nginx (768 or more connections per worker by default),
but four or five addresses together can exhaust a small Apache prefork pool. Lower the cap, or raise the
server's limits, if that matters to you.

In a test, an nginx limited to 64 connections stopped answering when one address held 200 unfinished requests.
With a cap of 20, the same address got 20 connections and every other client was served.

## Settings

```toml
[dos]
enabled = true
mode = "auto"                  # auto: count in monitor/selective, drop in enforce | count | block
max_connections = 100          # open TCP connections per source; 0 = no cap
syn_rate = "100/second"        # new TCP connections per source; "" = no limit
syn_burst = 200
ports = "all"                  # or a list: [80, 443, "8000-8100"]
exclude_ports = []
exempt_networks = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"]
exempt_trusted_proxies = true  # also exempt [proxy] trusted_proxies
ipv6_prefix = 64               # IPv6 sources are counted per /64
syn_flood_alert = true
syn_flood_threshold = 500      # SYN cookies (or queue drops) within one poll_interval
poll_interval = "15s"
```

Never limited: loopback, the allow list, `exempt_networks`, and your trusted proxies.

## What it can break, and how to opt out

A per-source limit treats everyone behind one address as one client.

| Setup | What to do |
|---|---|
| Load balancer or reverse proxy on another host, in a private range | Nothing: private ranges are exempt by default. |
| CDN or proxy with **public** addresses (Cloudflare, a cloud load balancer) | Add its ranges to `exempt_networks`, or list them in `[proxy] trusted_proxies`. Otherwise all visitors share a few addresses and hit the cap. |
| Many users behind one NAT address (an office, a mobile carrier's CGNAT) | Raise `max_connections`, or exempt the address. Watch monitor mode first: such sources appear in `port-authority readiness` as "connection cap". |
| Monitoring, load tests, backup jobs that open many connections | Add the source to the allow list or `exempt_networks`. |
| One port must not be limited | `exclude_ports = [8443]`, or name the ports to cover in `ports`. |
| You only want to see the numbers | `mode = "count"`. |
| You want none of it | `enabled = false`. |

Each source that goes over a limit is logged once per 10 minutes as an event (sensor `dos`, ATT&CK T1499) and
raises a `dos` alert. In count mode the alert says nothing was dropped and how to exempt the source.

## Things to know

- **Spoofing can lock out one address.** Connections that never finish their handshake still count for up to
  two minutes. An attacker who forges SYNs from your office address can use up that address's slots while
  the guard is dropping. Put addresses that must always get in on the allow list.
- **Counts start when the table is built.** Connections that were already open are not counted. The table is
  rebuilt when you change a limit or restart the daemon; allow-list changes, mode changes and exemption
  changes keep the counts.
- **It lives in its own table** (`inet port_authority_dos`), separate from the main one. If the kernel or `nft`
  cannot load it (connlimit support is missing), the rest of the firewall still loads and
  `port-authority dos` says why. An `nft` that cannot group IPv6 by prefix falls back to per-address limits.
- **`[[ratelimit]]` still exists** for stricter per-port limits, for example 10 new SSH connections a minute.
- Metrics: `pa_dos_over_limit_packets{limit="connections"|"syn_rate"}`, `pa_dos_syn_flood`.

## How it was tested

`tests/live/dos_live.py` loads the real table in a private network namespace and opens real connections:
the cap, slots freed on close, exemptions, count mode, in-place updates, port exclusions and the SYN-rate limit
all behave as described on kernel 6.18 with nft 1.0.9. That test is IPv4 over loopback only. The IPv6 rules
load into the kernel but have not seen traffic, and no test has run across a real network or on older kernels.
