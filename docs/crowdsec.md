# CrowdSec

Two ways to use CrowdSec's data, both with your own CrowdSec account and keys. port.authority never writes to
CrowdSec and never shares its own data with it.

## 1. As a bouncer for a CrowdSec engine you run (recommended)

If CrowdSec's Security Engine runs on the host or your network, port.authority can drop everything it
decides, in its own nftables table, as a replacement for `crowdsec-firewall-bouncer` or next to it.

```
sudo cscli bouncers add port-authority                       # prints a key, shown once
sudo port-authority secret set integrations crowdsec_bouncer_key
```

```toml
[crowdsec]
enabled = true
lapi_url = "http://127.0.0.1:8080"
interval = "30s"
origins = []     # empty = all. "crowdsec" (its scenarios), "cscli" (manual), "CAPI" (community blocklist),
                 # "lists" (Console blocklists you subscribed the engine to)
```

`port-authority crowdsec` shows decisions per origin and what is dropped; `--pull` asks now.

What arrives depends on your CrowdSec plan, not on port.authority. The community blocklist reaches an engine
that shares its signals with CrowdSec; engines that do not share get a smaller "Lite" list.

- Only `ban` decisions for an IP or range are used; captcha and other types are ignored.
- Your allow list, `never_ban`, private and link-local ranges, and anything wider than a /8 (IPv4) or /16
  (IPv6) are never dropped. Allow-list changes apply at once.
- The key can only read decisions. HTTP is allowed only to a loopback LAPI; use HTTPS for a remote one.
- If the LAPI stops answering, the last set stays in force and one alert is raised.
- Decisions are enforced in every mode, like deny-list and threat-feed entries, because CrowdSec already
  decided them.

## 2. A Console blocklist without an engine ("Raw IP List")

CrowdSec's Console can serve the blocklists your account subscribes to as a plain list over HTTPS with a
username and password. Create a *Raw IP List* integration in the Console, then:

```
sudo port-authority secret set integrations crowdsec_raw     # enter: username:password
```

```toml
[intel]
enabled = true

[[intel.custom]]
name = "crowdsec_raw"
url = "https://admin.api.crowdsec.net/v1/integrations/<INTEGRATION_ID>/content"
auth_secret = "crowdsec_raw"
refresh = "24h"
```

CrowdSec's documentation says free accounts may pull once every 24 hours; faster pulls get HTTP 429. That is
why this URL defaults to `refresh = "24h"`. Responses are requested gzip-compressed.

## Using CrowdSec data in a product you sell

CrowdSec's terms limit how its blocklists may be used to protect other people's systems. Running
port.authority on your own servers with your own account is the normal case. If you host it for customers,
check CrowdSec's licence for your plan first.

## Not built

- Sending port.authority's detections to CrowdSec (as a "machine"). It would need write credentials, and
  sharing signals with CrowdSec's network is a decision for you to make.
- CrowdSec CTI look-ups (per-IP reputation) in `port-authority investigate`.
