# Pushing bans to the edge

A ban on the host stops an attacker at this server's firewall. Pushing it to your CDN or cloud WAF
stops them before they reach any of your servers, and keeps their traffic off your uplink.

```toml
[edge]
enabled = true
providers = ["cloudflare"]        # cloudflare | aws_waf | webhook
min_score = 90
```

What is pushed: active bans scoring at least `min_score`, manual bans, and the deny list; newest
first, at most `max_items`. Private, loopback and link-local ranges and allowlisted addresses are
never pushed. Sync is a full reconcile every `sync_interval` and about ten seconds after a burst of
bans, so expired bans are removed and a failed call heals on the next run. `port-authority edge
status` shows the last result per provider; `edge sync` pushes now.

## Cloudflare

1. Create an account-level IP list (Manage Account → Configurations → Lists), e.g. `port_authority`.
2. Add a WAF custom rule on your zones: `(ip.src in $port_authority)` → Block.
3. Create an API token with **Account Filter Lists: Edit** for that account.

```toml
[edge]
providers = ["cloudflare"]
cloudflare_account_id = "0123456789abcdef0123456789abcdef"
cloudflare_list_id = "fedcba9876543210fedcba9876543210"
```

```sh
sudo port-authority secret set integrations cloudflare_api_token
```

An IPv6 address is pushed as its /64: one host usually controls the whole /64, and it keeps the list
small.

## AWS WAF (v2)

Create IP sets (one IPv4, optionally one IPv6) and reference them from a block rule in your web ACL.
The credentials need `wafv2:GetIPSet` and `wafv2:UpdateIPSet` on those sets.

```toml
[edge]
providers = ["aws_waf"]
aws_region = "eu-west-1"
aws_scope = "REGIONAL"            # CLOUDFRONT for CloudFront distributions (region us-east-1)
aws_ipset_v4 = "port-authority-v4/0a1b2c3d-1111-2222-3333-444455556666"   # NAME/ID
aws_ipset_v6 = "port-authority-v6/9f8e7d6c-1111-2222-3333-444455556666"
```

```sh
sudo port-authority secret set integrations aws_access_key_id
sudo port-authority secret set integrations aws_secret_access_key
# (or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN in the service environment)
```

Requests are signed with AWS Signature Version 4 (checked against AWS's published test vector).
Addresses that people or other tools put in the IP set are kept; port.authority only removes
addresses it added itself. An IP set holds at most 10,000 addresses.

## Webhook

For anything else (another WAF, a firewall manager, a SOAR):

```toml
[edge]
providers = ["webhook"]
webhook_url = "https://soar.example/hooks/port-authority"
```

```sh
sudo port-authority secret set integrations edge_webhook_secret
```

Each change is a `POST` of
`{"source": "port.authority", "host": ..., "add": [{"ip", "reason"}], "remove": [...], "bans": [...]}`
with `X-PA-Signature: sha256=<HMAC-SHA256 of the body with the secret>`. Verify the signature
before acting on it.
