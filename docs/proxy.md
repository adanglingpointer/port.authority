# Reverse-proxy hook: HTTPS inspection, challenges, waiting room, password pages

port.authority's packet inspection cannot read HTTPS. Your reverse proxy can: it terminates TLS.
The **proxy hook** is a small local HTTP service that your proxy asks about every request
("auth request" / "forward auth" / "ext_authz"). It answers:

| Hook answer | Meaning | What the visitor gets |
|---|---|---|
| `200` | allow | your site |
| `401` + `X-PA-Action: challenge` | suspicious, or a path you protect | a proof-of-work page that a browser solves in ~0.1–0.5 s, then a signed pass cookie (`pa_pass`, bound to the client's /24 or /48 and User-Agent) |
| `401` + `X-PA-Action: password` | a path in `password_paths` | a password page (password in `integrations.proxy_password`) |
| `401` + `X-PA-Action: wait` | `waiting_room_rps` exceeded | a waiting-room page that retries by itself |
| `403` | block | a block page; in enforce mode the source is banned at the firewall too |

The request (method, URI, headers and, where the proxy forwards it, the body) goes through the same
pipeline as everything else: port.authority signatures, the ML model, virtual patches, imported
Suricata/ET and OWASP CRS rules, threat intel, geo rules, and OpenAPI enforcement (`docs/api.md`).
A pass cookie skips the challenge, **not** the inspection: an exploit sent with a valid pass is
still blocked. API paths covered by an OpenAPI spec are never challenged (API clients can't run
JavaScript); they are allowed or blocked.

```toml
[proxy]
enabled = true
listen = "127.0.0.1:9878"
trusted_proxies = ["127.0.0.1/32", "::1/128"]   # who may tell the hook the client IP
challenge_paths = ["/login", "/wp-login.php"]
password_paths = ["/admin"]
```

Optional secrets (never put them in the config file):

```sh
sudo port-authority secret set integrations proxy_key        # proxy must send X-PA-Key: <key>
sudo port-authority secret set integrations proxy_password   # for password_paths
```

The hook listens on loopback by default. If your proxy runs elsewhere (another container, another
host), listen on that interface, add the proxy's address to `trusted_proxies`, and set a
`proxy_key`.

## nginx

Tested with nginx 1.24 (the test suite also runs `nginx -t` on this snippet when nginx is installed).
`port-authority proxy snippet` prints it with your `listen` address. Put it inside the `server {}`
block of each site:

```nginx
location = /.pa-auth {
    internal;
    proxy_pass http://127.0.0.1:9878/v1/check;
    proxy_pass_request_body off;               # nginx auth_request cannot forward bodies
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
location /.pa/ {                             # challenge/password pages and their form posts
    auth_request off;
    proxy_pass http://127.0.0.1:9878;
    proxy_set_header X-Real-IP $remote_addr;
}
location @pa_challenge {                     # 401 from the hook: challenge / password / waiting page
    auth_request off;
    rewrite ^ /.pa/challenge break;           # (a named location's proxy_pass cannot carry a URI)
    proxy_pass http://127.0.0.1:9878;
    proxy_set_header X-PA-Action $pa_action;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Real-IP $remote_addr;
}
location @pa_blocked {                       # 403 from the hook: port.authority's block page
    auth_request off;
    rewrite ^ /.pa/blocked break;
    proxy_pass http://127.0.0.1:9878;
    proxy_set_header X-Real-IP $remote_addr;
}
auth_request /.pa-auth;
auth_request_set $pa_action $upstream_http_x_pa_action;
error_page 401 = @pa_challenge;
error_page 403 = @pa_blocked;
```

Needs `ngx_http_auth_request_module` (included in the distribution packages). Limitation: nginx's
`auth_request` cannot pass the request body, so with nginx the hook judges the method, URI and
headers; bodies are still covered by inline NFQUEUE inspection for plain HTTP and by your web log
sensor. If nginx itself sits behind a load balancer, use `real_ip_header` so `$remote_addr` is the
visitor.

## Caddy

Written from Caddy's `forward_auth` documentation; not run in our test suite. Caddy returns the
hook's non-2xx response (the challenge or block page) to the visitor directly.

```caddyfile
example.com {
    handle /.pa/* {
        reverse_proxy 127.0.0.1:9878 {
            header_up X-Real-IP {remote_host}
        }
    }
    handle {
        forward_auth 127.0.0.1:9878 {
            uri /v1/check
            header_up X-Real-IP {remote_host}
        }
        reverse_proxy localhost:8080
    }
}
```

Caddy sends `X-Forwarded-Method` and `X-Forwarded-Uri`, which the hook reads.

## Traefik

Written from Traefik's ForwardAuth documentation; not run in our test suite. Traefik returns the
hook's non-2xx response to the visitor.

```yaml
http:
  middlewares:
    port-authority:
      forwardAuth:
        address: "http://127.0.0.1:9878/v1/check"
        trustForwardHeader: true
  routers:
    pa-pages:
      rule: "Host(`example.com`) && PathPrefix(`/.pa/`)"
      service: port-authority
      priority: 1000
    app:
      rule: "Host(`example.com`)"
      middlewares: ["port-authority"]
      service: app
  services:
    port-authority:
      loadBalancer:
        servers: [{url: "http://127.0.0.1:9878"}]
```

In Docker, the hook must listen on an address the Traefik container can reach, that network must be
in `trusted_proxies`, and you should set a `proxy_key` (add it with a `headers` middleware).

## Envoy

Written from Envoy's ext_authz documentation; not run in our test suite. Envoy can forward the
request body, so body inspection works here.

```yaml
http_filters:
  - name: envoy.filters.http.ext_authz
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
      transport_api_version: V3
      failure_mode_allow: true                 # fail open if port.authority is down
      with_request_body: {max_request_bytes: 65536, allow_partial_message: true}
      http_service:
        server_uri: {uri: "http://127.0.0.1:9878", cluster: port_authority, timeout: 0.5s}
        path_prefix: /v1/check                 # the hook reads the original path after this prefix
        authorization_request:
          allowed_headers:
            patterns: [{safe_regex: {regex: ".*"}}]
```

Disable the filter on the `/.pa/` route (`typed_per_filter_config` with `ExtAuthzPerRoute`
`disabled: true`) and route it to the `port_authority` cluster.

## HAProxy

HAProxy has no built-in auth subrequest; the community `haproxy-auth-request` Lua script provides one.
This is a sketch we have not run; adapt it to your version of the script:

```haproxy
global
    lua-prepend-path /usr/share/haproxy/?/http.lua
    lua-load /usr/share/haproxy/auth-request.lua

frontend www
    bind :443 ssl crt /etc/haproxy/site.pem
    http-request set-header X-Real-IP %[src]
    use_backend port_authority if { path_beg /.pa/ }
    http-request lua.auth-request port_authority /v1/check if !{ path_beg /.pa/ }
    http-request redirect location /.pa/challenge?type=challenge&back=%[url,url_enc] code 302 if !{ path_beg /.pa/ } !{ var(txn.auth_response_successful) -m bool } { var(txn.auth_response_code) -m int 401 }
    http-request deny if !{ path_beg /.pa/ } !{ var(txn.auth_response_successful) -m bool }
    default_backend app

backend port_authority
    server pa 127.0.0.1:9878
```

## Notes

* **Monitor mode** never blocks: blocks become log entries; challenges and password pages still
  apply, because you configured them explicitly.
* The challenge proves a real browser spent CPU time; it stops simple bots and slows floods. It is
  not a CAPTCHA and does not identify humans.
* Pass cookies are HMAC-signed with a key in the state directory; restarting keeps them valid.
* `port-authority proxy status` shows allowed/challenged/blocked counts.
