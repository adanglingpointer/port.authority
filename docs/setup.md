# First-run setup

`sudo port-authority setup` looks at the host and then asks only what it cannot find out: where alerts
should go. The installer runs it at the end (`--no-setup` skips it). Release packages can't ask questions
while they install, so after `apt`/`dnf`/`apk`/`pacman` you run it once yourself. The dashboard has the same
questions on its **Setup** card, which opens by itself for an admin until alerts are set up.

## Protection and the scan

The first question is the protection setting: Monitor then On (the default), On, Monitor or Off, explained
in [protection.md](protection.md). At the end, setup records what is installed, running and listening on
the machine as the baseline that later changes are compared with (`port-authority inventory`). In
`--answers`, `"protection": "on"` (or `monitor`, `auto`, `off`) sets it.

## What it looks for

No single stack is assumed. Each of these is found by its configuration or install directory, and any
combination, or none, works:

| Kind | Found | Access logs offered |
|---|---|---|
| Web servers | nginx, Apache, LiteSpeed / OpenLiteSpeed, Caddy, lighttpd, H2O, Tomcat, Jetty | `/var/log/nginx/*access*.log`, `/var/log/apache2/*access*.log`, `/var/log/httpd/*access_log`, `/usr/local/lsws/logs/`, `/var/log/lighttpd/*access*.log`, `/var/log/h2o/*access*.log`, Tomcat's `localhost_access_log*.txt`, Jetty's `*request.log` (Caddy logs JSON: add it by hand with `format = "json"`) |
| Proxies and caches | HAProxy, Varnish, Apache Traffic Server, Squid | Varnish: `/var/log/varnish/varnishncsa*.log`. The others log in their own formats, which aren't read; their ports are covered by the packet sensor |
| App servers | PHP-FPM, uWSGI, Gunicorn, Node.js | none (the web server in front of them logs the requests) |
| Web application firewall | ModSecurity | none (it runs beside port.authority's own web rules) |
| Control panels | Plesk, cPanel / WHM, CloudPanel, ISPConfig, DirectAdmin, HestiaCP / VestaCP, CyberPanel, Webmin / Virtualmin | each panel's per-site logs (Plesk: the nginx front-end log, so a request isn't counted twice) |
| Databases | MariaDB / MySQL, PostgreSQL, MongoDB, Redis, Valkey, Memcached, Elasticsearch, OpenSearch, Cassandra, CouchDB, ClickHouse, InfluxDB, etcd, Firebird, Neo4j | (scenario packs for MySQL, PostgreSQL and MongoDB) |
| Mail | Postfix, Exim, Sendmail, Dovecot | (scenario packs) |
| Other | Plex Media Server, Docker | none |

When a server is found but has no access log to read (lighttpd's is off by default, Varnish needs
varnishncsa, Jetty needs its requestlog module), setup says how to turn one on. Other security tools on the
host (fail2ban, CrowdSec, Suricata and others) are listed too; `port-authority doctor` says how each one fits
with port.authority.

Logs that are already in `[[sensors.weblog]]` aren't offered again. `port-authority setup --detect`
shows what was found without changing anything (`--json` for machine-readable output).

## Alerts

- **Email.** If a mail server answers on this host's port 25, it can send the mail, with no password needed.
  Otherwise you give an outgoing SMTP server. For common providers (Gmail, Outlook, Yahoo, iCloud, Fastmail,
  Zoho, GMX) the server is filled in from your address. Those providers need an app password. Port 465
  (implicit TLS) isn't supported: use 587.
- **Slack, Discord, other webhook:** the webhook URL.
- **ntfy:** a topic. A hard-to-guess one is suggested, because anyone who knows the topic can read it. For your
  own server, also give its URL and an access token.
- **Telegram:** the bot token from @BotFather and your chat id.

After saving, one test alert goes to every channel, and the result is shown for each.

## Known vulnerabilities

Setup asks whether to check the installed packages against public CVE lists once a day (`[cve]`, on by
default in setup). Only package names and versions are sent, to osv.dev. No AI is needed for this.
`port-authority cve` shows the report.

## The AI helper (optional)

Setup asks whether to connect an AI model with your own API key: Anthropic Claude (the default model is
filled in), OpenAI, Google Gemini, Ollama on your own machine (no key, nothing leaves your network), or any
OpenAI-compatible service such as OpenRouter. For OpenAI, Gemini and OpenAI-compatible services you give the
model name from your provider's current list. The key goes to `secrets.toml` under `[api_keys]`, like
`sudo port-authority llm set-key`. Running setup again with a key already stored asks before replacing it;
on the dashboard, an empty key field keeps the stored one.

It then asks whether the AI may draft virtual patches (`[patches]`) and hot patches (`[hotpatch]`) for new
vulnerabilities. Each draft waits for your approval. Hot patches need three extra service permissions: the
terminal setup adds the systemd drop-in for them where the service is installed; the dashboard says the
command to run. Check the connection with `sudo port-authority llm test`. What is sent and how the cost is
capped is in [ai.md](ai.md).

In `--answers`: `"cve": true` and `"ai": {"provider": "anthropic", "key": "...", "model": "", "base_url": "",
"patches": true}`.

## Where the answers go

- `/etc/port-authority/conf.d/50-setup.toml` holds the settings. It's read after `config.toml`, so your
  commented main file is never rewritten. Tables merge key by key, lists of tables (`[[alerts.channels]]`,
  `[[sensors.weblog]]`) are added to, and any other value replaces the earlier one. Running setup again
  replaces this file. Delete it to undo.
- `/etc/port-authority/secrets.toml` (mode 0600) holds passwords, webhook URLs and tokens, under
  `[alert_secrets]` as `setup_smtp`, `setup_slack`, `setup_discord`, `setup_webhook`, `setup_ntfy` and
  `setup_telegram`, and the AI key under `[api_keys]`. They never appear in the config file or in the audit
  log.

If the daemon is running, it reloads. A new web log takes effect after a restart, and the reload says so.

## Without questions

`--answers FILE` (or `-` for stdin) takes the same answers as JSON, for automation:

```json
{
  "email": "ops@example.com",
  "email_via": "smtp",
  "smtp": {"host": "smtp.example.com", "port": 587, "user": "ops@example.com", "password": "..."},
  "channels": [
    {"type": "ntfy", "topic": "pa-web1-3f9c2a1b"},
    {"type": "slack", "url": "https://hooks.slack.com/services/..."},
    {"type": "telegram", "token": "123456:ABC...", "chat_id": "123456789"}
  ],
  "web_logs": ["/var/log/nginx/*access*.log"],
  "dashboard": false
}
```

`"email_via": "local"` sends through the mail server on this host. `--if-needed` does nothing when setup was
already done, and `--no-test` skips the test alert.
