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
| Web servers | nginx, Apache, LiteSpeed / OpenLiteSpeed, Caddy | `/var/log/nginx/*access*.log`, `/var/log/apache2/*access*.log`, `/var/log/httpd/*access_log`, `/usr/local/lsws/logs/` (Caddy logs JSON: add it by hand with `format = "json"`) |
| Control panels | Plesk, cPanel / WHM, CloudPanel, ISPConfig, DirectAdmin, HestiaCP / VestaCP, CyberPanel, Webmin / Virtualmin | each panel's per-site logs (Plesk: the nginx front-end log, so a request isn't counted twice) |
| Databases | MariaDB / MySQL, PostgreSQL, MongoDB, Redis | (scenario packs) |
| Mail | Postfix, Exim, Sendmail, Dovecot | (scenario packs) |
| Other | Plex Media Server, Docker | none |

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

## Where the answers go

- `/etc/port-authority/conf.d/50-setup.toml` holds the settings. It's read after `config.toml`, so your
  commented main file is never rewritten. Tables merge key by key, lists of tables (`[[alerts.channels]]`,
  `[[sensors.weblog]]`) are added to, and any other value replaces the earlier one. Running setup again
  replaces this file. Delete it to undo.
- `/etc/port-authority/secrets.toml` (mode 0600) holds passwords, webhook URLs and tokens, under
  `[alert_secrets]` as `setup_smtp`, `setup_slack`, `setup_discord`, `setup_webhook`, `setup_ntfy` and
  `setup_telegram`. They never appear in the config file or in the audit log.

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
