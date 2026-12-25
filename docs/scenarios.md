# Application scenario packs

Generic detection sees requests and packets. Some attacks only show in an application's own log:
a failed WordPress login is an HTTP 200, a failed IMAP login is a line in `mail.log`. Scenario packs
read those logs and count matching lines per source IP in a sliding window; when a source reaches the
threshold it is reported (and banned in enforce mode) like any other detection.

Scenarios are on by default, with the packs for the applications found on this host:

```toml
[scenarios]
enabled = true        # the default
packs = ["auto"]      # the applications found on this host; or list them
```

`port-authority scenarios detect` shows what `auto` finds; `scenarios status` shows each pack, the
log files (or journald units) it reads, and detections.

| Pack | Detects | Reads |
|---|---|---|
| wordpress | wp-login and XML-RPC brute force (failed logins return 200), user enumeration | web access log |
| nextcloud | failed logins, Nextcloud's brute-force throttling | `nextcloud.log` |
| mail | Postfix and Exim SMTP AUTH failures, Dovecot IMAP/POP3 failures | `mail.log` / `maillog` / journald |
| databases | MySQL/MariaDB, PostgreSQL, MongoDB authentication failures | their logs / journald |
| ftp | vsftpd, ProFTPD, Pure-FTPd failed logins | their logs / journald |
| vpn | OpenVPN TLS/auth failures, strongSwan IKE probing and auth failures | their logs / journald |
| jenkins | login floods, script-console use | web access log |
| grafana | failed logins | `grafana.log` |
| gitea | failed logins (also Forgejo) | `gitea.log` |
| phpmyadmin | denied logins, probing for phpMyAdmin | syslog auth / access log |
| web | content-discovery scans (40 × 404 in a minute), probes for `.env`, `.git/config`, backups | web access log |

Access logs are read from the usual nginx/Apache locations in combined format (an optional leading
virtual-host field is fine). Point a pack elsewhere with
`log_overrides = { wordpress = ["/var/log/nginx/blog.access.log"] }`. When a pack's log file doesn't
exist and the application logs to journald, its systemd units are followed instead.

Notes per application:

* **PostgreSQL** does not write the client's address into its failure lines unless told to. Either
  of these works; the first needs no change to the prefix:
  * `log_connections = on`. The address is taken from the line `[pid] LOG:  connection received: host=...`,
    which PostgreSQL writes before the client has said anything, and the failure that follows from the
    same process id is counted against it. Works with the stock prefix (`'%m [%p] '`) and Debian's
    (`'%m [%p] %q%u@%d '`).
  * `log_line_prefix = '%m %h [%p] %q%u@%d '` (or `%r` for `%h`): the address in front of the process id.
    Behind the process id the default prefixes put the user and database names, which are the client's
    own words: a login as the user `8.8.8.8 x` puts a false address exactly where a pattern would look.
* **OpenVPN** handshakes that never complete and **strongSwan** lines are reported but never ban: over
  UDP the first packet can claim any source address (docs/threat-model.md, "Forged source addresses").
  OpenVPN authentication failures do ban. The strongSwan patterns were written from its documentation
  and have not been run against a live gateway.
* **Gitea/Forgejo** writes the name the client typed both before and after the address. Only lines where
  that name has no spaces and is the same in both places are counted.
* **MySQL/MariaDB** needs `log_warnings` ≥ 2 (MariaDB) or `log_error_verbosity` = 3 (MySQL 8) to log
  "Access denied" lines.
* **phpMyAdmin** writes denied logins to syslog only with `$cfg['AuthLog'] = 'syslog'`.
* **WireGuard** does not log failed handshakes, so there is nothing to read.
* SSH is covered by the auth log sensor (`[sensors.authlog]`), not by a pack.

## Where the address is read from

A service writes its own words around things the client sent: a user name, a HELO name, a URL. A pattern
that looks for "... from ADDRESS" anywhere in the line can be answered by the client. Logging in to
sshd as the user `x from 8.8.8.8 port 22 ssh2` makes sshd write

    Failed password for invalid user x from 8.8.8.8 port 22 ssh2 from 203.0.113.7 port 50001 ssh2

and a pattern that takes the first address counts the failure against 8.8.8.8. A handful of those and an
address of the attacker's choosing is banned. The built-in packs and the auth log sensor did exactly that
(sshd and Dovecot user names, exim's `EHLO [8.8.8.8]`, MySQL and PostgreSQL user names, vsftpd, phpMyAdmin,
Gitea, Nextcloud, a URL in Grafana's request log). Now every built-in pattern

* starts at the start of the line, with the header that only syslog or the journal writes, and the
  program name that goes with the pattern (a mail server's line that quotes a client is not sshd's);
* reads the address from a place the client cannot write to: in front of anything the client sent, or
  behind it with the pattern running to the end of the line (the service writes the real address last);
* is marked "reported only" where the format offers no such place.

From the journal, messages are read as records (`journalctl -o json`): a line break inside a message
cannot begin a "new" one, and the program name is the kernel's, not the sender's claim. `port-authority
doctor` says when a PostgreSQL cluster's logging cannot show who failed to log in.

What was checked against the real thing, and what was not:

* `tests/live/sshd_log_live.sh` runs a real sshd, and `tests/live/service_logs_live.sh` runs MariaDB,
  PostgreSQL, exim, Dovecot, vsftpd or ProFTPD, nginx and Apache, each privately in its own network
  namespace. A client fails to log in under names made to look like log text, and the script checks that
  every failure is counted against the real client and nothing against the address in the name. The lines
  those services wrote are kept in `tests/fixtures/live_logs/` and replayed by the unit tests. (Running
  them changed several patterns: MariaDB's line for an unknown user has no "(using password" part;
  Dovecot has a line that ends with the user name; nginx writes a Basic-auth user name with its spaces.)
* Not run: Grafana, Nextcloud, Gitea/Forgejo, MongoDB, phpMyAdmin, Pure-FTPd, OpenVPN and strongSwan. Their
  patterns follow the same rules but rest on documentation and sample lines.

## Your own scenarios

Write your own patterns the same way: begin with `^`, describe the line up to the address without `.*`,
or put the address last and end with `$`. If the service runs over UDP or the address cannot be pinned
down, add `"source_proven": false` to the scenario: it is then reported and alerted, never banned.

If the service names the client on one line and reports the failure on a later one, give the scenario a
`"link"` pattern with the groups `key` (a process or session id) and `ip` for the first kind of line, and
a `key` group instead of `ip` in `regex`. The address is remembered for two minutes and used once.


```json
{
  "logs": ["/var/log/myapp/app.log"],
  "units": ["myapp"],
  "scenarios": [
    {"id": "myapp-login", "regex": "^\\S+ \\S+ myapp: login failed for .* from (?P<ip>[0-9a-fA-F.:]+)$",
     "threshold": 5, "window": 300, "score": 85, "reason": "myapp brute force", "hint": "login failed"}
  ]
}
```

Add the file to `custom = ["/etc/port-authority/scenarios/myapp.json"]` (TOML works too). The regex
must have a named group `ip`; `hint` is an optional plain substring checked before the regex, to keep
busy logs cheap. Allowlisted addresses are never reported.
