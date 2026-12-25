# MITRE ATT&CK, configuration assessment and compliance reports

## MITRE ATT&CK tagging

Every stored event carries the ATT&CK (Enterprise) technique IDs its sensor and reasons map to, for
example `T1190` (exploit public-facing application) for an SQL injection, `T1110` for brute force,
`T1505.003` for a web shell, `T1620` for fileless code, `T1548.001` for a new setuid file. The
mapping is a keyword table over port.authority's own detections (`src/port_authority/attack.py`); a
reason it does not recognise gets no tag rather than a guess.

```sh
port-authority events --technique T1190
port-authority attack --days 30          # techniques seen, with names and tactics
```

SIEM export: CEF records carry `cs5=mitreTechniques`; `format = "ecs"` in an `[[export]]` block writes
Elastic Common Schema documents with `threat.framework`, `threat.technique` and
`threat.technique.subtechnique`.

## Configuration assessment

```sh
port-authority compliance assess
```

About forty host checks, inspired by the CIS Distribution Independent Linux Benchmark (the IDs are
port.authority's own, `PA-SCA-nnn`; the `cis` field names the closest CIS recommendation for
orientation and is not a claim of CIS certification): SSH root login, password authentication,
`MaxAuthTries`; `/etc/passwd`/`shadow` permissions, empty passwords, extra UID 0 accounts,
world-writable files in `/etc`; IP forwarding, ICMP redirects, reverse-path filtering, SYN cookies;
ASLR, `kptr_restrict`, `dmesg_restrict`, ptrace scope, unprivileged BPF, setuid core dumps, `/tmp`
`noexec`; automatic security updates, time synchronisation, auditd; and port.authority's own
posture (enforce mode, private secrets file, 12-month retention or a SIEM export). Each check shows
the evidence it saw and the fix.

### Web applications (PHP, Node.js, Python)

A hacked site can reach only what the operating system lets its process reach. Language-level limits
are not a sandbox (PHP's `open_basedir` has a long history of bypasses; Node.js calls its permission
model a seat belt, not protection against malicious code; Python has none), so these checks look at the
walls between sites, and between a site and the host:

| ID | Check | Severity |
|---|---|---|
| PA-SCA-060 | PHP: each site runs as its own user. Fails on mod_php, a PHP-FPM pool running as root, or several pools sharing the web server's account (`www-data`, `apache`, `nginx`...). Several domains of one Plesk subscription or cPanel account sharing their owner's user is normal and passes, with a note. | high |
| PA-SCA-061 | PHP: `exec`, `system`, `shell_exec`, `passthru`, `proc_open`, `popen` and `pcntl_exec` are in `disable_functions` | medium |
| PA-SCA-062 | PHP: `allow_url_include` off | high |
| PA-SCA-063 | PHP: `open_basedir` set (a speed bump, not a wall) | low |
| PA-SCA-064 | Web roots: nothing world-writable | medium |
| PA-SCA-065 | Web roots: site secrets (`wp-config.php`, `.env`, Joomla `configuration.php`, Drupal `settings.php`, Magento `env.php`...) not readable by other local users: the file is not `o+r`, or a folder above it is not `o+x` | high |
| PA-SCA-066 | Node.js and Python app servers (node, PM2, gunicorn, uvicorn, uWSGI, Django `runserver`...) don't run as root. A root master whose workers all dropped to another user passes. | high |
| PA-SCA-067 | Their systemd services in `/etc/systemd/system` set `User=` (or `DynamicUser=yes`), `NoNewPrivileges`, `ProtectSystem=strict` or `full`, `ProtectHome` and `PrivateTmp` | medium |
| PA-SCA-068 | Node.js services start with `--permission` | low |

PHP settings are read the way PHP-FPM applies them: the version's `php.ini`, then its `conf.d`/`php.d`
files in name order, then the pool's `php_value`/`php_admin_value`. Pools are found for Debian/Ubuntu,
RHEL/Fedora, Remi, Plesk (with the per-domain `php.ini`), cPanel EasyApache and the official Docker
images. Web roots are `[malware] web_roots`. ACLs are not read. Every check is `n/a` on a host without
that kind of app.

In a container (Docker, the Kubernetes DaemonSet) the checks would see the container's own files;
mount the host's root read-only (e.g. at `/host`) and set `host_root = "/host"`. Kernel settings
are read from `<host_root>/proc/sys`, so mount `/proc` there too, or keep `hostNetwork`/`hostPID`
and accept the container's view for those.

The daemon runs the assessment every `assessment_interval` (daily) and raises an alert the first time
a check fails. `skip_checks` turns off checks that don't apply; `router = true` stops the
IP-forwarding check on routers.

## Compliance evidence reports

```sh
port-authority compliance report -o report.html            # or .md / .json
port-authority compliance report --framework pci-dss-4 --days 90 -o pci.md
```

Frameworks: PCI DSS v4.0, HIPAA Security Rule, NIST SP 800-53 Rev. 5, ISO/IEC 27001:2022 Annex A and
SOC 2 (Security). The report maps each requirement that host protection helps meet to what
port.authority actually does on this host: which protections are on and in which mode, what they
caught in the period, the configuration assessment, ATT&CK techniques observed. Each requirement is
**covered**, **partial** (on but not fully, e.g. monitor mode or only built-in malware heuristics) or
a **gap**.

It is evidence for an assessor, **not a certification**: the frameworks also need policies,
procedures, training, access reviews and controls no host agent can show, and an assessor decides
what satisfies each requirement. Every report says so.
