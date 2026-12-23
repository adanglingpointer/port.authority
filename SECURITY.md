# Security policy

port.authority is security software, so vulnerabilities in it matter more than usual.

## Reporting a vulnerability

**Please do not open a public issue.** Report privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
("Security" tab → "Report a vulnerability") on this repository.

Please include:
- the affected version or commit
- the configuration involved (mode, fail_open, LLM provider)
- steps or a proof of concept
- the impact (bypass, lockout, privilege escalation, key disclosure, crash…)

We aim to acknowledge reports within 3 business days and to publish a fix or mitigation within 30 days for high-severity issues. We will credit you in the advisory unless you prefer otherwise.

## In scope

- Detection **bypasses** that affect a whole class of attack (not single missed payloads; open a regular issue or PR with a new rule for those)
- Privilege escalation through the control socket, CLI or installer
- API key disclosure
- Ways to make the daemon ban addresses other than the actual attacker, or ignore the allow list
- Crashes or resource exhaustion triggered by remote traffic
- Prompt injection that leads to an action beyond what [docs/threat-model.md](docs/threat-model.md) allows
- Dashboard authentication/CSRF bypasses, fleet signature or replay bypasses
- Ways to get third-party addresses banned (spoofing the honeypot, auth-log forgery via journald, feed poisoning)
- Secret disclosure through alerts, exports, the audit log or the dashboard

## Supported versions

Only the latest release receives security fixes while the project is pre-1.0.
