# Contributing to port.authority

Thanks for helping! This project protects people's servers, so we care a lot about correctness, safe defaults and tests.

## Development setup

```bash
git clone https://github.com/adanglingpointer/port.authority.git
cd port-authority
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check src tests scripts
mypy
shellcheck scripts/*.sh
```

`mypy` must pass for every module; there is no exemption list. A `# type: ignore[code]` needs its error code and
is reported once it is no longer needed.

Checks against real software, beyond the unit tests:

| What | Where | Needs |
|---|---|---|
| systemd unit and every drop-in (`systemd-analyze verify` and `security`) | `tests/test_packaging_real.py` | systemd |
| Kubernetes manifests against the official schemas, the example policy against our CRD, the container command line against our own CLI | `tests/test_packaging_real.py` | `pip install -e ".[dev]"` |
| Wazuh rules over records from the real exporter (a small rule evaluator, not Wazuh itself) | `tests/test_integrations.py` | nothing |
| CrowdSec bouncer against a real Local API | `python3 tests/live/crowdsec_live.py` | `crowdsec`, `cscli` |
| DoS guard in the kernel | `sudo python3 tests/live/dos_live.py` | root, nft |
| A really full filesystem under the state directory | `sudo python3 tests/live/fulldisk_live.py` | root (mounts a 3 MiB tmpfs) |
| What MariaDB, PostgreSQL, exim, Dovecot, vsftpd/ProFTPD, nginx and Apache write for names and requests made to look like log text, and what the scenario packs read from it (each service is skipped if not installed) | `sudo sh tests/live/service_logs_live.sh` | root, the services, swaks, curl |
| What a real sshd writes for user names made to look like log text, and what the auth sensor reads from it | `sudo sh tests/live/sshd_log_live.sh` | root, openssh-server, openssh-client |
| The daemon as the Kubernetes pod runs it (read-only root, the manifest's capabilities, command line and ConfigMap), without a cluster | `sudo sh tests/live/pod_emulation.sh` | root, util-linux, python3-yaml |
| The hot patcher against a real JVM owned by another user: counting calls, the whole autonomous path (a used method is never switched off, an unused one is, undo restores it) | `sudo sh tests/live/hotpatch_jvm_live.sh` | root, a JDK, setpriv |
| eBPF agent and CVE shields | `agent/test/*.py` | root, a kernel that loads BPF |
| Real systemd service, kind cluster, Wazuh manager | CI jobs `systemd-service`, `kubernetes`, `wazuh-rules` | GitHub runner |

Every test also fails if a state file written by the code is treated as damaged when it is read back
(`tests/conftest.py`); tests that damage files on purpose carry `@pytest.mark.damaged_state`.

Most tests run as an ordinary user. A few (the real `nft -c` syntax check) run only as root with `nft` installed. CI runs the installer plus the test suite inside a container for every supported distro family.

## Ground rules

- **Safe defaults.** New features must not block traffic unless explicitly enabled. Anything that could lock an admin out needs a guard and a test.
- **No new runtime dependencies** without discussion. The daemon currently needs only the standard library (plus `tomli` on Python < 3.11 and the optional `NetfilterQueue`).
- **Python 3.9 compatible.** No `match` statements, and no `X | Y` type unions at runtime.
- **Never** pass untrusted data to a shell. Validate every address with `ipaddress` before it goes into an nft script.
- **Secrets** must never reach logs, the audit trail, socket responses or exception messages.
- **LLM calls** go through `LLMGateway.complete(purpose, ...)` only, never a provider directly, so every call counts against the user's token/cost budget. Background features must use a background purpose (see `llm/budget.py`), and attacker-controlled text must be fenced (`llm/prompting.py`).
- **Pipeline hooks:** new detectors plug in as scorers, observers or annotators (see `advanced.py::_attach_pipeline`) rather than editing `Pipeline.evaluate`.
- Every PR needs tests. A detection change needs a positive test *and* a benign look-alike that must not fire.

## Adding a detection rule

1. Add a `Rule` to `BUILTIN_RULES` in `src/port_authority/engine/rules.py`. IDs are grouped by category (`PA-1xxx` SQLi, `PA-2xxx` XSS, `PA-3xxx` traversal, `PA-4xxx` command injection, `PA-5xxx` Java, `PA-6xxx` PHP, `PA-7xxx` SSRF/SSTI/XXE, `PA-8xxx` recon, `PA-9xxx` other protocols).
2. Match on the **normalized** text: it's lowercased and URL/HTML-decoded.
3. Choose a score: **90+ only if you are confident it never appears in legitimate traffic**, since it blocks on its own. Use 50–89 for "suspicious, review".
4. Add the attack to `ATTACKS` and a look-alike to `BENIGN` in `tests/test_engine.py`.

## Improving the model

Change `scripts/generate_seed_dataset.py` (more realistic benign traffic is the most valuable contribution), retrain as described in the README, and include the before/after `test` metrics in your PR. Don't commit generated datasets.

## Adding an LLM provider

Subclass `Provider` in `src/port_authority/llm/providers.py`, register it in `PROVIDER_CLASSES` and `config.PROVIDERS`, and add a request-shape test in `tests/test_llm.py` with a fake transport. No network calls in tests.

## Adding an alert channel, exporter or sensor

- **Alert channels:** add the type to `CHANNEL_TYPES` in `config.py` and a branch in `AlertDispatcher._send`. Test it with a fake `post` function in `tests/test_observability.py`.
- **Sensors:** score the observation yourself and call `Pipeline.report(...)`, so enforcement, logging, review, alerts and metrics stay consistent. Anything that can trigger a ban must not be triggerable with a spoofed source address.

## Packaging

- `scripts/install.sh` must stay `shellcheck`-clean and work on every distro in the CI matrix.
- `packaging/nfpm/*.sh` are POSIX `sh` and run under dpkg, rpm, apk and pacman. Check `shellcheck -s sh`.
- XDP changes must build with `make -C packaging/xdp` (`-Wall -Werror`).

## Commit and PR style

- Keep PRs focused, and explain the *why* in the description.
- Update `CHANGELOG.md` under "Unreleased".
- By contributing, you agree that your contribution is licensed under Apache-2.0.

## Code of conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
