# Containers that can take over the host

Whoever can talk to the container runtime's API socket (`/var/run/docker.sock`, Podman's
`/run/podman/podman.sock`) is root on the host: one API call starts a container that is privileged, shares the
host's processes or has the host's root filesystem mounted. People reach that socket in many ways: a CI job
container with the socket mounted (GitRoot, Dec 2026), a web app or dashboard with it mounted, a user in the
`docker` group, a leaked SSH key. The next step is always the same container launch, so that launch is what
port.authority judges.

## What is judged

Each container that starts is inspected and scored by what reaches the host:

| Feature | Score |
|---|---|
| host `/`, `/etc` or `/root` mounted (read-only too) | 95 |
| privileged; the runtime's API socket mounted; host PID namespace with `SYS_PTRACE`; `SYS_MODULE`; capability `ALL` | 90 |
| host `/proc`, `/boot`, `/var/lib/docker`, `/var/lib/kubelet` mounted | 90 |
| `SYS_ADMIN`, `SYS_RAWIO`, `BPF`; host `/dev`, `/usr`, `/lib` mounted; host PID namespace | 85 |
| `DAC_READ_SEARCH`, host `/home` mounted | 80 |
| host devices, `SYS_PTRACE`, host `/sys` | 70 |
| seccomp or AppArmor turned off, host user namespace | 60 |

Host networking alone is not scored: it is common and does not give root.

## Learning, then pausing

* Containers already running when the daemon starts, and those started during `learn_period` (24 hours from
  the first start), are learned: the image with its set of features is this host's normal.
* After that, a container with an unseen image/feature combination is reported. At `block_score` (90) or more,
  with `action = "block"` and the daemon in enforce mode, it is **paused**: its processes stop, nothing is lost.
  In monitor mode the event says "would pause".
* Undo: `docker unpause <id>`. To let an image do this always: `allowed_images`.

```toml
[containers]
enabled = true
sockets = ["/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock"]
action = "block"          # or "alert"
block_score = 90
learn_period = "24h"
allowed_images = ["portainer/portainer-ce"]
```

Status: `port-authority status --json` (`protect.containers`). Events: sensor `containers`.

## The socket itself

The eBPF agent also reports a watched service (nginx, PHP-FPM, Node.js...) that **connects** to a container
runtime socket it never used while learning (score 90). Before 0.3.0 the sockets were on the sensitive-paths list
but could never be reported: using a socket is a `connect()`, not a file open.

## Limits

* Docker and Podman's Docker-compatible API only. containerd and CRI-O clients (`ctr`, `crictl`, Kubernetes)
  are not followed here; in Kubernetes use admission policies (Pod Security "restricted") and
  [PortAuthorityPolicy](reference.md).
* A container is paused after it started, so its first instants run. The host's root filesystem mounted
  read-only still lets it read every secret on the host in that time.
* Pausing needs the daemon to reach the socket (the systemd unit allows it). On a rootless Docker, point
  `sockets` at the user's socket.
* Tested with recorded API answers (`tests/test_attack_classes.py`); not run against a live Docker here.
