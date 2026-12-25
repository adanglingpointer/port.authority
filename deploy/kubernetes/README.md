# port.authority on Kubernetes

Runs one port.authority per node as a DaemonSet with host networking, so each node's nftables
protects the node itself and, with `firewall.protect_forwarded = true`, the pods behind it.

```sh
# optional: API keys / alert secrets from your own secrets.toml
kubectl create namespace port-authority
kubectl -n port-authority create secret generic port-authority-secrets --from-file=secrets.toml=./secrets.toml

kubectl apply -k deploy/kubernetes/
kubectl -n port-authority logs ds/port-authority
kubectl -n port-authority exec ds/port-authority -- port-authority status
```

Notes:

* Set the image in `daemonset.yaml` to the one your release workflow publishes.
* Commands run in the pod (`kubectl -n port-authority exec ds/port-authority -- port-authority doctor`) read
  the same config and secrets as the daemon (`PA_CONFIG`, `PA_SECRETS` in the DaemonSet).
* The Secret is optional and is mounted as a directory (`/etc/port-authority/secrets/secrets.toml`). Without
  it the daemon runs with no API keys.
* The ClusterRole only grants `get/list` on pods (to name the pod and workload in events) and on
  `PortAuthorityPolicy` resources.
* The ConfigMap starts in `monitor` mode. Switch to `enforce` after reviewing the events.
* Kubernetes network plugins also program nftables/iptables. port.authority uses its own table
  (`inet port_authority`) and only drops traffic; it never rewrites addresses, so it coexists with
  kube-proxy and most CNIs. Verify with your CNI before enforcing on production clusters.
* NFQUEUE payload inspection needs the `nfnetlink_queue` kernel module on the node.

## Per-workload policies (PortAuthorityPolicy)

`crd.yaml` adds the `PortAuthorityPolicy` resource (`kubectl get pap -A`). A policy selects pods in
its namespace and can:

* **exec**: deny executables by glob (`*/sh`, `*/curl`), or allow only a list. `action: kill` kills a
  violating process immediately (enforce mode); `alert` reports it. Container entrypoints are exempt.
  Needs `[runtime] enabled = true` (on in the shipped ConfigMap).
* **egress**: allow outbound destinations as `CIDR` or `CIDR:port`. Rules go into a separate
  nftables table (`inet port_authority_k8s`, forward hook); new connections elsewhere are counted
  and reported, and dropped with `action: block` in enforce mode. This works when pod traffic
  crosses the node's forward path (Calico, Flannel, kindnet, Weave, Cilium without eBPF
  host-routing). eBPF-only datapaths can bypass it: check with a test pod before relying on it.
* **memory**: `blockExecmem` / `blockInject` give the pods' processes pa-ebpf's kernel-level
  blocking (needs `[ebpf]` blocking, which is on by default once learning is over, and a kernel with the BPF LSM).

See `policy.example.yaml`. `port-authority k8s-policies` shows what each node enforces.

## Ingress logs

`/var/log` is mounted read-only, so the web-log sensor can read ingress controller logs straight from the node.
Uncomment the `[[sensors.weblog]]` block in `configmap.yaml` and adjust the glob to your controller's pod,
namespace and container names (`/var/log/containers/<pod>_<namespace>_<container>-<id>.log`). New controller
pods are followed as they start, and events name the pod. The controller must log the real client address
(for ingress-nginx: `use-forwarded-headers` / `real-ip` settings behind a load balancer).

Docker's own `json-file` logs live in `/var/lib/docker/containers`, which this DaemonSet does not mount.
