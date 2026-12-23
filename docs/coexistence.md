# Running next to other security tools

`port-authority doctor` lists the tools it finds on the host and what overlaps; the daemon logs the same at
start. Nothing here is required: all of these run alongside port.authority. The notes say where work is
done twice and where one tool can undo another.

| Tool | What happens together | Recommendation |
|---|---|---|
| **CrowdSec engine** | Both detect SSH/web brute force and scanners. | Turn on `[crowdsec]` to drop its decisions here (docs/crowdsec.md). |
| **crowdsec-firewall-bouncer** | Its tables (`ip crowdsec`, `ip6 crowdsec6`, priority -10) and port.authority's (`inet port_authority`, priority -10) both run. A drop in either wins. | Fine as is. With `[crowdsec]` on, it is redundant. **Its drops ignore port.authority's allow list**: put the same addresses in a CrowdSec allowlist. |
| **fail2ban** | Both ban SSH brute force: two bans, two alerts. fail2ban's bans ignore port.authority's allow list. | Keep one: disable the sshd jail, or remove `sshd` from `[sensors.authlog] services`. |
| **Suricata (IDS)** | No conflict. | `[suricata]` rule import is only useful where Suricata is not inspecting the traffic itself. |
| **Suricata (IPS, NFQUEUE)** | Two programs on one queue number means one receives the other's packets. | Handled: at start port.authority moves its queues to free numbers and says so (`port-authority status`). Set `firewall.queue_num` yourself to silence the warning. |
| **Falco** | No conflict; both read with eBPF. Falco may report port.authority loading BPF programs or writing `/etc/modprobe.d` (CVE shields). | Expected; add Falco exceptions for the `port-authority` and `pa-ebpf` processes if they are noisy. |
| **Tetragon / Shirudo** | Both can kill processes from eBPF; whichever matches first acts. | If both cover the same CVE, keep the narrower rule and set the other to count only (`[shields] count_only`). |
| **Wazuh / OSSEC** | Wazuh FIM (syscheck) and `[fim]` watch the same files. | Keep one, or `[fim] realtime = false`. To see port.authority alerts in Wazuh, use `packaging/wazuh/`. |
| **ClamAV** | `[malware]` uses clamd when present; scheduled `clamscan` runs read the same files again. | Schedule them apart, or let one do it. |
| **ufw / firewalld / Docker** | Separate tables; all run. A drop anywhere wins; an accept in one table does not override a drop in another. | Nothing to do. |

## Wazuh

`packaging/wazuh/` has a `<localfile>` block for the agent and rules (ids 100700-100711) for the manager.
port.authority writes JSON lines (`[[export]] type = "jsonl"`, the default path is
`/var/log/port-authority/events.jsonl`), and Wazuh's built-in JSON decoder reads them. Every exported line
carries `"product": "port.authority"`, which the rules match on. Blocks are level 10, would-blocks in monitor
mode level 7, host-level detections (eBPF, memory, runtime, FIM, malware) level 12.

These files are checked for well-formed XML and against the fields port.authority writes. They have **not**
been loaded into a running Wazuh manager; test them with `/var/ossec/bin/wazuh-logtest` first.

## What port.authority's allow list covers

Only port.authority's own drops: lists, bans, threat feeds, CrowdSec decisions, DoS limits and inspection.
Other tools' firewalls keep their own allow lists.
