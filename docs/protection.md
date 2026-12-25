# Protection: On, Monitor, Monitor then On, Off

Most people need one setting. The setup wizard asks for it first, the dashboard has it at the top, and
the command line has `sudo port-authority protection <setting>`.

| Setting | What it does |
|---|---|
| **Monitor then On** (default) | Watches and learns for 24 hours (`[general] monitor_first`), then turns itself **On** and sends an alert with the command that undoes it. If you marked any of the would-be blocks from those 24 hours as false positives, it stays in Monitor and tells you, until you turn it On yourself. |
| **On** | Blocks what is over the thresholds (enforce mode): drops and bans, runtime blocking of suspicious processes, kernel-level blocking where the BPF LSM is present (each after its own learning period), and the AI helpers at `assisted` autonomy: short bans that a signature or the model confirms, and rules of its own, shadow-tested first. |
| **Monitor** | Blocks nothing. Watches, learns and reports: alerts, the daily digest, `port-authority readiness`. Your own deny list still applies. |
| **Off** | Removes its firewall rules and sends no alerts. Events are still recorded on this host, so `port-authority events` shows what it saw. |

```sh
port-authority protection                 # show the setting, and when Monitor then On switches
sudo port-authority protection on         # or monitor | auto (Monitor then On) | off
sudo port-authority protection default    # back to what config.toml says
```

A setting chosen with the command (or the dashboard) is kept in the daemon's runtime state and wins over
`config.toml` until `protection default`. Choosing a setting starts its clock again: Monitor then On counts
its 24 hours from that moment.

The switch to On happens by the clock, never because of traffic, so an attacker cannot trigger it.

## For the advanced

- `[general] mode` (monitor, selective, enforce) and `[autonomy] level` still exist, with every detail
  in [modes.md](modes.md) and [autonomy.md](autonomy.md). Set `protection = "custom"` to use them exactly
  as written. A `config.toml` that sets `mode` without `protection` is treated as custom, so an existing
  setup does not change on upgrade.
- `sudo port-authority mode selective` (or any mode) overrides the protection setting until
  `port-authority mode default`. Monitor then On does not switch while such an override is in place.
- While On, an `[autonomy] level` other than the default `manual` is kept as you set it.
- Each detection's own switches (`[runtime] action`, `[sensors.ebpf] block`, the shields and so on) still
  apply: protection decides the mode, not which detections run.

## The setup scan

When setup runs (or, without setup, when the daemon first starts), port.authority records what is on this
machine: the running programs and who started them, the listening ports and the program behind each, the
enabled services, the cron jobs, the installed packages and the accounts that can log in. That is the
baseline, kept in `/var/lib/port-authority/inventory.json`.

Once a day (`[general] inventory_interval`) it looks again and alerts (`inventory`) on what is new since:
a listening port, an enabled service, a cron job, a login account, or a program running as root that no
package installed. Each new item is reported once and then counts as known. Nothing leaves the machine.

```sh
port-authority inventory                  # the baseline and what was new at the last check
sudo port-authority inventory check       # look now
sudo port-authority inventory accept      # this is all expected: take the current state as the baseline
port-authority inventory scan             # what is here right now (read only, no daemon needed)
```
