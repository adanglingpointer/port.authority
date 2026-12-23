# Staying up when things are broken

An intrusion-prevention service that does not start protects nothing. This page lists what
port.authority does when its own files or inputs are damaged, and how that was tested.

## State files

Everything under `state_dir` (`/var/lib/port-authority`) is written in one step: the new content goes
to a temporary file of its own, is flushed to disk, and then replaces the old file. A crash or a
power cut leaves either the old version or the new one. Two parts of the daemon saving the same
file at the same moment both succeed.

At start, and whenever a file is read:

| File is ... | What happens |
|---|---|
| missing | defaults, silently (a new installation looks like this) |
| empty, cut short, not JSON, or the wrong shape | it is renamed to `<name>.damaged`, a warning is logged, and the daemon starts without it |
| damaged, and it is one of the files with a backup | the previous version (`<name>.bak`) is used instead |

Files that keep a previous version, because losing them costs the most: `lists.json` (your allow, deny
and ban lists), `runtime.json` (the mode you chose), `virtual_patches.json`, `autonomy.json`,
`suppressions.json`, `llm_usage.json` (so a spending cap does not start again from zero),
`deception.json` (the decoy tokens the detectors look for) and the hub's files.

`port-authority status` shows a line for every file this happened to since the daemon started:

```
  !! STATE    allow/deny/ban lists: the saved file was damaged, used the previous version (kept as /var/lib/port-authority/lists.json.damaged)
```

`port-authority doctor` lists the `*.damaged` files that are still there. Look at them, then delete them.

Also covered:

- **Event database** (`events.db`): if SQLite cannot open it, it is renamed to `events.db.damaged`
  (with its `-wal`/`-shm` files) and a new one is started. The same happens **while running**: when a
  query hits damage, or when the daily structure check (`general.db_check_interval`, SQLite's
  `quick_check` on a separate read-only connection) finds some. The new file continues at the next
  event id, and what can still be read from the old one (events with their labels, the audit trail,
  incidents) is copied across in the background; `status` says how much. If this happens more than
  three times in an hour the disk itself is failing: events are then kept in memory only, with an alert,
  until a restart. `port-authority doctor --check-db` runs the check on demand.
- **Retrained model** (`model.json.gz`): if it cannot be loaded, the model it replaced is used, else
  the bundled one.
- **Sample file** (`feedback.jsonl`): half a line left by a crash is skipped, and the next sample
  starts on a new line.

## Looking at and restoring set-aside files

```
sudo port-authority doctor --repair                       what was set aside, what is readable (changes nothing)
sudo port-authority doctor --repair --restore lists.json  put the previous version (.bak) back
sudo port-authority doctor --repair --restore runtime.json --from damaged
sudo port-authority doctor --repair --clean               delete the set-aside and replaced files
```

Restoring needs the daemon stopped (it would write its own version at the next save). A file that
cannot be read is never put in place, and the file a restore replaces is kept as
`<name>.replaced-<time>`, so a restore can be undone. `events.db.damaged` is checked with SQLite's own
structure check before it is offered.

## A full or read-only disk

Nothing stops. Tested on a real filesystem filled to the last byte (`tests/live/fulldisk_live.py`):

- **Detection and blocking continue.** Bans, mode changes and list changes take effect in the running
  daemon as before.
- **State that could not be saved is remembered**, newest version per file, and written as soon as the
  disk allows it (tried every 15 seconds). `status` lists it (`!! DISK not saved (No space left on
  device): allow/deny/ban lists, ...`), a command whose change is not on disk says so in a warning, and
  one alert per hour is sent (kind `storage`). A restart before the save succeeds loses those changes.
- **Events, labels, audit lines and incidents that cannot be written wait in memory** (up to 10,000
  writes, in order; beyond that the oldest go and are counted as lost) and are stored when the database
  takes writes again, with the ids they were given at the time. `status` shows how many wait. They are
  published at once either way, so alerts, exports to other machines and the LLM reviewer see them.
  `events` does not show them until they are stored, and a restart while the disk is still full loses them.
- **Secrets are different:** `secret set` / `llm set-key` fail with the system's own message, because a
  key that is not on disk is not stored at all.
- The export file may hold one cut-off line from the moment the disk filled; the next record starts on
  a new line.
- Before it gets that far, an alert is sent when less than `general.min_free_mb` (100 MB) is free.

The main loop's periodic jobs are isolated from each other: one that fails is logged and tried again
at its next turn. Before this, the first failed save of `lists.json` on a full disk ended the main loop
and with it the daemon.

## Tables an attacker can fill

An attacker chooses how many source addresses there are (IPv6, spoofed UDP, a botnet), so everything
kept per source has a ceiling:

- **Clock changes.** Ban expiry uses the wall clock. If the clock is set back, the periodic jobs keep
  running, and bans last longer by the amount it was set back; if it jumps forward (a machine without a
  battery clock, started before time sync), bans made before the jump end early. Kernel timeouts on set
  elements are not affected.
- **Bans**: `firewall.max_bans` (100,000). When full, the twentieth of the bans closest to expiring is
  dropped at once to make room, the kernel sets are rewritten once, and an alert says that per-address
  bans will not end an attack of that size. The kernel's ban sets have a size limit of twice that number.
  An IPv6 ban covers the source's /64, so one customer rotating addresses is one entry
  (docs/threat-model.md). Above 5,000 bans `lists.json` is written once a minute
  instead of every five seconds.
- Offence history, the per-source limit on stored events, LLM per-source limits, scenario counters,
  recent attacks for incident linking: all bounded and pruned by time.

With 480,000 events from as many addresses in enforce mode, memory levelled off between 140 and 155 MB
on the build machine (ban ceiling set to 20,000 for the run). Before, the per-source event table alone
grew by one entry per address for ever, and its clean-up scanned the whole table on every event: a run
with 150,000 addresses took 340 seconds, and takes 51 now.

## Text chosen by attackers

Request lines, user agents, process names and TLS server names are shown to people. Where they leave
the program they are made harmless:

- **Terminal**: the command line tool writes control characters out (`\x1b` instead of an escape), so
  an escape sequence in a request path cannot clear the screen or rewrite what is shown. `--json`
  output escapes them by itself.
- **Daemon log**: every message stays on one line, so text in an event cannot forge a log line.
- **Alerts**: no control characters; no line break in a title (it becomes a mail subject and an HTTP
  header: a process named with a line break used to make the mail fail with an error nobody caught,
  which ended the only thread that sends alerts). Slack text is escaped so `<!channel>` and links are
  shown, not acted on; Discord mentions are switched off.
- **Dashboard**: text is inserted as text, never as HTML.

What is not covered: a file that is valid but wrong (for example an allow list someone edited by
hand to contain the wrong network), and damage that happens while the daemon runs to a file it has
already read (it is rewritten from memory at the next save).

## Secrets file

If `secrets.toml` is not valid TOML, `status` and `doctor` say so (`!! SECRETS ...`), commands that
would write to it refuse rather than overwrite what may still be in there, and features that need a
key run without one. One case is stricter on purpose: the proxy hook's shared key. "No key set" means
the hook is open to the local web server; "the file cannot be read" is not treated as "no key", and
the hook refuses every request until the file is fixed.

In containers, mounting a file that does not exist creates an empty directory in its place. A
directory where `secrets.toml` should be is treated as "no secrets" and reported by `doctor`.

## config.toml

Every value is checked for its kind before it is used. `enabled = "false"` (quoted, so it is text)
is refused: text counts as true in Python, and without the check a quoted "false" would have switched
the feature on. The same goes for a single name where a list is expected, a number in quotes, a
decimal where a whole number is expected, and `inf`/`nan`. The message names the setting:

```
[llm] enabled must be true or false (without quotes), got 'false'
```

A config with a mistake stops the start (or the reload, which keeps the running configuration):
that is deliberate, because guessing what was meant is worse.

## HTTP listeners

The dashboard, metrics endpoint, fleet listener, hub and proxy hook share one server class with:

- a timeout on every connection (20 seconds; 75 for the proxy hook, whose connections are kept
  open by the web server), so a client that connects and says nothing is dropped;
- a limit on connections handled at once, in total and per client address; extra ones are closed
  (the control socket has the same kind of limit per user, with room reserved for root, so idle
  connections from a member of the viewer group cannot keep an admin's `panic` out);
  each read-only account may also use only `general.viewer_seconds_per_minute` (20) seconds of command
  time per minute and run `general.viewer_parallel` (4) commands at once, and is told "busy" beyond that;
- the TLS handshake done in the connection's own thread. Before, one client that connected to the
  TLS port and never started the handshake stopped the listener for everybody;
- `Content-Length` accepted only as a plain number within the limit of that endpoint.

## How this was tested

Unit tests (`tests/test_robustness.py`, `tests/test_state_roundtrip.py`, `tests/test_config.py`) cover
each behaviour above. In addition, on the build machine:

- 8 threads sending random commands with random arguments to one daemon for 25 seconds per run
  while events and config reloads ran in parallel: about 30,000 commands and 40,000 events per run;
- the daemon started with one state file damaged at a time: 23 files, 6 to 10 kinds of damage each,
  with no backup present (the worst case);
- 22,000 configs with one wrong value each (wrong type, extreme number, wrong nesting);
- 2,800 malformed and 4,800 well-formed HTTP requests against the dashboard, metrics endpoint, hub
  and proxy hook (the fleet listener was not included).

- a filesystem filled to the last byte under the state directory, event database, export file and
  secrets file, then freed again (`tests/live/fulldisk_live.py`);
- 150,000 to 480,000 events from as many source addresses, watching memory and table sizes;
- 3,000 requests to the fleet listener, half of them correctly signed with malformed content, and
  malformed lines on the control socket.

Each of these found bugs that are now fixed (see the changelog); the last run of each was clean.
They are not part of the test suite, and they are not proof of absence: a fuzzer finds what its
generator can produce. Not exercised at all: a disk that fills up or fails while the daemon runs,
and damage to a file between two reads.
