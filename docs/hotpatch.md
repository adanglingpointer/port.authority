# Hot patches: change one method of a running program

When the vulnerable code is inside your application (a library such as Log4j, or your own code), a
firewall rule can only guess at the attack and a kernel shield cannot see it at all. A hot patch replaces
the body of the one vulnerable method, inside the running process, until you can deploy the real fix.

| Runtime | How | Needs |
|---|---|---|
| Java 8 and later (HotSpot, OpenJ9) | The JDK's own attach mechanism (what `jcmd` uses) loads port.authority's agent (`data/pa-hotpatch.jar`, 11 KB), which rewrites the method's bytecode with `retransformClasses`. | Attach not disabled (`-XX:+DisableAttachMechanism`). JDK 21+ prints a warning on dynamic agent loading; future JDKs may require `-XX:+EnableDynamicAgentLoading`. |
| Python 3.14 and later | `sys.remote_exec` (PEP 768) runs a small script inside the process that swaps the function's code object. | A Python of the **same minor version** on the host, named in `[hotpatch] python`, owned by root. Remote debugging not disabled (`-X disable_remote_debug`, `PYTHON_DISABLE_REMOTE_DEBUG`). |

A patch does one of two things to a method:

- `throw`: the method throws (`SecurityException` in Java, `PermissionError` in Python) with a message naming
  the patch, so the attempt shows in the application's own logs.
- `return_default`: the method returns `null` / `0` / `false` / nothing (`None` in Python) without running.

Nothing else in the program changes. Classes loaded later, and copies in other class loaders, are patched as
they load. Patches last as long as the process; port.authority looks for matching processes every
`interval` and patches new ones (a restarted JVM, a new pod). `remove` puts the original code back.

## Before you start: service permissions

The default systemd unit gives port.authority a reduced set of root capabilities, without the three hot
patches need (to act as the target program's user and to reach into its process). Add them once:

```
sudo ./scripts/install.sh --with-hotpatch
# or: copy packaging/systemd/port-authority.service.d/hotpatch.conf
#     (packages: /usr/share/port-authority/systemd-dropins/hotpatch.conf) to
#     /etc/systemd/system/port-authority.service.d/ , then systemctl daemon-reload && systemctl restart port-authority
```

Without it, `port-authority hotpatch` says which capabilities are missing and patches nothing. In Kubernetes,
add `SYS_PTRACE`, `SETUID` and `SETGID` to the DaemonSet's capabilities (not set up in `deploy/kubernetes`).

## Presets

| Preset | CVEs | What it does | What it can break |
|---|---|---|---|
| `log4shell` | CVE-2021-44228, CVE-2021-45046 | Log4j 2 `JndiLookup.lookup` returns nothing, so `${jndi:...}` never contacts a server | `${jndi:...}` in your own logging config (rare) |
| `text4shell` | CVE-2022-42889 | Commons Text `script:`, `dns:` and `url:` lookups throw | deliberate use of those lookups in `StringSubstitutor` |

## Configuration

```toml
[hotpatch]
enabled = true
interval = "60s"
python = "/usr/bin/python3.14"      # only for Python targets

[[hotpatch.patches]]
id = "log4shell"
preset = "log4shell"
processes = "elasticsearch|tomcat"  # regex on the command line; empty = every JVM
mode = "check"                      # first: report where the method exists, change nothing

[[hotpatch.patches]]
id = "lookup-rce"
runtime = "jvm"
java_class = "com.example.template.Lookup"
method = "resolve"
descriptor = "(Ljava/lang/String;)Ljava/lang/String;"   # javap -s -cp app.jar com.example.template.Lookup
action = "return_default"

[[hotpatch.patches]]
id = "render"
runtime = "python"
target = "myapp.views:render_template"                   # or module:Class.method
action = "throw"
```

```
port-authority hotpatch                 status per process
sudo port-authority hotpatch run        patch matching processes now
sudo port-authority hotpatch remove ID  take it out now (comes back next pass unless deleted from config.toml)
```

Every applied patch raises an alert (kind `hotpatch`) and an audit record. Start with `mode = "check"`.

## Drafts: let the LLM read the advisory

For a new library CVE there is no preset. `draft` gives the advisory to your LLM (`[llm]`, purpose `patch`,
within its budget) and asks for one method to patch, with its reasons and what it would break:

```
sudo port-authority hotpatch draft --url https://example.org/advisories/CVE-2026-990001
sudo port-authority hotpatch draft --file advisory.txt          # or pipe the text in
port-authority hotpatch proposals                                # the draft and where the method exists
sudo port-authority hotpatch observe ai-cve-2026-990001          # count its calls; changes nothing else
sudo port-authority hotpatch approve ai-cve-2026-990001          # or: reject
```

1. The advisory is treated as untrusted text (fenced, with instructions inside it ignored). The reply must
   name a real class, method and JVM descriptor (or a Python `module:function`) and an allowed action, or it
   is refused. Constructors, static initialisers and malformed descriptors are refused.
2. The draft runs in **check** mode only: on every matching process port.authority reports whether that
   method exists, and changes nothing.
3. An admin approves it. Approval is refused while no running process has the method (`--force` overrides,
   for a service that is not running yet). Then it is applied like any other patch, and listed with its
   reasons. `reject` takes it out of every process.

A wrong but existing method can break the application, and the LLM does not see your processes, only the
advisory. So before you approve, find out whether the program uses the method:

```
sudo port-authority hotpatch observe ai-cve-2026-990001
port-authority hotpatch proposals      # "watch: counting calls since 2h ago; 0 call(s) seen ..."
```

`observe` puts a call counter in front of the method in every matching process and changes nothing else: the
method runs as before, with the same result. (JVM: eight bytes of bytecode before the method's own, calling a
counter class that only sits where the observed class can certainly reach it; where it cannot, the class is
left alone and reported. Python: the function's code is swapped for a stub that counts and calls the
original.) `mode = "observe"` does the same for a patch in `config.toml`. Rejecting or approving takes the
counter out again.

How good a draft is depends on the model. Two real advisories (CVE-2021-44228 and CVE-2022-42889, read from
OSV) were given to a 3B-parameter local model: both drafts were well-formed, confident (0.9 and 0.8), and
wrong. They named a class that does not exist (`org.apache.log4j.core.JndiLookup`; the real one is
`org.apache.logging.log4j.core.lookup.JndiLookup`, which the `log4shell` preset uses) and a method that was
made up. Such a draft changes nothing: no process has the class, so there is nothing to check, watch or
patch, and after three days of that autonomy sets it aside ("fits nothing on this host"). A draft that names
a method that exists but is in use is the dangerous kind, and `observe` is what catches it. No draft from a
large hosted model was produced or checked for this project.

Below autonomy level `full`, nothing approves a draft but you. At `full`, autonomy handles drafts it made
itself this way: watch first, apply only in processes that never called the method, roll back if a patched
program dies ([autonomy.md](autonomy.md#patches-of-its-own)). A draft you asked for stays yours to decide.

## How it stays safe

- **Only what you approve, or what was watched.** Patches come from `config.toml`, the vetted presets, LLM
  drafts an admin approved, or (autonomy level `full` only) drafts whose method the running programs were
  watched never calling.
- **Nothing from the target is executed.** The attach helper is the host's own Python; for Python targets the
  host interpreter must be root-owned and not writable by others. A container's `java` or `python` binary is
  never run.
- **No file tricks.** The agent jar and the small spec/status files are written into the target's `/tmp`
  through a directory handle with `O_EXCL|O_NOFOLLOW`, so a container cannot redirect them onto the host. The
  JVM's attach socket must be a socket owned by the JVM's user.
- **The JVM's rules.** The attach helper drops to the JVM's user, as HotSpot requires. It only sends `SIGQUIT`
  (which starts the attach listener) when the JVM handles that signal: a JVM started with `-Xrs` would
  otherwise exit.
- **All or nothing per class.** If rewriting fails for any copy of the class, the patch is rolled back.

## Limits

- Constructors and static initialisers cannot be patched; abstract and native methods have no body to replace.
- A patch changes behaviour, not just detection: callers that cannot handle `null` or an exception will fail
  at that point. That is usually the point, but check with `mode = "check"` and in staging first.
- Python: functions that are closures (use variables of an enclosing function) cannot be patched; generator
  functions return `None` instead of a generator.
- The agent jar stays in the target's `/tmp` (`.pa-hotpatch-<hash>.jar`) while the JVM may still load classes
  from it.
- Hits of an applied patch are visible in the application's logs (`throw`) and in port.authority's network
  detections, not as a counter inside the process. (`observe` counts calls of the unpatched method.)
- `observe`: at most 256 observed methods per JVM; methods with unusual attributes in their bytecode and
  very large methods are refused rather than rewritten; classes in named modules (the JDK's own) cannot be
  observed; Python generator functions and closures cannot be observed. A refusal changes nothing.
- A switch from `apply` back to `check` in `config.toml` now takes the patch out of the processes that had it.

## What was tested

- `observe`, offline in a real JVM with bytecode verification, for class files of Java 8, 11, 17 and 21: 14
  method shapes (loops, branches, exception handlers, `synchronized`, wide locals, stack map frames at and
  after the start) keep their results and count exactly.
- `observe` and the whole autonomous path against a live JVM owned by another user
  (`tests/live/hotpatch_jvm_live.sh`): a method called ten times a second is counted and keeps answering
  correctly; a draft for it is held and never applied; a draft for a method nothing calls is applied after the
  watch, throws, and is restored by undo; the program runs throughout. Only the clock was moved by hand.
- Python `observe` in-process only (functions, methods, async functions; generators and closures refused). It
  was not run against another live Python process.
- The class rewriter, offline, with bytecode verification: every return type, `throw`, two patches on one
  class, other methods unchanged (`tests/java/ClassPatcherTest.java`).
- A live JVM (OpenJDK 21) owned by another user: check, apply, two patches on one class, remove (original
  restored), and a missing method refused.
- The preset's method signature against the real Log4j 2.14.1 class file (`javap`). A live run against a
  Log4j application was not done.
- The Python patch script in-process (functions, methods, async functions, closures refused, remove). A live
  `sys.remote_exec` into another Python process was not done.
- Drafting with a stand-in LLM: check-only until approval, refusal of malformed or unsafe drafts, approve,
  reject and removal. Not tried with a real LLM on a real advisory.
- Not tested: OpenJ9, Java 8 runtimes, JVMs inside containers, Python on Kubernetes.
