"""page-cache-integrity: setuid programs and account files that read differently from what was recorded."""
import hashlib
import os

from port_authority import attack
from port_authority.pagecache import PageCacheGuard, drop_cache
from port_authority.sensors.runtime import ProcInfo


def _real(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def setup(tmp_path, mode="block", fim=None):
    root = tmp_path / "root"
    (root / "usr" / "bin").mkdir(parents=True)
    (root / "etc").mkdir()
    su = root / "usr" / "bin" / "su"
    su.write_bytes(b"\x7fELF" + b"A" * 8000)
    su.chmod(0o4755)
    (root / "usr" / "bin" / "ls").write_bytes(b"\x7fELF ls")
    (root / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n")
    poisoned = {}      # path -> fake content hash: what the page cache serves now
    dropped, killed, reports = [], [], []

    def hasher(p):
        return poisoned.get(p) or _real(p)

    def dropper(p):
        dropped.append(p)
        poisoned.pop(p, None)  # the kernel reads the file from disk again
        return True

    def killer(pid):
        killed.append(pid)
        return [pid, pid + 1]
    mode_box = [mode]
    g = PageCacheGuard(lambda: mode_box[0], lambda: 60, lambda *a: reports.append(a), fim_baseline=fim,
                       clock=lambda: 1000.0, root=str(root), hasher=hasher, dropper=dropper, killer=killer)
    g.t = {"root": root, "su": su, "poisoned": poisoned, "dropped": dropped, "killed": killed, "reports": reports,
           "mode": mode_box}
    return g


def su_exec(pid=4242):
    return ProcInfo(pid=pid, ppid=100, uid=33, comm="su", exe="/usr/bin/su", cmdline="su")


def test_poisoned_setuid_program_is_restored_and_killed_as_it_starts(tmp_path):
    g = setup(tmp_path)
    t = g.t
    assert g.scan() == 0 and "/usr/bin/su" in g.known and "/etc/passwd" in g.known  # recorded, nothing reported
    t["poisoned"][str(t["su"])] = "f" * 64                                           # Dirty Wrap: cache only
    g.on_exec(su_exec())
    assert t["dropped"] == [str(t["su"])] and t["killed"] == [4242]
    (score, reasons, excerpt, process), = t["reports"]
    assert score == 95 and process == "su" and excerpt == "page-cache-integrity /usr/bin/su"
    assert reasons[0].startswith("privilege escalation: page-cache tampering: /usr/bin/su reads differently")
    assert "BLOCKED: the poisoned copy was dropped and the file now reads as on disk again" in reasons[1]
    assert "pids 4242, 4243" in reasons[2]
    assert "T1068" in attack.tag("shield", reasons)
    assert g.stats["tampered"] == 1 and g.stats["restored"] == 1 and g.stats["killed"] == 1
    g.on_exec(su_exec(4300))                                                         # clean again: nothing
    assert len(t["reports"]) == 1


def test_poisoned_passwd_is_found_when_any_setuid_program_starts(tmp_path):
    g = setup(tmp_path)
    t = g.t
    g.scan()
    t["poisoned"][str(t["root"] / "etc" / "passwd")] = "e" * 64                      # Dirty Pipe's classic target
    g.on_exec(su_exec())
    assert t["killed"] == [4242] and "/etc/passwd reads differently" in t["reports"][0][1][0]
    assert "was started while it was poisoned" in t["reports"][0][1][0]


def test_count_mode_reports_without_touching_anything(tmp_path):
    g = setup(tmp_path, mode="count")
    t = g.t
    g.scan()
    t["poisoned"][str(t["su"])] = "f" * 64
    g.on_exec(su_exec())
    assert t["dropped"] == [] and t["killed"] == []
    assert "seen, not changed (count mode)" in t["reports"][0][1][1]
    t["mode"][0] = "off"
    g.on_exec(su_exec())
    assert len(t["reports"]) == 1


def test_real_changes_on_disk_and_ordinary_programs_are_not_judged(tmp_path):
    g = setup(tmp_path)
    t = g.t
    g.scan()
    t["su"].write_bytes(b"\x7fELF" + b"B" * 9000)   # a package upgrade: size and timestamps change
    t["su"].chmod(0o4755)
    g.on_exec(su_exec())
    assert t["reports"] == [] and g.known["/usr/bin/su"][0] == _real(t["su"])  # recorded anew
    ls = ProcInfo(pid=5, ppid=1, uid=0, comm="ls", exe="/usr/bin/ls")
    t["poisoned"][str(t["root"] / "usr" / "bin" / "ls")] = "0" * 64
    g.on_exec(ls)                                    # not setuid: not hashed at exec
    assert t["reports"] == []


def test_restore_that_does_not_help_means_the_file_itself_was_rewritten(tmp_path):
    g = setup(tmp_path)
    t = g.t
    g.scan()
    t["poisoned"][str(t["su"])] = "f" * 64
    g.drop = lambda p: True                          # dropping changes nothing: the content is on disk
    g.scan()
    assert "content still differs after dropping the cache" in t["reports"][0][1][1]
    assert g.stats["restored"] == 0


def test_fim_baseline_is_the_older_reference(tmp_path):
    fim = {}
    g = setup(tmp_path, fim=lambda: fim)
    t = g.t
    st = os.stat(t["su"])
    # FIM recorded su before this daemon started; the page cache was poisoned in between
    fim["/usr/bin/su"] = ["a" * 64, st.st_size, st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, st.st_ctime_ns,
                          st.st_ino]
    g.on_exec(su_exec())
    assert t["killed"] == [4242] and "/usr/bin/su reads differently" in t["reports"][0][1][0]


def test_hash_budget_limits_exec_storms(tmp_path):
    g = setup(tmp_path)
    g.scan()
    for i in range(500):
        g.check("/usr/bin/su")
    assert g.stats["skipped_budget"] > 0 and g.stats["checks"] <= 201


def test_drop_cache_on_a_real_file(tmp_path):
    f = tmp_path / "x"
    f.write_bytes(b"data" * 1000)
    assert drop_cache(str(f)) is True and f.read_bytes() == b"data" * 1000
    assert drop_cache(str(tmp_path / "missing")) is False
