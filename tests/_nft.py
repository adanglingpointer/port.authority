"""When can a test not use nft here (no root, no network namespace, or an nft that fails without a word)?"""


def cannot_use_nft(proc) -> bool:
    err = proc.stderr or ""
    # nft 0.9/1.0 in an unprivileged container exits 1 with nothing on stderr: nothing to check against
    return bool(proc.returncode) and (not err.strip() or "Operation not permitted" in err or "Permission denied" in err
                                      or "unshare" in err)
