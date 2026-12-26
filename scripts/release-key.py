#!/usr/bin/env python3
"""Release signing for port.authority's automatic installs (docs/updates.md).

  python3 scripts/release-key.py generate PUBFILE     # new key: public key -> PUBFILE, secret -> stdout (keep it secret)
  RELEASE_SIGNING_KEY=... python3 scripts/release-key.py sign dist/SHA256SUMS      # -> dist/SHA256SUMS.sig
  python3 scripts/release-key.py verify dist/SHA256SUMS [PUBFILE]

The release workflow signs SHA256SUMS with the RELEASE_SIGNING_KEY repository secret. Installed hosts accept a
release only when that signature matches a key in src/port_authority/data/release-keys.pub. To rotate: add the new
public key to that file, ship a release signed with the old key, then switch the secret and remove the old key.
Signatures use the signify format (Ed25519, "untrusted comment:" line + base64).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from port_authority import ed25519  # noqa: E402
from port_authority.selfupdate import KEYS_FILE, format_signify, load_release_keys, parse_signify, verify_signed  # noqa: E402


def main(argv: list) -> int:
    if len(argv) >= 2 and argv[0] == "generate":
        seed, key_id = os.urandom(32), os.urandom(8)
        pub = ed25519.public_key(seed)
        Path(argv[1]).write_text(format_signify("port.authority release key", key_id, pub))
        sys.stdout.write(format_signify("port.authority release SECRET key", key_id, seed))
        print(f"public key written to {argv[1]}", file=sys.stderr)
        return 0
    if len(argv) == 2 and argv[0] == "sign":
        secret = os.environ.get("RELEASE_SIGNING_KEY", "")
        if not secret.strip():
            print("error: RELEASE_SIGNING_KEY is not set", file=sys.stderr)
            return 2
        key_id, seed = parse_signify(secret, 32)
        data = Path(argv[1]).read_bytes()
        sig = ed25519.sign(seed, data)
        keys = load_release_keys()
        if keys and keys.get(key_id) != ed25519.public_key(seed):
            print("error: this key is not in src/port_authority/data/release-keys.pub; installed hosts would refuse "
                  "the release", file=sys.stderr)
            return 1
        Path(argv[1] + ".sig").write_text(format_signify(f"signature of {Path(argv[1]).name}", key_id, sig))
        print(f"signed {argv[1]} -> {argv[1]}.sig", file=sys.stderr)
        return 0
    if len(argv) in (2, 3) and argv[0] == "verify":
        keys = load_release_keys(Path(argv[2]) if len(argv) == 3 else KEYS_FILE)
        ok = verify_signed(Path(argv[1]).read_bytes(), Path(argv[1] + ".sig").read_text(), keys)
        print("good signature" if ok else "BAD signature", file=sys.stderr)
        return 0 if ok else 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
