#!/usr/bin/env python3
"""Write the synthetic seed dataset to JSON Lines files.

    python3 scripts/generate_seed_dataset.py --out-dir data/
    port-authority train --data data/train.jsonl --test data/test.jsonl --out model.json.gz

(``port-authority train --with-seed`` generates the same data in memory.)
"""
import argparse
import json
from pathlib import Path

from port_authority.engine.seed_data import build


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-dir", default="data")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    train, test = build(seed=args.seed)
    for name, rows in (("train.jsonl", train), ("test.jsonl", test)):
        with open(out / name, "w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")
        print(f"wrote {len(rows)} samples to {out / name}")


if __name__ == "__main__":
    main()
