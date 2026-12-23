"""Inline ML model (tier 2): hashed character n-gram logistic regression.

Small, dependency-free and fast enough to run inline on the first packets of a connection
(~1-3 ms for 1 KB of text in CPython). It is meant to *generalize* beyond exact signatures:
obfuscated variants of known attack families tend to share character n-grams even when
no regex matches.

The bundled model (``models/payload_model.json.gz``) is a seed baseline trained on a
synthetic dataset (``scripts/generate_seed_dataset.py``). Retrain it on your own traffic with
``port-authority train`` for best results.

Model file format (JSON, optionally gzipped)::

    {"format": "pa-hashed-lr/1", "dim": 65536, "ngram_min": 2, "ngram_max": 4,
     "bias": -1.2, "weights": {"123": 0.53, ...}, "metrics": {...}}
"""
from __future__ import annotations

import gzip
import json
import math
import zlib
from importlib import resources
from typing import Dict, Optional

FORMAT = "pa-hashed-lr/1"
BUNDLED_MODEL = "payload_model.json.gz"


def featurize(text: str, dim: int, nmin: int, nmax: int, max_chars: int) -> Dict[int, float]:
    """Sublinear-TF, L2-normalized hashed char n-grams. ``text`` must already be normalized."""
    text = text[:max_chars]
    padded = f"\x02{text}\x03"
    counts: Dict[int, int] = {}
    length = len(padded)
    crc = zlib.crc32
    for n in range(nmin, nmax + 1):
        prefix = f"{n}:".encode()
        for i in range(length - n + 1):
            h = crc(prefix + padded[i : i + n].encode("utf-8", "surrogatepass")) % dim
            counts[h] = counts.get(h, 0) + 1
    if not counts:
        return {}
    feats = {k: 1.0 + math.log(v) for k, v in counts.items()}
    norm = math.sqrt(sum(v * v for v in feats.values()))
    return {k: v / norm for k, v in feats.items()}


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


class PayloadModel:
    def __init__(
        self,
        weights: Dict[int, float],
        bias: float,
        dim: int = 65536,
        ngram_min: int = 2,
        ngram_max: int = 4,
        max_chars: int = 1024,
        metrics: Optional[dict] = None,
        description: str = "",
    ) -> None:
        self.weights = weights
        self.bias = bias
        self.dim = dim
        self.ngram_min = ngram_min
        self.ngram_max = ngram_max
        self.max_chars = max_chars
        self.metrics = metrics or {}
        self.description = description

    # ------------------------------------------------------------------ io
    @classmethod
    def from_dict(cls, data: dict) -> PayloadModel:
        if data.get("format") != FORMAT:
            raise ValueError(f"unsupported model format {data.get('format')!r}")
        return cls(
            weights={int(k): float(v) for k, v in data["weights"].items()},
            bias=float(data["bias"]),
            dim=int(data["dim"]),
            ngram_min=int(data["ngram_min"]),
            ngram_max=int(data["ngram_max"]),
            max_chars=int(data.get("max_chars", 1024)),
            metrics=data.get("metrics", {}),
            description=data.get("description", ""),
        )

    def to_dict(self, precision: int = 4, prune_below: float = 1e-3) -> dict:
        return {
            "format": FORMAT,
            "dim": self.dim,
            "ngram_min": self.ngram_min,
            "ngram_max": self.ngram_max,
            "max_chars": self.max_chars,
            "bias": round(self.bias, precision),
            "weights": {
                str(k): round(v, precision) for k, v in sorted(self.weights.items()) if abs(v) >= prune_below
            },
            "metrics": self.metrics,
            "description": self.description,
        }

    @classmethod
    def load(cls, path: Optional[str] = None) -> PayloadModel:
        if path:
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rt", encoding="utf-8") as fh:
                return cls.from_dict(json.load(fh))
        data = resources.files("port_authority.models").joinpath(BUNDLED_MODEL).read_bytes()
        return cls.from_dict(json.loads(gzip.decompress(data).decode("utf-8")))

    def save(self, path: str) -> None:
        from ..fsutil import atomic_write
        payload = json.dumps(self.to_dict(), separators=(",", ":")).encode("utf-8")
        # In one step: a model file cut short by a crash would otherwise be loaded at the next start.
        atomic_write(path, gzip.compress(payload) if path.endswith(".gz") else payload, mode=0o644)

    # ------------------------------------------------------------------ inference
    def features(self, normalized_text: str) -> Dict[int, float]:
        return featurize(normalized_text, self.dim, self.ngram_min, self.ngram_max, self.max_chars)

    def predict_proba(self, normalized_text: str) -> float:
        if not normalized_text:
            return 0.0
        w = self.weights
        z = self.bias + sum(w.get(k, 0.0) * v for k, v in self.features(normalized_text).items())
        return _sigmoid(z)
