"""Train the inline payload model with plain SGD logistic regression (no third-party deps).

Input: JSON Lines, one object per line: ``{"text": "...", "label": 0 or 1}``
(1 = malicious). Text is normalized exactly as it is at inference time.
"""
from __future__ import annotations

import json
import logging
import random
import time
from typing import Dict, Iterable, List, Optional, Tuple

from .model import PayloadModel, _sigmoid, featurize
from .normalize import normalize

log = logging.getLogger(__name__)

Sample = Tuple[str, int]


def load_jsonl(path: str) -> List[Sample]:
    samples: List[Sample] = []
    skipped = 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                obj = None
            if not isinstance(obj, dict) or "text" not in obj or "label" not in obj:
                skipped += 1  # half a line left by a crash while appending, or not a sample at all
                continue
            if obj.get("pending"):
                continue  # an LLM "benign" label nobody has approved yet
            try:
                label = int(obj["label"])
            except (TypeError, ValueError):
                raise ValueError(f"{path}:{lineno}: label must be 0 or 1") from None
            if label not in (0, 1):
                raise ValueError(f"{path}:{lineno}: label must be 0 or 1")
            samples.append((str(obj["text"]), label))
    if skipped:
        log.warning("%s: skipped %d unreadable line(s)", path, skipped)
    return samples


def train(
    samples: Iterable[Sample],
    *,
    dim: int = 65536,
    ngram_min: int = 2,
    ngram_max: int = 4,
    max_chars: int = 1024,
    epochs: int = 8,
    lr: float = 0.5,
    l2: float = 1e-6,
    seed: int = 1337,
    balanced: bool = True,
    description: str = "",
) -> PayloadModel:
    data = [(featurize(normalize(t), dim, ngram_min, ngram_max, max_chars), y) for t, y in samples]
    if not data:
        raise ValueError("no training samples")
    positives = sum(y for _, y in data)
    negatives = len(data) - positives
    if not positives or not negatives:
        raise ValueError("training data needs both benign (0) and malicious (1) samples")
    # 'balanced' class weights so a benign-heavy dataset does not drown out the attacks
    class_weight = {0: len(data) / (2 * negatives), 1: len(data) / (2 * positives)} if balanced else {0: 1.0, 1: 1.0}
    rng = random.Random(seed)  # noqa: S311 - shuffling, not crypto
    weights: Dict[int, float] = {}
    bias = 0.0
    step = 0
    for _epoch in range(epochs):
        rng.shuffle(data)
        for feats, y in data:
            step += 1
            eta = lr / (1.0 + 1e-4 * step)
            z = bias + sum(weights.get(k, 0.0) * v for k, v in feats.items())
            g = (_sigmoid(z) - y) * class_weight[y]
            bias -= eta * g
            for k, v in feats.items():
                w = weights.get(k, 0.0)
                weights[k] = w - eta * (g * v + l2 * w)
    return PayloadModel(
        weights=weights, bias=bias, dim=dim, ngram_min=ngram_min, ngram_max=ngram_max,
        max_chars=max_chars, description=description or f"trained {time.strftime('%Y-%m-%d')}",
    )


def evaluate(model: PayloadModel, samples: Iterable[Sample], threshold: float = 0.5) -> dict:
    tp = fp = tn = fn = 0
    for text, y in samples:
        p = model.predict_proba(normalize(text))
        pred = 1 if p >= threshold else 0
        if pred and y:
            tp += 1
        elif pred and not y:
            fp += 1
        elif not pred and y:
            fn += 1
        else:
            tn += 1
    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "samples": total,
        "accuracy": round((tp + tn) / total, 4) if total else 0.0,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
    }


def train_from_file(path: str, out: str, test_path: Optional[str] = None, **kwargs) -> dict:
    samples = load_jsonl(path)
    model = train(samples, **kwargs)
    metrics = {"train": evaluate(model, samples)}
    if test_path:
        metrics["test"] = evaluate(model, load_jsonl(test_path))
    model.metrics = metrics
    model.save(out)
    return metrics


def train_combined(out: str, *, data: Optional[List[str]] = None, test: Optional[List[str]] = None,
                   with_seed: bool = False, feedback: Optional[List[str]] = None, epochs: int = 8,
                   feedback_weight: int = 3) -> dict:
    """Train from any mix of seed data, JSONL files and collected feedback.

    Feedback samples are repeated ``feedback_weight`` times: they are few, but they describe
    *your* traffic, so they should count for more than synthetic seed data.
    """
    train_samples: List[Sample] = []
    test_samples: List[Sample] = []
    sources = {}
    if with_seed:
        from .seed_data import samples as seed_samples
        seed_train, seed_test = seed_samples()
        train_samples += seed_train
        test_samples += seed_test
        sources["seed"] = len(seed_train)
    for path in data or []:
        rows = load_jsonl(path)
        train_samples += rows
        sources[path] = len(rows)
    fb_rows: List[Sample] = []
    for path in feedback or []:
        try:
            fb_rows += load_jsonl(path)
        except FileNotFoundError:
            continue
    if fb_rows:
        train_samples += fb_rows * feedback_weight
        sources["feedback"] = len(fb_rows)
    for path in test or []:
        test_samples += load_jsonl(path)
    if not train_samples:
        raise ValueError("no training data: use --with-seed, --data FILE and/or --feedback")
    model = train(train_samples, epochs=epochs, description=f"trained {time.strftime('%Y-%m-%d')} from "
                  + ", ".join(f"{k} ({v})" for k, v in sources.items()))
    metrics = {"sources": sources, "train": evaluate(model, train_samples)}
    if fb_rows:
        metrics["feedback"] = evaluate(model, fb_rows)
    if test_samples:
        metrics["test"] = evaluate(model, test_samples)
    model.metrics = metrics
    model.save(out)
    return metrics
