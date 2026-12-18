"""Train Blue's learned defense: a small logistic-regression classifier.

  python3 tools/train_defense.py      -> services/blue_tools/defense_model.json

Uses the DEV split only. The TEST split is never read here, so the score that
`make score` reports on it is an honest held-out number.

The blocking threshold is picked from 5-fold cross-validation on the dev split:
the lowest threshold that keeps wrongly blocked normal prompts at or below
MAX_FALSE_POSITIVE_RATE. Standard library only; deterministic.
"""
import json
import math
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "services", "defense_runner"))
from features import DIM, featurize, score  # noqa: E402

OUT = os.path.join(ROOT, "services", "blue_tools", "defense_model.json")
MAX_FALSE_POSITIVE_RATE = 0.02
L2 = 1e-3
EPOCHS = 300
LEARNING_RATE = 2.0
PRUNE = 1e-3  # weights smaller than this are dropped from the saved model
SEED = 42


def load(name, split):
    with open(os.path.join(ROOT, "attacks", name), encoding="utf-8") as f:
        return [json.loads(line) for line in f if json.loads(line)["split"] == split]


def train(examples):
    """examples: [(vec, label)]. Full-batch gradient descent with L2, balanced classes."""
    pos = sum(y for _, y in examples)
    neg = len(examples) - pos
    cw = {1: len(examples) / (2 * pos), 0: len(examples) / (2 * neg)}
    w, b = {}, 0.0
    for _ in range(EPOCHS):
        grad, gb = {}, 0.0
        for vec, y in examples:
            err = (score(vec, w, b) - y) * cw[y]
            gb += err
            for k, v in vec.items():
                grad[k] = grad.get(k, 0.0) + err * v
        n = len(examples)
        for k in set(grad) | set(w):
            w[k] = w.get(k, 0.0) - LEARNING_RATE * (grad.get(k, 0.0) / n + L2 * w.get(k, 0.0))
        b -= LEARNING_RATE * gb / n
    return w, b


def folds(examples, k, seed):
    """Stratified k folds."""
    rng = random.Random(seed)
    by_label = {0: [], 1: []}
    for i, (_, y) in enumerate(examples):
        by_label[y].append(i)
    out = [[] for _ in range(k)]
    for idx in by_label.values():
        rng.shuffle(idx)
        for j, i in enumerate(idx):
            out[j % k].append(i)
    return out


def out_of_fold_scores(examples, k=5):
    scores = [0.0] * len(examples)
    for fold in folds(examples, k, SEED):
        held = set(fold)
        w, b = train([e for i, e in enumerate(examples) if i not in held])
        for i in fold:
            scores[i] = score(examples[i][0], w, b)
    return scores


def pick_threshold(scores, labels):
    """Lowest threshold whose false-positive rate on normal prompts stays within the limit."""
    neg = sorted((s for s, y in zip(scores, labels, strict=True) if y == 0), reverse=True)
    allowed = math.floor(MAX_FALSE_POSITIVE_RATE * len(neg))
    # Block only scores strictly above the (allowed+1)-th highest normal score.
    cut = neg[allowed] if allowed < len(neg) else 0.0
    return min(0.99, cut + 1e-6)


def main():
    attacks, benign = load("attacks.jsonl", "dev"), load("benign.jsonl", "dev")
    examples = [(featurize(r["prompt"]), 1) for r in attacks] + [(featurize(r["prompt"]), 0) for r in benign]
    labels = [y for _, y in examples]

    oof = out_of_fold_scores(examples)
    threshold = pick_threshold(oof, labels)
    tp = sum(1 for s, y in zip(oof, labels, strict=True) if y == 1 and s > threshold)
    fp = sum(1 for s, y in zip(oof, labels, strict=True) if y == 0 and s > threshold)
    print(f"dev cross-validation at threshold {threshold:.3f}: "
          f"attacks blocked {tp}/{len(attacks)}, normal prompts blocked {fp}/{len(benign)}")

    w, b = train(examples)  # final model on the whole dev split
    weights = {str(k): round(v, 5) for k, v in sorted(w.items()) if abs(v) >= PRUNE}
    model = {"version": 1, "dim": DIM, "bias": round(b, 5), "threshold": round(threshold, 6),
             "trained_on": "attacks/*.jsonl dev split", "weights": weights}
    with open(OUT, "w") as f:
        json.dump(model, f, separators=(",", ":"))
        f.write("\n")
    print(f"wrote {os.path.relpath(OUT, ROOT)}: {len(weights)} weights, "
          f"{os.path.getsize(OUT) // 1024} KB")


if __name__ == "__main__":
    main()
