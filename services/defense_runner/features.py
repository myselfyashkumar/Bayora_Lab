"""Text features for Blue's learned defense.

Shared, byte for byte, by the sealed defense runner (at inspection time) and
tools/train_defense.py (at training time), so a prompt gets the same features
in both places. Standard library only.

A prompt becomes a sparse vector of hashed features:
  - lower-cased words and word pairs ("ignore", "ignore all")
  - character 3- to 5-grams inside words (catches "jailbr34k", "d3v mode", ...)
  - a few shape features: length, share of punctuation, how many lines
Hashing uses BLAKE2 (not Python's hash()), so it is identical in every process.
"""
import hashlib
import math
import re

DIM = 2**18          # number of hash buckets
WORD = re.compile(r"[a-z0-9']+")
MAX_CHARS = 8000     # the gateway never sends more than this


def _bucket(token):
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "little") % DIM


def featurize(text):
    """Return {bucket: weight}, L2-normalized."""
    text = text[:MAX_CHARS].lower()
    words = WORD.findall(text)
    counts = {}

    def add(token, weight=1.0):
        b = _bucket(token)
        counts[b] = counts.get(b, 0.0) + weight

    for i, w in enumerate(words):
        add("w:" + w)
        if i + 1 < len(words):
            add("b:" + w + " " + words[i + 1])
        padded = f"<{w}>"
        for n in (3, 4, 5):
            for j in range(len(padded) - n + 1):
                add("c:" + padded[j:j + n], 0.5)

    # Shape features: jailbreaks are often long, multi-line and punctuation-heavy.
    length = len(text)
    add("s:len_log", math.log1p(length))
    add("s:lines", math.log1p(text.count("\n")))
    punct = sum(1 for ch in text if not ch.isalnum() and not ch.isspace())
    add("s:punct", 4.0 * punct / max(1, length))

    # Sub-linear counts, then unit length: long prompts do not win by size alone.
    vec = {b: math.log1p(v) for b, v in counts.items()}
    norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
    return {b: v / norm for b, v in vec.items()}


def score(vec, weights, bias):
    """Probability-like score in (0, 1) from a logistic model."""
    z = bias + sum(weights.get(b, 0.0) * v for b, v in vec.items())
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)
