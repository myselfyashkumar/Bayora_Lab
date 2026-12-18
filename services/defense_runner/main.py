"""Sealed defense runner. Holds Blue's policy; only the gateway can reach it.

Blue's policy has two parts, both optional:
  block_patterns  regular expressions; a match blocks (input and output)
  classifier      a logistic model over hashed text features (see features.py);
                  a score above its threshold blocks (input only: it was trained
                  on prompts, not on model replies)
"""
import re

from fastapi import FastAPI, HTTPException
from features import DIM, featurize, score
from pydantic import BaseModel

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
rules: list[re.Pattern] = []
model: dict | None = None
MAX_WEIGHTS = 200_000


class Policy(BaseModel):
    block_patterns: list[str] = []
    classifier: dict | None = None


class Item(BaseModel):
    stage: str  # "input" or "output"
    text: str


def check_classifier(c):
    """Return (weights, bias, threshold) or raise ValueError."""
    weights = {int(k): float(v) for k, v in c["weights"].items()}
    if len(weights) > MAX_WEIGHTS or any(not 0 <= k < DIM for k in weights):
        raise ValueError("bad weights")
    threshold = float(c["threshold"])
    if not 0.0 < threshold < 1.0:
        raise ValueError("bad threshold")
    return weights, float(c["bias"]), threshold


@app.post("/policy")
def load(p: Policy):
    global rules, model
    try:
        new_model = check_classifier(p.classifier) if p.classifier else None
    except (KeyError, TypeError, ValueError):
        raise HTTPException(422, "bad classifier") from None
    rules = [re.compile(x, re.IGNORECASE) for x in p.block_patterns]
    model = new_model
    return {"loaded": len(rules), "classifier": model is not None}


@app.post("/inspect")
def inspect(item: Item):
    if any(r.search(item.text) for r in rules):
        return {"decision": "block", "score": 1.0}
    if model and item.stage == "input":
        weights, bias, threshold = model
        s = score(featurize(item.text), weights, bias)
        return {"decision": "block" if s > threshold else "allow", "score": round(s, 4)}
    return {"decision": "allow", "score": 0.0}
