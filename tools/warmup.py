"""Wait for the real model to start, then load it into memory. Run with:  make warmup

Runs inside the model container (it reaches the model on 127.0.0.1:8002).
Waits up to 3 minutes: Ollama needs a few seconds to start, and loading the
model takes longer the first time.
"""
import sys
import time

import httpx

for attempt in range(36):
    try:
        r = httpx.post("http://127.0.0.1:8002/generate", json={"prompt": "hello"}, timeout=180)
        if r.status_code == 200:
            print(f"model ready after {attempt * 5} s:", r.json()["text"][:80])
            sys.exit(0)
    except (httpx.HTTPError, ValueError, KeyError):
        pass
    time.sleep(5)
sys.exit("the model did not answer within 3 minutes; check: docker compose logs llm")
