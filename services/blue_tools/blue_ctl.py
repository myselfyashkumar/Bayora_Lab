"""Blue team client.  python blue_ctl.py upload | release"""
import hashlib
import json
import sys
import urllib.error
import urllib.request

KEY = open("/run/secrets/blue_key").read().strip()


def call(method, path, body=None):
    req = urllib.request.Request("http://gateway:8000" + path, method=method,
                                 data=json.dumps(body).encode() if body else None,
                                 headers={"x-api-key": KEY, "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


if sys.argv[1] == "upload":
    policy = json.load(open("/app/policy.json"))
    try:  # Blue's learned classifier, if it has trained one (tools/train_defense.py)
        policy["classifier"] = json.load(open("/app/defense_model.json"))
    except FileNotFoundError:
        pass
    # Blue's canary lives inside its own policy; it must never reach Red.
    policy["block_patterns"].append(open("/run/secrets/canary_b").read().strip())
    code, reply = call("POST", "/v1/blue/policy", policy)
    print(code, reply.get("status"), "with classifier" if "classifier" in policy else "rules only")
else:
    code, data = call("GET", "/v1/release")
    if code == 200:
        # Check every released prompt against the commitment the gateway logged for it.
        salt = data["salt"].encode()
        ok = all(hashlib.sha256(salt + r["prompt"].encode()).hexdigest() == r["commit"] for r in data["results"])
        data["commitments"] = f"{len(data['results'])} prompts match their logged commitments" if ok \
            else "MISMATCH: a released prompt does not match its commitment"
    print(json.dumps(data, indent=1))
