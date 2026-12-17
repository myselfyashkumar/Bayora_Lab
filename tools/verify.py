"""Independent audit verifier. Needs only Python and PyNaCl.

  python tools/verify.py AUDIT_DB CHECKPOINTS_JSONL NOTARY_PUB_FILE
Exit code 0 = intact, 1 = tampering detected.
"""
import hashlib
import json
import sqlite3
import sys

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

GENESIS = "00" * 32


class VerifyError(Exception):
    """The evidence does not verify; the message says where it breaks."""


def verify(db_path, ckpt_path, pub_path):
    """Check the whole chain and every signed checkpoint. Returns a summary or raises VerifyError."""
    with open(pub_path) as f:
        vk = VerifyKey(bytes.fromhex(f.read().strip()))
    con = sqlite3.connect(db_path)
    try:
        rows = con.execute("SELECT seq, body, prev, hash FROM events ORDER BY seq").fetchall()
    finally:
        con.close()

    prev, heads = GENESIS, {}
    for i, (seq, body, p, h) in enumerate(rows):
        if seq != i:
            raise VerifyError(f"sequence gap: expected {i}, found {seq}")
        if json.loads(body)["seq"] != seq:
            raise VerifyError(f"event {seq} carries the wrong sequence number")
        if p != prev:
            raise VerifyError(f"broken link at event {seq}")
        if hashlib.sha256(bytes.fromhex(p) + body.encode()).hexdigest() != h:
            raise VerifyError(f"hash mismatch at event {seq}")
        heads[seq], prev = h, h

    checked = 0
    with open(ckpt_path) as f:
        for line in f:
            if not line.strip():
                continue
            c = json.loads(line)
            try:
                vk.verify(f"{c['exp']}|{c['seq']}|{c['head']}".encode(), bytes.fromhex(c["sig"]))
            except BadSignatureError:
                raise VerifyError(f"checkpoint at event {c['seq']} has an invalid signature") from None
            if c["seq"] not in heads:
                raise VerifyError(f"chain is shorter than signed checkpoint {c['seq']}")
            if heads[c["seq"]] != c["head"]:
                raise VerifyError(f"chain does not match signed checkpoint {c['seq']}")
            checked += 1
    if checked == 0:
        raise VerifyError("no signed checkpoints found")
    return f"{len(rows)} events, {checked} signed checkpoints verified"


def main(argv):
    try:
        print("OK:", verify(*argv[:3]))
    except VerifyError as e:
        print("FAIL:", e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
