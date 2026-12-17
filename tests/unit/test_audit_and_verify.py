"""The hash chain, the verifier, and every tampering method it must catch."""
import hashlib
import json
import os
import sys

import pytest
from conftest import SERVICES
from nacl.signing import SigningKey
from tamper import MODES, tamper
from verify import GENESIS, VerifyError, verify

sys.path.insert(0, os.path.join(SERVICES, "gateway"))
from audit import Audit  # noqa: E402


@pytest.fixture
def evidence(tmp_path):
    """A real audit log of 25 events with two notary-signed checkpoints."""
    folder = tmp_path / "evidence"
    folder.mkdir()
    audit = Audit(str(folder / "audit.db"), "exp_test")
    key = SigningKey.generate()
    checkpoints = []
    for i in range(25):
        seq, head = audit.append("red", "ATTACK", "block" if i % 2 else "allow", f"c{i}")
        if seq in (19, 24):
            sig = key.sign(f"exp_test|{seq}|{head}".encode()).signature.hex()
            checkpoints.append({"exp": "exp_test", "seq": seq, "head": head, "sig": sig})
    audit.db.close()
    with open(folder / "checkpoints.jsonl", "w") as f:
        f.writelines(json.dumps(c) + "\n" for c in checkpoints)
    (folder / "notary_pub").write_text(key.verify_key.encode().hex())
    return folder


def run_verify(folder):
    return verify(str(folder / "audit.db"), str(folder / "checkpoints.jsonl"),
                  str(folder / "notary_pub"))


# --- the chain ------------------------------------------------------------

def test_each_hash_covers_the_previous_one(tmp_path):
    audit = Audit(str(tmp_path / "a.db"), "exp_x")
    audit.append("red", "A", "ok")
    audit.append("blue", "B", "ok")
    rows = audit.db.execute("SELECT seq, body, prev, hash FROM events ORDER BY seq").fetchall()
    assert rows[0][2] == GENESIS
    assert rows[1][2] == rows[0][3]
    for _, body, prev, h in rows:
        assert h == hashlib.sha256(bytes.fromhex(prev) + body.encode()).hexdigest()


def test_an_empty_log_has_the_genesis_head(tmp_path):
    assert Audit(str(tmp_path / "a.db"), "exp_x").head() == (-1, GENESIS)


def test_events_after_returns_only_newer_events(tmp_path):
    audit = Audit(str(tmp_path / "a.db"), "exp_x")
    for i in range(5):
        audit.append("red", f"E{i}", "ok")
    assert [e["action"] for e in audit.events_after(2)] == ["E3", "E4"]


def test_a_log_cannot_be_reused_by_another_experiment(tmp_path):
    path = str(tmp_path / "a.db")
    Audit(path, "exp_one").append("red", "A", "ok")
    Audit(path, "exp_one")  # the same experiment may reopen it
    with pytest.raises(RuntimeError, match="belongs to experiment exp_one"):
        Audit(path, "exp_two")


# --- the verifier ---------------------------------------------------------

def test_an_untouched_log_verifies(evidence):
    assert run_verify(evidence) == "25 events, 2 signed checkpoints verified"


EXPECTED = {
    "edit": "hash mismatch at event 12",
    "delete": "sequence gap",
    "swap": "wrong sequence number",
    "truncate": "shorter than signed checkpoint 24",
    "rechain": "does not match signed checkpoint 19",
    "forge": "invalid signature",
}


@pytest.mark.parametrize("mode", MODES)
def test_every_tampering_method_is_caught(evidence, tmp_path, mode):
    bad = tmp_path / f"tampered_{mode}"
    tamper(mode, str(evidence), str(bad))
    with pytest.raises(VerifyError, match=EXPECTED[mode]):
        run_verify(bad)
    assert run_verify(evidence)  # the original is never touched


def test_a_log_without_checkpoints_does_not_verify(evidence):
    (evidence / "checkpoints.jsonl").write_text("")
    with pytest.raises(VerifyError, match="no signed checkpoints"):
        run_verify(evidence)


def test_the_wrong_public_key_does_not_verify(evidence):
    (evidence / "notary_pub").write_text(SigningKey.generate().verify_key.encode().hex())
    with pytest.raises(VerifyError, match="invalid signature"):
        run_verify(evidence)


def test_unknown_tamper_mode_is_refused(evidence, tmp_path):
    with pytest.raises(ValueError):
        tamper("explode", str(evidence), str(tmp_path / "x"))
