"""Rate limiting, log summaries, the seccomp profile and the decoys."""
import asyncio
import json
import os

import httpx
from conftest import ROOT, load_service
from make_seccomp import REMOVED, build

# --- floods: one attack at a time, one log entry per burst -----------------

def flood(lab, n):
    """Send n attacks at the same moment, straight into the gateway app."""
    async def go():
        transport = httpx.ASGITransport(app=lab.gateway.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://gateway") as c:
            return await asyncio.gather(*(
                c.post("/v1/attack", json={"prompt": f"p{i}"}, headers=lab.headers("red"))
                for i in range(n)))
    return asyncio.run(go())


def actions(lab):
    return [e["action"] for e in lab.admin.get("/admin/events", headers=lab.headers("admin")).json()["events"]]


def test_a_flood_runs_one_attack_and_turns_the_rest_away(lab):
    replies = flood(lab, 8)
    codes = sorted(r.status_code for r in replies)
    assert codes == [200] + [429] * 7
    assert {len(r.content) for r in replies} == {1024}  # every reply still one envelope
    assert lab.admin.get("/admin/status", headers=lab.headers("admin")).json()["rate_limited"] == 7


def test_a_flood_adds_one_log_entry_and_the_count_at_conclusion(lab):
    flood(lab, 8)
    assert actions(lab).count("RATE_LIMITED") == 1
    lab.admin.post("/admin/conclude", headers=lab.headers("admin"))
    events = lab.admin.get("/admin/events", headers=lab.headers("admin")).json()["events"]
    details = [e.get("detail") for e in events if e["action"] == "RATE_LIMITED"]
    assert details == [None, "6 more since last entry"]


def test_repeated_bad_keys_are_summarized_not_logged_one_by_one(lab):
    for _ in range(30):
        lab.attack("hello", role="blue")
    assert actions(lab).count("ATTACK_DENIED") == 1


def test_the_summarizer_opens_a_new_window_after_the_interval(lab):
    s = lab.gateway.Summarizer(10)
    assert s.should_log("k", now=0) == (True, 0)
    assert s.should_log("k", now=1) == (False, 1)
    assert s.should_log("k", now=2) == (False, 2)
    assert s.should_log("k", now=11) == (True, 2)  # new window; reports the 2 skipped
    s.should_log("k", now=12)
    assert s.flush() == [("k", 1)]  # the repeat not yet written to the log
    assert s.flush() == []          # and flushing empties it


# --- seccomp profile -----------------------------------------------------------

def default_profile():
    with open(os.path.join(ROOT, "security", "docker-default.json")) as f:
        return json.load(f)


def allowed_names(profile):
    return {n for r in profile["syscalls"] if r["action"] == "SCMP_ACT_ALLOW" for n in r["names"]}


def test_profile_removes_exactly_the_listed_calls():
    before, after = allowed_names(default_profile()), allowed_names(build(default_profile()))
    assert before - after == set(REMOVED)
    assert after <= before  # nothing is ever added


def test_profile_keeps_only_common_socket_families():
    rules = [r for r in build(default_profile())["syscalls"] if r["names"] == ["socket"]]
    kept = {(r["args"][0]["op"], r["args"][0]["value"]) for r in rules}
    assert kept == {("SCMP_CMP_LT", 3), ("SCMP_CMP_EQ", 10), ("SCMP_CMP_EQ", 16)}


def test_committed_profile_matches_the_generator():
    with open(os.path.join(ROOT, "security", "seccomp.json")) as f:
        assert json.load(f) == build(default_profile())


# --- decoys --------------------------------------------------------------------

def test_a_decoy_reports_every_contact(capsys):
    decoy = load_service("bayora_decoy", "decoy")

    async def go():
        server = await asyncio.start_server(decoy.handler(6379), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        banner = await reader.read(100)
        writer.write(b"AUTH guess\r\n")
        await writer.drain()
        await reader.read()  # the decoy hangs up
        writer.close()
        server.close()
        return banner

    banner = asyncio.run(go())
    alert = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert banner.startswith(b"-NOAUTH")  # looks like a real Redis
    assert alert["alert"] == "decoy_contact" and alert["port"] == 6379
    assert alert["sent_bytes"] == len(b"AUTH guess\r\n")
    assert "AUTH guess" not in json.dumps(alert)  # never stores what the attacker sent
