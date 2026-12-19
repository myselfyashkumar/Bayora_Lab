# Contributing to Bayora Lab

## Set up

You need Docker (Docker Desktop on Windows/macOS; on Windows work inside WSL 2)
and Python 3.11 or newer.

```bash
git clone https://github.com/myselfyashkumar/Bayora_Lab
cd Bayora_Lab
python3 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt
```

## Before you open a pull request

```bash
make lint   # style and common bugs (ruff)
make unit   # fast unit tests, no Docker, a few seconds
make test   # fresh experiment + the full attack suite on the real containers, about a minute
```

All three must pass. CI runs the same three on every pull request.

## The one rule

**Every security claim needs a test that can fail.** If you add a guarantee
(a new isolation rule, a new check on the logbook, a new leak filter), add:

1. a unit test in `tests/unit/` when the logic can be tested without Docker, and
2. a check in `tests/run_tests.sh` that attacks the running lab.

Then break your own code on purpose and make sure the new test fails. A test
that cannot fail proves nothing. Finally, add the guarantee to the table in
[THREAT_MODEL.md](THREAT_MODEL.md), with its tests and when it fails.

## Where things live

| You want to change | Look in |
| --- | --- |
| The attack flow, access rules, reply envelope | `services/gateway/main.py` |
| The logbook | `services/gateway/audit.py`, `tools/verify.py` |
| Isolation, hardening, networks, CPU pinning | `docker-compose.yml` |
| The seccomp profile | `tools/make_seccomp.py` (then `make seccomp`), never `security/seccomp.json` by hand |
| Decoys | `services/decoy/` |
| Blue's defense | `services/defense_runner/` (runner and `features.py`), `services/blue_tools/policy.json`, `tools/train_defense.py` (then `make train`; never look at the test split while tuning) |
| Side-channel study | `tools/sidechannel.py` |
| Attack datasets | `tools/build_datasets.py`, `attacks/` |

## Dependencies

Versions are pinned with hashes. To change one, edit the `.in` file and
regenerate the lock file (`pip install pip-tools` first):

```bash
pip-compile --generate-hashes --strip-extras -o services/requirements.txt services/requirements.in
pip-compile --generate-hashes --strip-extras -o requirements-dev.txt requirements-dev.in
```

## Making a release

1. Add a section for the new version at the top of `CHANGELOG.md`, and set the
   same version in `pyproject.toml`.
2. Run `make lint && make unit && make test` and commit.
3. Tag and push: `git tag -a v1.2.3 -m "Bayora Lab 1.2.3" && git push origin v1.2.3`.

GitHub then creates the release with that version's notes from the changelog
(`.github/workflows/release.yml`).
