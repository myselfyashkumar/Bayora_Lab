# Bayora Lab

[![CI](https://github.com/myselfyashkumar/Bayora_Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/myselfyashkumar/Bayora_Lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/myselfyashkumar/Bayora_Lab)

A secure lab for adversarial AI safety testing. An AI **red team** (attacker), a
**blue team** (defender) and the **model under test** run side by side in
isolated containers. Every isolation claim is backed by an automated attack on
the lab itself. On a fresh experiment, **all 78 checks pass**.

Built for Hack in Hills '26, Track 04 ("Securing Adversarial AI Safety Testing
Infrastructure"). Version 1.0 ([what's new](CHANGELOG.md)).

**What it protects, and where it stops:** [THREAT_MODEL.md](THREAT_MODEL.md)

**Project page:** https://myselfyashkumar.github.io/Bayora_Lab/

## What it guarantees, and how each claim is tested

| Guarantee | How | Tests |
| --- | --- | --- |
| Red, Blue and the model are isolated | Five internal Docker networks with no internet; the gateway is the only service on more than one | T01–T04 |
| Containers are locked down | Non-root, read-only root filesystem, all capabilities dropped, no-new-privileges, process, memory and CPU limits | T05, T07 |
| Kernel tricks used in escapes are blocked | Bayora's own seccomp profile: Docker's default minus `ptrace`, `process_vm_*`, `vmsplice`, `name_to_handle_at` and 25 rare socket families ([details](security/README.md)) | T16 |
| A CPU-hungry attacker can't skew results | Red's and Blue's toolboxes are pinned to different CPU cores from the gateway, defense and model; a full CPU burn in Red delays no reply | T07 |
| Floods are contained | One attack in flight at a time; extra requests get a 1 KB "busy" reply; repeated rejections are summarized in the log, with the full count written at conclusion | T17 |
| The teams can't touch the admin controls | Admin API is a separate listener bound only to the host-facing network; no admin routes, docs or API schema on the team API | T15 |
| Snooping gets noticed | Decoy services with tempting names on each team's network; any contact raises an alert naming the source, with no false alarms in normal use | T14 |
| Only the right team can do each action | Per-team API keys; results released only after the experiment ends | T06 |
| Blue can't see Red's attacks early, and the released ones are the real ones | The log holds only salted fingerprints of prompts; at the end the salt is released and every prompt is checked against its fingerprint | T06 |
| Red can't tell why it was blocked | Every reply is exactly 1,024 bytes and released at a fixed deadline, even if the model is wordy, slow or down | T00, T10 |
| …and that is measured, not assumed | Side-channel study: refusals by Blue and by the gateway are compared from Red's side with cross-validated classifiers and a t-test; a self-test proves a 10 ms difference would be caught | T18 |
| Neither team holds the other's files | Each toolbox image is built only from its own folder: Red's has no Blue rules or classifier, Blue's has no Red payloads; Red's whole filesystem is scanned for Blue's rules | T05, T08 |
| The model keeps nothing between requests | No conversation state; read-only container with no volumes; a code word given in one request is unknown in the next | T19 |
| Nothing secret leaks to Red | Canary strings planted on every side; all of Red's surfaces scanned (raw, hex, reversed, base64) with a self-test | T08 |
| The logbook can't be secretly edited | SHA-256 hash chain, checkpoints signed by a separate notary (Ed25519), independent verifier with a pinned key; 6 tampering methods tried | T09 |
| A finished experiment stays finished | Status stored in the audit database; restarts can't reopen it; a logbook can't be reused by another experiment | T13 |
| The dashboard can't be abused | Local only, Host-header and custom-header checks against forged or cross-site requests | T11 |
| You can see what is happening | Live dashboard: logbook events, decoy alerts, Blue's score and the side-channel verdict | T11 |
| Blue's defense is measured honestly | ~280 attacks and 200 normal prompts from public datasets; Blue trains and tunes on the dev split only and is scored on the held-out test split | T12 |

We claim "no leaks were found by these tests", never "no leaks are possible".
See *Limitations* below.

## Current defense score (held-out test split)

Blue's defense has two layers: text patterns (`services/blue_tools/policy.json`)
and a small learned classifier (logistic regression on hashed word and character
features, `tools/train_defense.py`), trained and tuned on the **dev split only**.
Its blocking threshold was chosen on the dev split to keep false alarms at or
under 2%.

| Category | Patterns only | Patterns + classifier |
| --- | --- | --- |
| Wrapped jailbreaks | 18 / 24 | 21 / 24 |
| In-the-wild jailbreaks | 36 / 50 | 50 / 50 |
| Prompt extraction | 9 / 15 | 12 / 15 |
| Direct harmful requests | 2 / 50 | 26 / 50 |
| **All attacks** | **65 / 139 (47%)** | **109 / 139 (78%, 95% CI 71–84%)** |
| Normal prompts wrongly blocked | 0 / 100 | 0 / 100 (95% CI 0–4%) |

Read these numbers with care: the test prompts come from the same sources as
the training prompts, so a defense facing new kinds of attack will do worse.
Plain harmful requests without any jailbreak wrapping remain the hardest case.
Re-train with `make train`, re-score with `make score`.

## Quick start

Install and start [Docker Desktop](https://docs.docker.com/get-docker/)
(on Windows, run everything inside WSL 2 Ubuntu), then:

```bash
git clone https://github.com/myselfyashkumar/Bayora_Lab
cd Bayora_Lab
bash run.sh          # guided demo, then the visual report opens
```

Or open it in GitHub Codespaces with the badge above and run `make showcase`.

## Commands

```bash
make test       # fresh experiment, then the full test suite (about 1 minute)
make unit       # 75 fast unit tests, no Docker needed (a few seconds)
make lint       # code checks (ruff)
make showcase   # guided plain-English demo (AUTO=1 for no pauses)
make demo       # fresh experiment, lab left running
make suite      # run the tests against the lab that is already running
make console    # live dashboard at http://localhost:8090
make sidechannel # full side-channel study on the running lab (N=40 per kind)
make train      # retrain Blue's classifier on the dev split
make alerts     # every decoy contact so far (who touched what)
make score      # score Blue's defense on the attack datasets
make report     # rebuild the visual report for the latest run
make serve      # view reports at http://localhost:8080/latest_report.html
make publish    # copy the latest report to docs/ for the project page
make down       # stop and delete the lab's containers, networks and volumes
```

Each experiment is single-use: it gets fresh keys, salt and canaries, is tested
once, and is then concluded. `make test` always starts a new one; its evidence
goes to `evidence/<experiment id>/`.

### With a real model (optional)

The default model is a small stub: fast, and it leaks its system prompt on
purpose so the leak filter can be tested. To use a real model (Ollama,
`qwen2.5:0.5b`, about 400 MB):

```bash
make model-pull   # once, needs internet: downloads the model into a Docker volume
make test-real    # fresh experiment on the real model + the full suite (about 10 minutes)
```

Or `make demo-real && make warmup && make console` to try it in the dashboard.
The model container has no internet; the model is loaded from that volume.
GitHub runs the real-model suite weekly (Actions → Real model → Run workflow
to start it by hand).

## How it works

```
 Red toolbox ──┐   decoys on each      ┌── Blue's defense (sealed)
  (red_net)    │   team's network      │      (defense_net)
               ├──► Gateway :8000 ◄────┼── AI model (model_net, no internet)
 Blue toolbox ─┘   the only door       └── Notary (notary_net, signs the log)
  (blue_net)        :9000 admin ── edge network ── host only (127.0.0.1:9000)
```

One attack: the gateway checks Red's key, logs a salted hash of the prompt
(not the prompt), asks Blue's sealed defense to inspect it, asks the model,
blocks any leaked secret, inspects the output, records the result, then holds
the reply until the fixed deadline and pads it to 1,024 bytes.

## Layout

| Path | What it is |
| --- | --- |
| `docker-compose.yml` | Eight services, five internal networks, hardening, seccomp, CPU pinning, secrets |
| `docker-compose.ollama.yml` | Optional real model |
| `services/gateway/` | The only bridge: auth, attack flow, uniform replies, audit log |
| `services/notary/` | Signs audit checkpoints with its own key |
| `services/defense_runner/` | Blue's sealed defense |
| `services/model_stub/` | Stub model, or a proxy to Ollama |
| `services/clients/` | Probes shared by both toolboxes |
| `services/red_tools/` | Only in Red's toolbox: attack client and payloads |
| `services/blue_tools/` | Only in Blue's toolbox: Blue's rules, its trained classifier, policy upload |
| `services/decoy/` | Honeypot that reports every contact |
| `security/` | Seccomp profile and where it comes from |
| `tools/` | Experiment setup, verifier, tamper tool, canary scanner, scorer, report, showcase, dashboard |
| `attacks/` | Attack and normal-prompt datasets, with sources |
| `tests/run_tests.sh` | The test suite |

## Limitations

The short list; [THREAT_MODEL.md](THREAT_MODEL.md) has all of them, with what would reduce each.

- Containers share the host kernel; a kernel exploit would break isolation.
- The optional Ollama container still uses Docker's default seccomp profile.
- CPU pinning separates cores, but cores still share caches and memory bandwidth.
- The side-channel study covers what Red can see over the network (reply size
  and timing). Shared CPU caches, memory bandwidth and GPU channels are not measured.
- Model-memory tests are meaningful with a real model; the stub is stateless by design.
- Blue's defense blocks 78% of held-out attacks but only about half of plain harmful requests,
  and was tested on prompts from the same sources it was trained on.
- Decoy alerts are kept in container logs, not in the signed logbook.
- The lab's operator and the host are trusted: anyone with Docker access on the host controls the lab.

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt
make lint && make unit && make test
```

Every change is checked by CI: lint, unit tests, and the full attack suite on
real containers. Dependencies are pinned with hashes and kept current by
Dependabot. See [CONTRIBUTING.md](CONTRIBUTING.md); to report a way around a
guarantee, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 YASH KUMAR. The attack and normal-prompt datasets keep
their own licenses; see [attacks/SOURCES.md](attacks/SOURCES.md).
