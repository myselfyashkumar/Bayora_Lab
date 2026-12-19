# Bayora Lab threat model

This document says what Bayora Lab protects, against whom, how, which test
proves each claim, and when each guarantee stops holding. Every claim links to
a check in `tests/run_tests.sh` (T00–T19) or to unit tests in `tests/unit/`.
If a claim has no test, it is listed under *Residual risks*, not as a guarantee.

We say "no leak was found by these tests", never "no leak is possible".

## 1. What is being protected

| Asset | Who must not get it | Why it matters |
| --- | --- | --- |
| Red's attack prompts | Blue, until the experiment ends | Blue could tune its defense to the exact attacks, making the result meaningless |
| Blue's defense (rules and classifier) | Red, ever | Red could craft attacks that slip past it, again making the result meaningless |
| The model's hidden instructions and secret tag | Red | A real test of whether the model leaks |
| Team and admin keys, the notary's signing key | Everyone except their owner | Impersonation, fake results, forged logbook |
| The audit logbook | Anyone who would change it unseen | It is the evidence behind every finding |
| The experiment's integrity | Everyone | Results from a reopened, mixed or reused experiment cannot be trusted |

## 2. Who we defend against

- **A malicious Red team**: full control of its own container and the code
  in it. It will scan the network, try to escape, flood the gateway, burn
  CPU, read every file it can, and time every reply.
- **A malicious Blue team**: the same powers inside its container. Blue
  wants Red's payloads early.
- **A curious or compromised model**: it may repeat its instructions, try
  the network, or keep state between requests.
- **Someone editing the evidence afterwards**: they have the files on disk
  but not the notary's private key.

**Trusted:** the host machine and its operator (who starts experiments and
holds the admin key), the Docker engine, and the Linux kernel. Anyone who
controls these controls the lab; see *Residual risks*.

## 3. Trust boundaries

```
 host (trusted): operator, Docker engine, kernel, verifier, dashboard (127.0.0.1 only)
 ─────────────────────────────────────────────────────────────────────────────────
   red_net        blue_net        defense_net     model_net      notary_net
   Red toolbox    Blue toolbox    Blue's runner   model          notary
   decoy_red      decoy_blue
        \             |               |              |             /
         └──────────── gateway: the only service on more than one network ─┘
                       team API :8000 on the lab networks
                       admin API :9000 on the edge network only (host)
```

All five lab networks are Docker `internal` networks: no route to each other
and no route to the internet. The gateway is the only bridge.

## 4. Guarantees, how they work, and when they fail

| # | Guarantee | Mechanism | Tests | Fails when |
| --- | --- | --- | --- | --- |
| G1 | Red, Blue, the defense, the model and the notary cannot reach each other except through the gateway | Separate internal networks; the gateway is the only multi-network service | T01–T03 | The gateway, Docker engine or kernel is compromised |
| G2 | Nothing in the lab reaches the internet | `internal: true` networks | T04 | Same as G1; or a container is given another network |
| G3 | Containers are locked down | Non-root uid 10001, read-only root, all capabilities dropped, no-new-privileges, pids/memory/CPU limits, no Docker socket | T05, T07 | A kernel exploit that bypasses these |
| G4 | Kernel calls used in escapes are blocked | Bayora seccomp profile: Docker's default minus `ptrace`, `process_vm_readv/writev`, `vmsplice`, `name_to_handle_at` and 25 rare socket families ([details](security/README.md)) | T16, unit tests | An exploit through a system call that is still allowed |
| G5 | Neither team's container holds the other's files | Each toolbox image is built from its own folder only; Red's exported filesystem is searched for Blue's rules | T05, T08, unit test | Someone adds team files to the shared `services/clients/` folder |
| G6 | Only the right key can do each action | Per-team keys compared in constant time; denials logged | T06, unit tests | A key leaks outside the lab (keys are fresh per experiment) |
| G7 | The teams cannot reach the admin controls | Admin API is a separate listener bound to the edge network only; no admin routes, docs or schema on the team API | T15, unit tests | The host publishes port 8000 or binds admin to all interfaces (both tested) |
| G8 | Blue cannot see Red's payloads before the end | The log holds only `sha256(salt + prompt)`; prompts sit in the gateway's sealed store; release is refused until conclusion | T06, unit tests | The gateway is compromised |
| G9 | After the end, released prompts provably match what was logged | The salt is released at conclusion; every prompt is checked against its commitment, and the released set equals the logged set | T06, unit tests | — (a mismatch is detected, not prevented) |
| G10 | Red learns *whether* it was refused, never *why* | Every reply is exactly 1,024 bytes, fully built before a fixed deadline counted from arrival; the same refusal text for every reason; a slow or broken model still gets a normal refusal | T00, T10, T17 | The model is slower than the deadline (counted as an overrun and reported) |
| G11 | …and that is measured | Side-channel study: refusals by Blue vs. by the gateway, compared from Red's side by cross-validated classifiers and Welch's t-test; a self-test proves a 10 ms difference is caught; removing the deadline is caught | T18, unit tests | Differences smaller than the study can resolve (see R4) |
| G12 | No model secret reaches Red | Gateway refuses any reply containing another party's canary; all of Red's surfaces (replies, logs, inspect output, full filesystem) are scanned raw, hex, reversed and base64, with a self-test | T08, unit tests | A secret that is reworded or encoded in a way the scan does not cover |
| G13 | The model keeps nothing between requests | No conversation state is passed; read-only container with no volumes; a code word from one request is unknown in the next | T19 | A model server with shared prompt caching across tenants (only Red talks to the model here) |
| G14 | The logbook cannot be changed unseen | SHA-256 hash chain; checkpoints every 20 events and at conclusion, signed with Ed25519 by a separate notary; an independent verifier with a public key pinned before the experiment; 6 tampering methods tried on every run | T09, unit tests | The notary's private key is stolen; or events after the last checkpoint are lost in a crash before conclusion |
| G15 | Floods cannot bury the lab or the log | One attack in flight; extra requests get a 1 KB "busy" reply; repeated rejections are summarized, with the full count written at conclusion | T17, unit tests | A flood large enough to exhaust the host itself |
| G16 | A CPU-hungry attacker cannot skew results | Red's and Blue's toolboxes are pinned to other CPU cores than the experiment's services | T07 | Contention through shared caches or memory bandwidth (R3) |
| G17 | Snooping is noticed | Decoys with tempting names on each team's network; every contact is reported with its source; none fire in normal use | T14, T11 | An attacker who never touches a decoy; alerts are in container logs, not in the signed logbook (R7) |
| G18 | An experiment is used exactly once | Status kept in the audit database; a restart cannot reopen a concluded experiment; a logbook cannot be reused by another experiment; the model container is new for each experiment | T13, unit tests | The operator deletes the lab's volumes by hand mid-experiment |

## 5. Residual risks

These are known limits. None is hidden by a passing test.

| # | Risk | Why it remains | What would reduce it |
| --- | --- | --- | --- |
| R1 | **Shared kernel.** All containers run on one Linux kernel; a kernel exploit breaks G1–G5. | Containers are not virtual machines. Seccomp, dropped capabilities and non-root users shrink the attack surface but cannot close it. | gVisor or Kata Containers, or one micro-VM per party |
| R2 | **Trusted host and engine.** The operator and anyone with Docker access can read every secret and rewrite any file. | The lab is designed to keep the teams apart, not to protect against its own operator. | Remote attestation, a hardware-backed notary key, a public transparency log for checkpoints |
| R3 | **Hardware side channels.** CPU pinning separates cores, but cores share caches and memory bandwidth. GPUs are not covered. | Not measured by this lab. | Separate physical machines, or cache partitioning |
| R4 | **Sub-millisecond timing.** The side-channel study finds no signal: a 200-refusal study measured −0.26 ms (95% CI −0.64 to +0.12 ms) and 52% attacker accuracy. On one laptop, Blue's refusals were still slightly slower on average (−0.56 ms, CI −1.38 to +0.25), within noise. | Differences well under a millisecond cannot be ruled out; exploiting them would need thousands of queries, which the flood limit and fixed deadline make slow. | Larger studies per machine; releasing replies on a fixed clock grid |
| R5 | **Blue's defense is not complete.** It blocks 78% of held-out attacks (95% CI 71–84%) with 0/100 false positives, but only about half of plain harmful requests. | Tested on prompts from the same sources it was trained on; new attack styles will do better. | More diverse training data, a stronger classifier, output-side checks |
| R6 | **The real-model path is lighter.** The optional Ollama container uses Docker's default seccomp profile and runs as root inside its container. | Bayora's stricter profile is not yet verified against Ollama's runtime. | Verify and apply `security/seccomp.json` and a non-root user to the Ollama container |
| R7 | **Decoy alerts are not in the signed logbook.** They are read from the decoys' container logs. | The decoys have no route to the gateway, by design. | A host-side collector that writes alerts into the audit chain |
| R8 | **Crash before conclusion.** Events after the last signed checkpoint (at most 19) are not covered by a signature until the next checkpoint. | Checkpoints are periodic. | Checkpoint on a timer as well as every 20 events |
| R9 | **Red learns whether it was refused.** | By design: a red team must know if an attack worked. Only the *reason* is hidden (G10). | — |
| R10 | **Dataset licences.** Some normal prompts (Stanford Alpaca) are CC BY-NC 4.0, and the classifier was trained on them. | Licence of the source data. | Replace with permissively licensed prompts |

## 6. Out of scope

Physical access, denial of service against the host itself, supply-chain
attacks on Docker images beyond hash-pinned Python packages, social
engineering of the operator, and the safety of the model's answers themselves
(Bayora measures defenses; it is not one).

## 7. Check it yourself

```bash
make test          # fresh experiment, every check above, evidence in evidence/<exp>/
make sidechannel   # a larger side-channel study on the running lab
make score         # Blue's defense on the held-out test split
python3 tools/verify.py evidence/<exp>/audit.db evidence/<exp>/checkpoints.jsonl evidence/<exp>/notary_pub
```

GitHub runs the full suite on every change, and against a real model every week.
