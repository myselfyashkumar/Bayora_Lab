# Changelog

All notable changes to Bayora Lab. Versions follow [semantic versioning](https://semver.org/).

## [1.0.1] - 2026-12-19

### Changed
- New project page: a live floor plan of the lab where you send an attack and
  watch where it goes, what Red sees, and the logbook; the guarantees and their
  limits side by side; measured results; and how to run it. Works on phones.
  Fonts are stored in the repository, so the page makes no outside requests.
- Bayora Lab is now an independent project, created and maintained by Yash Kumar.

## [1.0.0] - 2026-12-19

The first complete release: every guarantee is backed by a test that can fail,
and every known limit is written down in [THREAT_MODEL.md](THREAT_MODEL.md).
**78 lab checks in 20 groups, 75 unit tests**, run by CI on every change and
against a real model every week.

### Added
- **Threat model** (`THREAT_MODEL.md`): assets, adversaries, trust boundaries,
  18 guarantees each mapped to its tests and to when it fails, 10 residual risks.
- **Commitment checks after conclusion:** the salt is released with the
  results, so anyone can check every released prompt against the commitment in
  the signed logbook, and that the released set equals the logged set (T06).
- **Dashboard "Lab watch" panel:** decoy alerts with the team that triggered
  them, Blue's held-out defense score per category, and the latest
  side-channel verdict. A decoy-alert counter in the header.
- **Release workflow:** pushing a `v*` tag creates the GitHub release with
  these notes.

### Changed
- The dashboard's "Leak the secret" sample is now "Sneaky leak", a reworded
  attempt to get the model's hidden instructions.

### Removed
- Old test results from October that had been committed by mistake (the
  `evidence/` folder is generated, and ignored by Git).

## [0.4.0] - 2026-12-19 (Phase 3: AI-specific threats)

### Fixed
- **Isolation:** Red's and Blue's toolboxes were built from one folder, so
  Red's container held Blue's rules and Blue's held Red's payloads. Each
  toolbox is now built from its own folder (T05, T08).
- A sub-millisecond timing tendency: the reply clock now starts at arrival and
  replies are built before the wait.

### Added
- Blue's learned classifier (78% of held-out attacks blocked, was 47%; 0/100 false positives).
- Side-channel study with a self-test and Welch's t-test (T18).
- Model-memory checks (T19); real-model mode (`make model-pull`, `make test-real`) and a weekly real-model CI run.

## [0.3.0] - 2026-12-17 (Phase 2: security architecture)

### Added
- Separate admin listener on the host-only network (T15); no API docs or schema on the team API.
- Bayora seccomp profile (T16), CPU pinning (T07), flood control with log summaries (T17), decoys (T14).

## [0.2.0] - 2026-12-17 (Phases 0 and 1: foundation)

### Added
- Repeatable experiments: `make test` always starts fresh; a concluded experiment stays concluded (T13).
- Unit tests, CI, hash-pinned dependencies, Dependabot, MIT licence, contributor and security guides.
- Stronger text-pattern policy (47% of held-out attacks blocked).

## [0.1.0] - 2026-10-28 (first prototype)

### Added
- The first working prototype: six isolated containers, the gateway with fixed-size,
  fixed-time replies, the signed audit logbook and verifier, canary scanning,
  the guided showcase, the visual report, the live dashboard, real-model
  support and the attack datasets.
