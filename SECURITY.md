# Security policy

Bayora Lab is a security research tool: its job is to keep a red team, a blue
team and a model under test apart, and to prove it. A way around any of its
guarantees is a bug we want to hear about.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability**
on this repository. Do not open a public issue for something that breaks
isolation, leaks a secret or lets the logbook be changed without detection.

Include what you did, what you expected, and what happened. A failing check
for `tests/run_tests.sh` is the most useful form of report.

## What is in scope

- Reaching another team's network, files, keys or canaries
- Learning why a request was blocked (reply size, timing, headers, text)
- Changing the audit log without `tools/verify.py` noticing
- Reopening or extending an experiment after it was concluded
- Abusing the dashboard from another website or host name

## Known limits (not vulnerabilities)

These are documented trade-offs, listed in the README under *Limitations*:
the shared host kernel, hardware side channels, and the baseline strength of
Blue's example defense. Work that narrows them is welcome as a pull request.

This project is provided as-is, without warranty (see LICENSE). Do not run
the lab with real secrets or production models without your own review.
