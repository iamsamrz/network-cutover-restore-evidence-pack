# Network Cutover Restore Evidence Pack

[![Tests](https://github.com/iamsamrz/network-cutover-restore-evidence-pack/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/iamsamrz/network-cutover-restore-evidence-pack/actions/workflows/tests.yml)
[![Latest release](https://img.shields.io/github/v/release/iamsamrz/network-cutover-restore-evidence-pack)](https://github.com/iamsamrz/network-cutover-restore-evidence-pack/releases/latest)
[![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)](#quick-start)

File a verified cutover restore in a change ticket. The pack combines the [Restore Approval Gate](https://github.com/iamsamrz/network-cutover-restore-approval-gate) verdict with the [Restore Reconciler](https://github.com/iamsamrz/network-cutover-restore-reconciler) verdict, including baseline fingerprints and the site-check evidence in the reconciler report.

## Quick start

With Python 3.9 or later, build and verify the fictional healthy two-site pack offline from this checkout:

```bash
python3 evidence_pack.py build --approval examples/reports/approval.json \
  --reconciliation examples/reports/healthy.json --output demo-pack
python3 evidence_pack.py verify --pack demo-pack
cat demo-pack/summary.md
```

| Case | Verdict | Exit |
| --- | --- | --- |
| Approved restore matches and both sites pass | READY TO FILE | 0 |
| Site B optics remains stale, or the baseline differs | KEEP OPEN, with check or report details | 1 |
| A required file is edited, missing, or belongs to another approval | INVALID EVIDENCE, with the file or mismatch identified | 2 |

Use `examples/reports/stale.json` and a new output folder to try the open Site B case. Exit 1 still creates a complete pack.

Each pack holds the two original JSON reports, `summary.md`, `verdict.json`, and `SHA256SUMS`. The offline verifier checks the four file digests, the reconciliation's link to its exact approval, and the generated summary and verdict. Any unexpected file invalidates the pack. Store additional ticket material outside the pack folder.

For evidence provenance, use reports from a trusted workflow and record the SHA-256 of `SHA256SUMS` in the change ticket or another trusted location. Pass that value to `verify --manifest-sha256 DIGEST` when checking a transferred pack. The manifest is unsigned. A sender who can replace the whole pack and its manifest can also replace the checksums.

Run unit tests with `python3 -m unittest discover -s tests -v`. CI rebuilds the two-site reports from pinned upstream releases and tests edited, missing, and mixed evidence.

CI requires at least 95% combined line and branch coverage for the pack builder and verifier. To check it locally with Python 3.14:

```bash
python -m pip install coverage==7.15.4
python -m coverage run --branch --source=evidence_pack -m unittest discover -s tests -v
python -m coverage json -o coverage.json
python -c 'import json; raise SystemExit(json.load(open("coverage.json"))["totals"]["percent_covered"] < 95)'
```

[Changelog](CHANGELOG.md)
