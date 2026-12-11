# Contributing to nginx2root

Contributions are welcome — detector coverage, test vectors, intel corrections, docs.
Two things govern everything here: **the test gate must stay green**, and the
**honesty discipline**.

## Before opening a PR

Run the gate (Python stdlib only; no Docker):

```bash
bash test.sh      # must print OVERALL: PASS
```

CI runs the same on every push/PR and **blocks** on failure.

## The honesty discipline (non-negotiable)

This repository exists because the easy version of this work would overclaim. Keep
these invariants:

- **A probe signature is not a verdict.** Anything that reports the accounting
  "OVER-CREDIT" signal must say, in the same breath, that it is liveness and
  precondition-sensitive — never "patched/unpatched".
- **The detector stays three-valued.** New per-CVE logic returns
  `VULNERABLE-CANDIDATE` / `NOT-AFFECTED` / `UNKNOWN`. Never collapse `UNKNOWN` into
  "safe", and never turn a banner version alone into a confirmation (backport caveat).
- **Attribution is load-bearing.** Do not vendor Rapid7's or anyone's exploit code,
  and do not present another team's lab run as your own. Cite by repo + commit in
  [`third_party/`](third_party/) and [`NOTICE`](NOTICE).
- **No weaponization.** PRs that make the Tier-3 orchestration more capable against
  non-owned targets, or that remove its loopback/allow-list gating, will be declined.

## Adding detector logic

- Put the affected-range / feature-gate for a CVE in `scanner/nginx2root_scan.py`
  (`CVES` table + `onhost_features`). Add a fixture under `lab/evidence/` and a check
  in `test.sh` so the classification is covered.
- Keep counts cited in the docs coherent ("five CVEs", fix points `1.30.7 / 1.31.9`):
  if they change, update the docs in the same PR.

## Regenerating lab evidence

`./lab/run_differential.sh` rebuilds 1.31.8 and 1.31.9 from source and re-runs the
probe + scanner. Regenerate `lab/evidence/` from it rather than editing transcripts
by hand, and keep `OUR-LAB-EVIDENCE.json` in sync (it carries the binary SHA-256s).
