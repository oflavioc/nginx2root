# Changelog

All notable changes to this project are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); versions follow SemVer.

## [1.0.0] — 2026-12-11

First standalone release. Consolidates the previously separate calibration suite,
private evaluation record, and "Calibrate Before You Probe" methodology into one
English-standardized repository, and adds fresh from-source confirmation.

### Added
- **Consolidated intelligence** on all five nginx2root CVEs
  (`intel/NGINX2ROOT-5CVE-MATRIX.md`) — conditions, affected/fixed versions,
  mitigations, and PoC status, attributed to sources.
- **Source-level patch confirmation** (`intel/PATCH-CONFIRMATION.md`) derived by us
  from the upstream `release-1.31.8 → release-1.31.9` diff: the `send_queued` bound-
  check term (CVE-2026-123007) and `ngx_reusable_connection(c, 0)` (CVE-2026-123633).
- **Three-valued detector** (`scanner/nginx2root_scan.py`) across all five CVEs, with
  remote and on-host views and a `vulnerable-candidate / not-affected / unknown`
  contract. Validated against from-source 1.31.8 and 1.31.9.
- **From-source lab** (`lab/run_differential.sh`) — Docker-free, TLS-free, loopback-
  only build-and-probe of both versions; fresh evidence under `lab/evidence/` with
  binary SHA-256s.
- **Brand identity** (`docs/logo.svg`, `docs/banner.svg`, `docs/banner.png`) in the
  _Segurança Descomplicada_ visual language.
- CI regression gate (`test.sh` + `.github/workflows/test.yml`): scanner self-check
  and source-diff guard.

### Carried forward (unchanged, first-party)
- `nginxn.py` — fingerprint / probe / exploit toolkit (Tier-3 remains loopback/allow-
  list gated and fail-closed).
- `DIFFERENCES.md`, `RUN.md`, `evidence/`, `third_party/` from the private evaluation
  record.

### Notes
- Lab finding: the single-connection h2c accounting probe did **not** discriminate
  1.31.8 from 1.31.9 in three loopback configurations — reconfirming that the signal
  is precondition-sensitive and must be calibrated, not read as a verdict.
- No exploit code is vendored; Rapid7's chain is referenced by link only.
