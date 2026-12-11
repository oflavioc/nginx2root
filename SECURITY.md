# Security posture, scope, and rules of engagement

This repository is defensive and research-oriented: intelligence, a three-valued
detector, calibration findings, and a from-source lab. It contains **no vendored
exploit code**. Use it only where you are authorized.

## The responsible-use boundary

- **Detection (`scanner/`, `nginxn.py fingerprint`)** is benign: at most one TLS
  handshake and one GET per host for the remote view; on-host parsing of
  `nginx -V` / `nginx -T` otherwise. Safe to run anywhere within a program's
  scope.
- **The accounting probe (`nginxn.py probe`)** sends crafted HTTP/2 flow-control
  frames. It does not corrupt memory or execute code, but it is *active* testing:
  run it only against hosts in scope under a program's rules of engagement, or
  against systems you own. Its output is a liveness **signature**, never a patch
  verdict.
- **The RCE orchestration (`nginxn.py exploit`)** wraps Rapid7's public chain,
  fetched at runtime (not vendored). It is **worker-crashing (a denial of
  service)** even in a lab, is profile- and AVX-512-gated, and is restricted to
  loopback or an explicit allow-list (host/CIDR + owner + ROE id) and fails
  closed. **There is no safe remote use.** Do not fire it at anything you do not
  own. Against a host you do not own, the crash is an irreversible-availability
  red line.

## What was and was not done against third parties

No RCE, memory-corruption, crash, or high-volume test was ever performed against
any third-party system. The only active contact with a third-party host was a
single benign read-only fingerprint against two candidate hosts, which was
inconclusive. All accounting-oracle and RCE reproduction ran only against
local containers / builds under my control. A coordinated-disclosure hardening
heads-up was sent to the asset owner's vulnerability-report channel; no host names
appear in any artifact here.

## Reporting

If you find an issue in this repository's own tooling, or believe an artifact
misattributes third-party work, open a private report to the maintainer. For the
nginx vulnerabilities themselves, follow F5/nginx's advisories and your target
program's disclosure process.
