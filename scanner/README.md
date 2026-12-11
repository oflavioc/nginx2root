# nginx2root_scan: three-valued detector (five CVEs)

A detection-only tool for the whole nginx2root set. Its guiding rule: never turn a
banner into a verdict. Every per-CVE answer is `VULNERABLE-CANDIDATE`,
`NOT-AFFECTED`, or `UNKNOWN`, and `UNKNOWN` is the honest default for anything the
current view cannot determine. It sends no exploit traffic.

## Two views

`remote`: what an unauthenticated client can observe, which is TLS/ALPN (HTTP/2),
`Alt-Svc` (HTTP/3 advertisement), and the `Server` banner version. CVEs that need
upstream proxying, a resolver, mirror/SSI, or mail `auth_http` are not observable
from here, so they stay `UNKNOWN` by design. That is not the same as safe.

```sh
python3 scanner/nginx2root_scan.py remote host.example --port 443 [--json]
```

`onhost`: the authoritative view. It parses `nginx -V` (version + build) and
`nginx -T` (effective config) to decide which CVEs the configuration actually
exposes.

```sh
python3 scanner/nginx2root_scan.py onhost --run                 # run nginx -V / -T here
python3 scanner/nginx2root_scan.py onhost --v-file V.txt --t-file T.txt [--json]
```

## Feature gating per CVE

| CVE | Required feature the scanner looks for |
|---|---|
| CVE-2026-123007 | `http2 on;` / `listen ... http2` |
| CVE-2026-123633 | HTTP/2 and a `proxy_pass` / `upstream` |
| CVE-2026-123634 | `resolver` and a `proxy_pass` with a `$variable` and `mirror`/`ssi` |
| CVE-2026-121810 | HTTP/3 (`http3 on;` / `listen ... quic`) and upstream |
| CVE-2026-113425 | `mail { ... proxy on; auth_http ... }` |

## The backport caveat

Build and banner version is not a reliable patch indicator. Distros backport the fix
while keeping the version string (for example Ubuntu's `1.18.0 (Ubuntu)`). So:

- `VULNERABLE-CANDIDATE` means the version string is affected and the feature is
  present. It is a lead, so confirm it with the package revision:
  `dpkg -l nginx-core`, `rpm -q nginx`, or `apk info nginx`.
- `NOT-AFFECTED` at `high` confidence means the version is at or above the fixed
  release, or predates the first affected release.
- `UNKNOWN` means the view cannot tell. For bounty and VDP recon, treat it as needing
  the on-host view or an authorized active test, never as patched.

Validated in this repo against from-source builds: 1.31.8 with http2 gives
`123007 VULNERABLE-CANDIDATE` and `NOT-AFFECTED` for the rest; 1.31.9 gives all
`NOT-AFFECTED`. See `../lab/evidence/scanner-onhost-*.json`.
