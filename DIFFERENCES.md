# CVE-2026-123007: three bodies of work, and where mine fits

This note positions my contribution against the two public efforts I built on, and records every operational caveat in one place. It is deliberately honest about what is not mine and what cannot be done.

## Rapid7 / Stephen Fewer — the RCE chain

Reference: https://github.com/sfewer-r7/CVE-2026-123007 (commit `ebff45f1b52e70f135fcdb70e3eb334095680fd3`), research at https://www.rapid7.com/blog/post/ve-cve-2026-123007-critical-nginx-http-2-integer-underflow-leads-to-rce-fixed/

What it is: a full unauthenticated remote-code-execution chain. It grooms the heap, defeats ASLR through a memory disclosure, reclaims an object, and dispatches a libc callback, ending in command execution as the nginx worker.

How it is gated: the chain is build-profile-gated. It ships SHA-256-pinned "golden" profiles only for nginx 1.31.6 and 1.31.8 on Debian 13 / glibc 2.41, backend `x86-64-glibc-evex-v1`, and it fails closed. Before any bulk traffic its loader verifies TLS/ALPN, the ordered HTTP/2 SETTINGS, Range behavior, the HPACK `server` value, the response-size bucket, and then the profiled image signature and libc arena offsets. A banner that matches no profile, for example `nginx/1.18.0 (Ubuntu)`, is refused after only the cheap benign preflight. A clean RCE against a non-profiled build is therefore zero by construction, not merely unlikely.

How reliable it is: the authors state it is suitable only against a freshly started single-worker Docker container, and will likely fail against a server with multiple concurrent clients, a "messy" heap from prior requests, insufficient bandwidth for the large transfer, or any network proxying that alters its HTTP/2 frames. A profile cannot fix those: it cannot preserve the physical output backlog through a proxy or TLS terminator, cannot make different connections reach the same load-balanced backend, and cannot guarantee an auxiliary socket lands on the selected worker.

Licensing: the upstream repository carries no license file at the tested revision. It is not vendored here. Review the upstream terms before copying or modifying it.

What I did with it: I reproduced it once, on 2026-11-21, in a disposable `nginx:1.31.8` container I own (run from a `python:3.10` container, native streamer recompiled from source, AVX-512 host). It executed a command as the nginx worker (marker `/tmp/pwn-realrun-01`, uid/gid 101:101) and the worker then crashed on a double-free (signal 6). A single run, loopback / own container only, never against a third party, and never against the patched 1.31.9. Evidence: the public repo's `RCE-CONFIRMED.md` and run log.

## Censys-Research — the lab accounting suite

Reference: https://github.com/Censys-Research/nginx2root

What it is: a lab reproduction suite. Its compact `h2c_flow_control_test.py` detects the flow-control over-credit (the accounting error) only, not code execution, and it is loopback-gated in code: the host argument must be a numeric loopback address. The authors state plainly that a positive result is not proof that a remote system is exploitable.

What I added to it: an independent calibration, now contributed back and preserved in the public `oflavioc/nginx2root` repository.
- A 72-cell matrix (7 vulnerable versions times 3 worker counts times 3 heap states, plus a 1.31.9 control), 72 of 72 cells matching expectation. Worker count and heap pressure made no difference to the accounting outcome.
- The `upstream-short` false-negative trap: when the response is too small to leave at least 4 MiB queued, even a vulnerable server correctly rejects the 4 MiB WINDOW_UPDATE, because the attack precondition was never met, not because it is patched. A scanner must measure the queued-byte lower bound before trusting a negative.
- A client classification defect: the compact client prints later-stage headings unconditionally and exits zero on some non-confirmed paths, which mislabels a patched early-close as "INCONCLUSIVE". The proof is the PING-ACK on a corrupted window, never the client exit code.

## Mine — calibration, not a new bug

I found no novel vulnerability. The patch works. My contribution is calibration and detection honesty.

- Independent reproduction of the accounting over-credit across eight builds (1.30.0, 1.30.6, 1.31.0, 1.31.5, 1.31.6, 1.31.7, 1.31.8, and 1.31.9 as a clean rejecting control).
- The banner-is-non-discriminating finding. Ubuntu ships the fix (USN-9159-1) without changing the base version string, so `1.18.0-6ubuntu14.24` (patched) and `1.18.0-6ubuntu14` (pre-patch) both present the identical `nginx/1.18.0 (Ubuntu)` banner and byte-identical HTTP/2 SETTINGS, yet behave oppositely on the loopback oracle (pre-patch and upstream 1.18.0 stall; the patched backport TCP-resets). Banner, version, ALPN, and SETTINGS are all non-discriminating. Only the on-host package revision, or an authorized active differential in a lab you control, can resolve patch status.
- A benign, ROE-safe fingerprint (one TLS handshake plus one GET per host) that classifies CANDIDATE versus not-affected and bakes in the backport caveat. It is in the public repository and the gist.
- Three ways a probe pipeline gets the wrong answer: a short response hides a vulnerable server (false negative), a patched server's ambiguous classification can read as a detection (false positive), and proxied serving breaks the differential entirely.
- A single genuine reproduction of the Rapid7 RCE (2026-11-21) in my own disposable container, confirming the public chain's command-execution-plus-worker-crash impact on a matched 1.31.8 build. One run, not a weaponization.
- The TLS-transport limitation: my single-connection TLS adaptation does not discriminate patched from vulnerable in any tested configuration (false positive with large receive buffers while draining; false negative with a zero-window / stop-reading discipline), while cleartext h2c separates them. The positive signature is a PING-ACK without GOAWAY, which is connection liveness, not a verdict; the server-side cause is not established. An earlier "production fronting" reading of inconclusive TLS results was withdrawn.

## Caveats that govern any live use

- Profile-gating means the public RCE will not fire against a build it has no profile for. On such a build the only version-wide primitive is the crash.
- The crash is a worker SIGSEGV, which is a denial of service. Against a host you do not own that is an irreversible-availability red line. Do not fire it at anything you do not own.
- There is no benign remote distinguisher between patched and unpatched. The underflowed counter is send-side and never advertised, so it only becomes observable at the instant it would corrupt memory.
- Because of the backport, a banner in the affected range is a candidate, never a confirmation. A banner above the fixed version is a reliable negative.
- Coordinated-disclosure note: a hardening heads-up for two unverified affected candidate hosts was sent to the asset owner's vulnerability-report channel on 2026-11-21. The 90-day coordination window applies. No host names appear in any public artifact.

## ROE and ethics

No RCE, memory-corruption, crash, or high-volume test was performed against any third-party system: the Rapid7 chain ran only against my own disposable container. The only active contact with a third-party host was the benign NginxN accounting-differential probe (a single read-only HTTP/2 connection) run against the two NASA candidate hosts, which returned inconclusive. The accounting oracles and the RCE reproduction ran only against local containers I control.
