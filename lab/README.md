# Lab — from-source confirmation (our own evidence)

Reproducible, Docker-free, TLS-free, loopback-only confirmation of the
CVE-2026-123007 accounting behaviour, built from the public nginx source tags.

## One command

```sh
./run_differential.sh      # builds 1.31.8 + 1.31.9, serves h2c, probes + scans both
```

Requirements: `git`, `gcc`, `make`, and zlib/pcre2 headers. Builds a minimal nginx
(`--with-http_v2_module`, no TLS needed for cleartext h2c). Serves an 8 MiB
Range-capable resource on `127.0.0.1:8080` (vuln 1.31.8) and `:8090`
(patched 1.31.9).

## What we found (and why it matters)

Full record: [`evidence/OUR-LAB-EVIDENCE.json`](evidence/OUR-LAB-EVIDENCE.json).

| Config | Mode | 1.31.8 (vuln) | 1.31.9 (patched) | Discriminates? |
|---|---|---|---|---|
| default buffers | draining | OVER-CREDIT | OVER-CREDIT | no (false positive on patched) |
| default buffers | zerowin | OVER-CREDIT | OVER-CREDIT | no (false positive on patched) |
| `sndbuf=16k rcvbuf=16k` | zerowin | NO OVER-CREDIT | NO OVER-CREDIT | no (false negative on vuln) |

On a fast loopback the kernel drains the socket, so too few bytes stay queued at
the RST for the over-credit to separate the builds; tightening the send buffer
instead starves the precondition and both close early. **Neither extreme
discriminates.** That is the lesson, not a failure: the probe signal is
precondition-sensitive and is a liveness **signature**, never a patch verdict.
It does not contradict the calibrated 72/72 discriminating matrix in
`../DIFFERENCES.md` — it shows why calibrating the queued-byte lower bound and
running a known-patched control on the same transport is mandatory.

Independently, the source diff
([`evidence/nginx-1.31.8-to-1.31.9-http2.patch`](evidence/nginx-1.31.8-to-1.31.9-http2.patch))
proves 1.31.9 fixes both HTTP/2 CVEs — see `../intel/PATCH-CONFIRMATION.md`.

## Evidence files

- `OUR-LAB-EVIDENCE.json` — machine-readable summary with binary/resource SHA-256s.
- `probe-{vuln,patched}-{draining,zerowin}.txt` — verbose probe transcripts (default buffers).
- `probe-{vuln,patched}-zerowin-sndbuf16k.txt` — the tight-buffer false-negative case.
- `nginx-1.31.8-to-1.31.9-http2.patch` — the upstream HTTP/2 fix diff.
- `vuln-nginx-V.txt` / `vuln-nginx-T.txt` / `patched-nginx-V.txt` — build + config inputs.
- `scanner-onhost-{vuln,patched}-*.json` — three-valued detector output on each build.
