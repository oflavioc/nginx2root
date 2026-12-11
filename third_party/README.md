# Third-party work (referenced, not redistributed)

Nothing in this directory or repository vendors upstream exploit code. Both projects below are referenced by repository and commit so this record stays reproducible without redistributing code I do not own.

## Rapid7 / Stephen Fewer — full-chain RCE proof of concept

- Repository: https://github.com/sfewer-r7/CVE-2026-123007
- Tested commit: `ebff45f1b52e70f135fcdb70e3eb334095680fd3`
- Research: https://www.rapid7.com/blog/post/ve-cve-2026-123007-critical-nginx-http-2-integer-underflow-leads-to-rce-fixed/

The upstream repository contains no license file at the tested revision. It is not vendored here, and no license to it is granted or implied. Review the upstream terms before copying or modifying it. For my authorized isolated-lab reproduction (2026-11-21, against my own disposable `nginx:1.31.8` container), the upstream source was used without modification and its native streamer was compiled from the supplied source.

## Censys-Research — lab accounting reproduction suite

- Repository: https://github.com/Censys-Research/nginx2root

Its compact test is accounting-only and loopback-gated. My calibration additions are contributed back and preserved in the public `oflavioc/nginx2root` repository.
