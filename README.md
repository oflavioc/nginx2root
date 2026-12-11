<p align="center">
  <img src="docs/banner.png" alt="nginx2root — Segurança Descomplicada · CVE-2026-123007 + siblings" width="880">
</p>

# <img src="docs/logo.png" alt="" width="34" align="top"> nginx2root

I built this to answer three questions about the nginx2root CVEs honestly, without
hype and without shipping a weapon: **am I exposed, is my fix real, and how bad is
this actually?** It's a defensive, research-first toolkit — calibration, detection,
and a lab you can rerun yourself. _Segurança Descomplicada._

[![CI](https://github.com/oflavioc/nginx2root/actions/workflows/test.yml/badge.svg)](https://github.com/oflavioc/nginx2root/actions/workflows/test.yml) ![CVE](https://img.shields.io/badge/CVE-2026--123007-9.2_Critical-red) ![siblings](https://img.shields.io/badge/siblings-4_CVEs-orange) ![License](https://img.shields.io/badge/license-Apache--2.0-blue) ![Scope](https://img.shields.io/badge/scope-research_%2F_defensive-green) ![no-exploit-vendored](https://img.shields.io/badge/exploit-not_vendored-green)

> **New to this? Start here:** [**intel/NGINX2ROOT-5CVE-MATRIX.md**](intel/NGINX2ROOT-5CVE-MATRIX.md)
> — the five CVEs, what each one needs to be reachable, and how to triage them, in about five minutes.
> **Just want to know if you're exposed?** Run [`scanner/`](scanner/) — it answers in three values and never calls a patch from a banner.

> **Scope, up front.** This is research and defense. I vendor **no exploit code**.
> The full RCE chain for CVE-2026-123007 belongs to **Rapid7 / Stephen Fewer** and I
> only link to it. My accounting probe (`nginxn.py probe`) sends crafted HTTP/2
> flow-control frames, but it corrupts nothing and runs nothing — its output is a
> liveness *signature*, not a patch verdict. The Tier-3 `nginxn.py exploit` wrapper
> fetches Rapid7's chain at runtime (never bundled), crashes a worker even in a lab,
> and is loopback/allow-list gated and fails closed — there is **no safe remote use**.
> Run anything active only where you're authorized to. See [SECURITY.md](SECURITY.md).

## Attribution, before anything else

Provenance is the whole point of this repo, so I put it first.

| Work | Whose it is | How I use it |
|---|---|---|
| Full unauthenticated RCE chain (CVE-2026-123007) | Rapid7 / Stephen Fewer | linked only; orchestrated (never bundled) by `nginxn.py exploit` for an owned lab |
| Compact cleartext-h2c accounting PoC + lab repros | Censys-Research (Apache-2.0) | the basis of my `nginxn.py probe` differential; their evidence stays theirs |
| Disclosure / discovery | Wiz, Ikotas Labs, Metnir, Rapid7, Xint / Theori | credited in [`intel/`](intel/) |
| Calibration, the backport finding, the benign fingerprint, the three-valued detector, the from-source confirmation | mine (Flavio Costa, [@oflavioc](https://github.com/oflavioc)) | this repository |

Nothing here passes off another team's lab run as mine. The details are in [NOTICE](NOTICE).

## What nginx2root is

It's the umbrella name for **five independent memory-corruption bugs** in nginx,
disclosed on 2026-11-18 and all fixed in **1.30.7 / 1.31.9**. Each one is only
reachable when a specific feature is turned on. The flagship, **CVE-2026-123007**,
is an **HTTP/2 flow-control integer underflow**: when a stream is reset with data
still queued, nginx refunds the unsent allowance into `send_window` without
counting the queued bytes, so the window can be credited past
`NGX_HTTP_V2_MAX_WINDOW`; a later unsigned subtraction wraps to a huge value, and
that's the underflow that turns into a heap out-of-bounds write. The "2root" is
Rapid7's: they chained the nginx worker RCE with a separate kernel bug to land on
host root.

## What I actually found

I went looking for the honest version of the impact, not the headline one.

**The patch is real, and I confirmed it at the source.** Diffing `release-1.31.8`
against `release-1.31.9` shows both HTTP/2 fixes exactly: the new `send_queued` term
in the WINDOW_UPDATE bound check (123007), and `ngx_reusable_connection(c, 0)` in
`ngx_http_v2_create_stream()` (123633). I wrote it up in
[`intel/PATCH-CONFIRMATION.md`](intel/PATCH-CONFIRMATION.md).

**The RCE is real but narrow.** Rapid7's chain genuinely executes code unauthenticated
— but only against a freshly started local Docker `nginx:1.31.8`, tied to golden
build profiles (1.31.6 / 1.31.8 on Debian 13), dependent on AVX-512, and needing on
the order of 119 GiB of traffic. Point it at a build it wasn't profiled for and the
clean RCE is gone; what's left, version-wide, is a worker crash.

**Nobody's been caught using it in the wild, and it isn't in CISA KEV** (as of late
November 2026). Plenty of fake "PoC" repos showed up on disclosure day — I'd treat
any non-Rapid7 exploit as untrusted until you've read it line by line.

So the realistic near-term risk is **availability** (a crashed worker) plus the
memory-safety exposure. Turn-key unauthenticated RCE against stock builds is not
today's reality. Patch anyway — **1.30.7 / 1.31.9**.

## The lab, and why the probe won't verdict for you

I built **both** versions from the public source tags — minimal, cleartext h2c, no
Docker, no TLS — and ran the accounting probe against each on an isolated loopback
lab. The full record, with binary SHA-256s, is in
[`lab/evidence/OUR-LAB-EVIDENCE.json`](lab/evidence/OUR-LAB-EVIDENCE.json).

| Config | Mode | 1.31.8 (vuln) | 1.31.9 (patched) | Discriminates? |
|---|---|---|---|---|
| default buffers | draining | OVER-CREDIT | OVER-CREDIT | no (false positive on patched) |
| default buffers | zerowin | OVER-CREDIT | OVER-CREDIT | no (false positive on patched) |
| `sndbuf=16k` | zerowin | NO OVER-CREDIT | NO OVER-CREDIT | no (false negative on vuln) |

That's the point, not a bug in the tool. On a fast loopback the kernel drains the
socket, so too few bytes stay queued at the reset for the over-credit to separate
the two builds — and if I tighten the send buffer to force the queue, I starve the
precondition instead. The signal is **precondition-sensitive**: it tells you the
connection is alive and reachable, never whether it's patched. That's exactly why I
calibrate the queued-byte lower bound and always run a known-patched control on the
same transport. Rerun it yourself with `./lab/run_differential.sh`.

## Detection that refuses to guess

Banners lie — distro backports keep the old version string after patching, and the
counter the fix touches is internal, send-side state that never goes on the wire. So
[`scanner/nginx2root_scan.py`](scanner/nginx2root_scan.py) never turns a banner into
a verdict. For each CVE it answers one of three things —
**`VULNERABLE-CANDIDATE`**, **`NOT-AFFECTED`**, or **`UNKNOWN`** (the honest default)
— from two angles:

- **remote** — only what an unauthenticated client can see (ALPN h2, Alt-Svc h3, the
  banner version). CVEs that need an upstream, resolver, mirror, or mail stay
  `UNKNOWN` on purpose.
- **onhost** — reads `nginx -V` and `nginx -T` to work out which CVEs your config
  actually exposes. This is the view I trust; confirm the patch itself with the
  package revision.

I validated it against my own from-source builds: 1.31.8 with http2 →
`123007 VULNERABLE-CANDIDATE`, everything else `NOT-AFFECTED`; 1.31.9 →
`NOT-AFFECTED` across the board (see [`lab/evidence/scanner-onhost-*.json`](lab/evidence/)).

## Where things are

- [`intel/NGINX2ROOT-5CVE-MATRIX.md`](intel/NGINX2ROOT-5CVE-MATRIX.md) — the five CVEs, conditions, mitigations, PoC status. Start here.
- [`intel/PATCH-CONFIRMATION.md`](intel/PATCH-CONFIRMATION.md) — my source-level diff proof (123007 + 123633).
- [`scanner/`](scanner/) — the three-valued detector (remote + on-host) across all five CVEs.
- [`nginxn.py`](nginxn.py) — the toolkit: `fingerprint` (benign) / `probe` (the h2c differential) / `exploit` (lab-only, fail-closed).
- [`lab/`](lab/) — one-command from-source reproduction (`run_differential.sh`) and my evidence.
- [`evidence/`](evidence/) — my earlier first-party artifacts (pcaps, backport proof).
- [`DIFFERENCES.md`](DIFFERENCES.md) — how Rapid7's, Censys's, and my work relate and differ, with every caveat in one place.
- [`RUN.md`](RUN.md) — reproducing in an isolated lab via runtime fetch, no bundled exploit.
- [`third_party/`](third_party/) — the upstream work I reference, by repo and commit. Nothing redistributed.

## Tests & CI

`bash test.sh` runs the local gate (Python stdlib only; the lab and probe tiers need
`git`, `gcc`, `make`). CI runs the non-lab gate on every push and PR:

1. A scanner self-check — three-valued classification against captured `nginx -V` / `-T` fixtures (vuln → candidate, patched → not-affected).
2. A source-diff guard — the archived `release-1.31.8 → release-1.31.9` HTTP/2 patch still carries the `send_queued` and `ngx_reusable_connection` fixes.

`lab/run_differential.sh` builds nginx from source, so I keep it as periodic
validation rather than part of the blocking gate.

## Credits & license

- **Disclosure / research:** Wiz Research, Ikotas Labs, Metnir, Rapid7 (Stephen Fewer), Xint / Theori. F5/nginx advisories, 2026-11-18.
- **The RCE chain I reference (not bundled):** [sfewer-r7/CVE-2026-123007](https://github.com/sfewer-r7/CVE-2026-123007).
- **The accounting PoC I build on:** [Censys-Research/nginx2root](https://github.com/Censys-Research/nginx2root) (Apache-2.0).
- **Apache-2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE). The calibration, the three-valued detector, the source-level confirmation, the from-source lab, and the docs are my own work.
