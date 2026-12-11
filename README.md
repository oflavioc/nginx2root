<p align="center">
  <img src="docs/banner.svg" alt="nginx2root — Segurança Descomplicada · CVE-2026-123007 + siblings" width="880">
</p>

# <img src="docs/logo.svg" alt="" width="34" align="top"> nginx2root

**Independent calibration, detection, and lab confirmation for the nginx2root
vulnerability set (CVE-2026-123007 and siblings) — _Segurança Descomplicada_.**
A **defensive, research-oriented** toolkit: it helps teams **identify** whether they
are exposed, **confirm** patch state honestly, and **reason** about real impact —
without shipping a weapon.

[![CI](https://github.com/oflavioc/nginx2root/actions/workflows/test.yml/badge.svg)](https://github.com/oflavioc/nginx2root/actions/workflows/test.yml) ![CVE](https://img.shields.io/badge/CVE-2026--123007-9.2_Critical-red) ![siblings](https://img.shields.io/badge/siblings-4_CVEs-orange) ![License](https://img.shields.io/badge/license-Apache--2.0-blue) ![Scope](https://img.shields.io/badge/scope-research_%2F_defensive-green) ![no-exploit-vendored](https://img.shields.io/badge/exploit-not_vendored-green)

> **🐣 Never heard of it? Start here:** [**intel/NGINX2ROOT-5CVE-MATRIX.md**](intel/NGINX2ROOT-5CVE-MATRIX.md)
> — the five CVEs, what each one needs to be reachable, and how to triage them. 5 minutes.
> **Is it hype? Am I exposed?** → run [`scanner/`](scanner/) (three-valued, never a verdict from a banner).

> **Scope notice.** This project is **research and defense**: it contains **no
> vendored exploit code**. The full RCE chain for CVE-2026-123007 is **Rapid7 /
> Stephen Fewer's** public work and is referenced by link only. The accounting
> probe (`nginxn.py probe`) sends crafted HTTP/2 flow-control frames but **corrupts
> nothing and executes nothing** — its output is a liveness *signature*, never a
> patch verdict. The Tier-3 `nginxn.py exploit` orchestration fetches Rapid7's
> chain at runtime (not vendored), is **worker-crashing even in a lab**, and is
> **loopback/allow-list gated and fails closed** — there is **no safe remote use**.
> Use only on systems you are authorized to test. See [SECURITY.md](SECURITY.md).

Based on the public disclosure and crediting **[Rapid7 / Stephen Fewer](https://github.com/sfewer-r7/CVE-2026-123007)**
(RCE chain) and **[Censys-Research](https://github.com/Censys-Research/nginx2root)**
(Apache-2.0, compact h2c accounting PoC). Patch mechanism grounded in the upstream
nginx source diff `release-1.31.8 → release-1.31.9`.

---

## Attribution up front (because provenance is the point)

| Work | Owner | Used here as |
|---|---|---|
| Full unauthenticated RCE chain (CVE-2026-123007) | Rapid7 / Stephen Fewer | referenced by link; orchestrated (not vendored) by `nginxn.py exploit` for owned-lab use only |
| Compact cleartext-h2c accounting PoC + lab repros | Censys-Research (Apache-2.0) | basis of the `nginxn.py probe` differential; their evidence stays theirs |
| Disclosure / discovery | Wiz, Ikotas Labs, Metnir, Rapid7, Xint / Theori | credited in [`intel/`](intel/) |
| Calibration, backport finding, benign fingerprint, three-valued detector, from-source lab confirmation | **this repository (Flavio Costa, [@oflavioc](https://github.com/oflavioc))** | our contribution |

No evidence here represents another team's lab run as ours. See [NOTICE](NOTICE).

## What nginx2root is (in one paragraph)

"nginx2root" is the umbrella name for **five independent memory-corruption flaws**
in nginx, disclosed 2026-11-18 and all fixed in **1.30.7 / 1.31.9**. Each is
reachable only when a specific feature is enabled. The flagship,
**CVE-2026-123007**, is an **HTTP/2 flow-control integer underflow**: when a stream
is reset with data still queued, nginx refunds the unsent allowance into
`send_window` without accounting for the queued bytes, so the counter can be
credited past `NGX_HTTP_V2_MAX_WINDOW`; a later unsigned subtraction then wraps to
a huge value — the underflow that becomes a heap out-of-bounds write. The name
comes from Rapid7 chaining the nginx worker RCE with a separate kernel flaw to
reach host root.

## What the sources actually show (honest impact)

- ✅ **Patch confirmed by us at source level.** Diffing `release-1.31.8 →
  release-1.31.9` shows both HTTP/2 fixes exactly: the new `send_queued` term in
  the WINDOW_UPDATE bound check (123007) and `ngx_reusable_connection(c, 0)` in
  `ngx_http_v2_create_stream()` (123633). See
  [`intel/PATCH-CONFIRMATION.md`](intel/PATCH-CONFIRMATION.md).
- ⚠️ **RCE is real but narrow.** Rapid7's public chain demonstrates unauthenticated
  code execution — but only against a freshly started local Docker `nginx:1.31.8`,
  **build-profile-gated** (golden profiles for 1.31.6 / 1.31.8 on Debian 13), **AVX-512
  dependent**, needing ~119 GiB of traffic. Against a non-profiled build the
  version-wide primitive is a **worker crash (DoS)**, not clean RCE.
- 🚫 **No in-the-wild exploitation; not in CISA KEV** (as of late Nov 2026). Multiple
  **fake PoC** repos appeared on disclosure day — treat any non-Rapid7 "exploit" as
  untrusted until audited.

**Honest summary:** the realistic near-term risk is **availability** (worker crash)
plus the memory-safety exposure; generic unauthenticated RCE against stock builds is
**not** a turn-key reality. **Patch anyway** — 1.30.7 / 1.31.9.

## Lab validation (what we actually ran)

We built **both** versions from the public source tags (minimal, cleartext h2c, no
Docker, no TLS) and ran the accounting probe on an isolated loopback lab. Full
record + SHA-256s: [`lab/evidence/OUR-LAB-EVIDENCE.json`](lab/evidence/OUR-LAB-EVIDENCE.json).

| Config | Mode | 1.31.8 (vuln) | 1.31.9 (patched) | Discriminates? |
|---|---|---|---|---|
| default buffers | draining | OVER-CREDIT | OVER-CREDIT | no (false positive on patched) |
| default buffers | zerowin | OVER-CREDIT | OVER-CREDIT | no (false positive on patched) |
| `sndbuf=16k` | zerowin | NO OVER-CREDIT | NO OVER-CREDIT | no (false negative on vuln) |

**The lesson, not a failure:** on a fast loopback the kernel drains the socket, so
too few bytes stay queued at the RST for the over-credit to separate the builds;
tighten the send buffer and the precondition starves instead. The probe signal is
**precondition-sensitive** — a liveness **signature**, never a patch verdict. This
is *why* you calibrate the queued-byte lower bound and always run a known-patched
control on the same transport. Reproduce it yourself: `./lab/run_differential.sh`.

## Three-valued detection (and the proof)

Banners lie: distro backports keep the version string after patching, and the fixed
counter is internal send-side state never put on the wire. So
[`scanner/nginx2root_scan.py`](scanner/nginx2root_scan.py) never turns a banner into
a verdict. Every per-CVE answer is **`VULNERABLE-CANDIDATE`**, **`NOT-AFFECTED`**, or
**`UNKNOWN`** (the honest default), across two views:

- **remote** — what an unauthenticated client can observe (ALPN h2, Alt-Svc h3,
  banner version). CVEs needing upstream/resolver/mirror/mail stay `UNKNOWN` by design.
- **onhost** — parses `nginx -V` + `nginx -T` to decide which CVEs the config
  actually exposes (the authoritative view; confirm patch with the package revision).

Validated against our from-source builds: 1.31.8 (http2) → `123007 VULNERABLE-CANDIDATE`,
rest `NOT-AFFECTED`; 1.31.9 → all `NOT-AFFECTED` (see
[`lab/evidence/scanner-onhost-*.json`](lab/evidence/)).

## Repository map

- [`intel/NGINX2ROOT-5CVE-MATRIX.md`](intel/NGINX2ROOT-5CVE-MATRIX.md) — the five CVEs, conditions, mitigations, PoC status (start here).
- [`intel/PATCH-CONFIRMATION.md`](intel/PATCH-CONFIRMATION.md) — our source-level diff proof (123007 + 123633).
- [`scanner/`](scanner/) — the **three-valued** detector (remote + on-host views) across all five CVEs.
- [`nginxn.py`](nginxn.py) — the unified toolkit: `fingerprint` (benign) / `probe` (h2c differential) / `exploit` (lab-only orchestration, fail-closed).
- [`lab/`](lab/) — one-command from-source reproduction (`run_differential.sh`) + **our** evidence.
- [`evidence/`](evidence/) — earlier first-party lab artifacts (pcaps, backport proof).
- [`DIFFERENCES.md`](DIFFERENCES.md) — how Rapid7 / Censys / this work relate and differ, every caveat in one place.
- [`RUN.md`](RUN.md) — reproducing in an isolated lab via runtime fetch (no vendored exploit).
- [`third_party/`](third_party/) — referenced upstream work, by repo + commit; nothing redistributed.

## Tests & CI

`bash test.sh` runs the local gate (Python stdlib only; the lab/probe tiers need
`git`, `gcc`, `make`). CI runs the non-lab gate on every push/PR:

1. `scanner/nginx2root_scan.py` self-check — three-valued classification on captured `nginx -V`/`-T` fixtures (vuln → candidate, patched → not-affected).
2. Source-diff guard — the archived `release-1.31.8 → release-1.31.9` HTTP/2 patch still contains the `send_queued` and `ngx_reusable_connection` fixes.

`lab/run_differential.sh` (builds nginx from source) is periodic validation, outside
the blocking gate.

## Credits & license

- **Disclosure / research:** Wiz Research, Ikotas Labs, Metnir, Rapid7 (Stephen Fewer), Xint / Theori. F5/nginx advisories, 2026-11-18.
- **RCE chain this project references (not vendored):** [sfewer-r7/CVE-2026-123007](https://github.com/sfewer-r7/CVE-2026-123007).
- **Accounting PoC this project builds on:** [Censys-Research/nginx2root](https://github.com/Censys-Research/nginx2root) (Apache-2.0).
- **Apache-2.0.** See [LICENSE](LICENSE) and [NOTICE](NOTICE). The calibration, three-valued detector, source-level confirmation, from-source lab, and docs are original contributions.
