#!/usr/bin/env bash
# nginx2root regression gate. Non-lab tiers only (Python stdlib + grep; no Docker).
# The from-source lab (lab/run_differential.sh) is periodic validation, run separately.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
fail=0
pass() { echo "  PASS: $1"; }
die()  { echo "  FAIL: $1"; fail=1; }

echo "[tier 1] scanner self-check (three-valued classification on fixtures)"
check() {  # check <v-file> <cve> <expected-status>
  python3 -I - "$@" <<'PY'
import json, subprocess, sys
vf, cve, want = sys.argv[1], sys.argv[2], sys.argv[3]
out = subprocess.run([sys.executable, "-I", "scanner/nginx2root_scan.py", "onhost",
                      "--v-file", vf, "--t-file", "lab/evidence/vuln-nginx-T.txt", "--json"],
                     capture_output=True, text=True).stdout
d = json.loads(out)
got = next(r["status"] for r in d["cves"] if r["cve"] == cve)
sys.exit(0 if got == want else 1)
PY
}
check lab/evidence/vuln-nginx-V.txt    CVE-2026-123007 VULNERABLE-CANDIDATE \
  && pass "1.31.8 http2 -> 123007 VULNERABLE-CANDIDATE" \
  || die  "1.31.8 did not classify 123007 as candidate"
check lab/evidence/vuln-nginx-V.txt    CVE-2026-123633 NOT-AFFECTED \
  && pass "1.31.8 no-upstream -> 123633 NOT-AFFECTED" \
  || die  "1.31.8 misclassified 123633"
check lab/evidence/patched-nginx-V.txt CVE-2026-123007 NOT-AFFECTED \
  && pass "1.31.9 -> 123007 NOT-AFFECTED" \
  || die  "patched 1.31.9 did not classify 123007 as not-affected"

echo "[tier 2] source-diff guard (archived patch still carries both HTTP/2 fixes)"
PATCH="lab/evidence/nginx-1.31.8-to-1.31.9-http2.patch"
grep -q 'send_queued' "$PATCH" \
  && pass "123007 fix present (send_queued term)" \
  || die  "send_queued term missing from archived patch"
grep -q 'ngx_reusable_connection' "$PATCH" \
  && pass "123633 fix present (ngx_reusable_connection)" \
  || die  "ngx_reusable_connection missing from archived patch"

echo "[tier 3] scanner imports cleanly"
python3 -I -c "import ast,sys; ast.parse(open('scanner/nginx2root_scan.py').read()); print('  PASS: scanner parses')" || die "scanner syntax error"

echo
if [ "$fail" -eq 0 ]; then echo "OVERALL: PASS"; else echo "OVERALL: FAIL"; fi
exit "$fail"
