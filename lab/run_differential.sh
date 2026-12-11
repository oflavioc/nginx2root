#!/usr/bin/env bash
# Reproduce our lab evidence: build vulnerable (1.31.8) + patched (1.31.9) nginx
# from source, serve a Range-capable resource over cleartext h2c on loopback, and
# run the accounting probe (nginxn.py) against both. No TLS, no Docker, loopback only.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
WORK="${WORK:-/tmp/nginx2root-lab}"
mkdir -p "$WORK/docroot" "$WORK/logs"
head -c 8388608 /dev/urandom > "$WORK/docroot/big.bin"

# 1) build both tags (needs: git, gcc, make, zlib/pcre2 headers)
if [ ! -x "$WORK/wt-vuln/_inst/sbin/nginx" ] || [ ! -x "$WORK/wt-patched/_inst/sbin/nginx" ]; then
  [ -d "$WORK/nginxsrc/.git" ] || git clone --filter=blob:none --no-checkout https://github.com/nginx/nginx.git "$WORK/nginxsrc"
  for pair in "release-1.31.8 vuln" "release-1.31.9 patched"; do
    set -- $pair; tag=$1; name=$2; wt="$WORK/wt-$name"
    rm -rf "$wt"; git -C "$WORK/nginxsrc" worktree add -f "$wt" "$tag"
    ( cd "$wt" && ./auto/configure --prefix="$wt/_inst" --with-http_v2_module \
        --without-http_rewrite_module --without-http_gzip_module >/dev/null && make -j2 >/dev/null && make install >/dev/null )
  done
fi

# 2) serve both over cleartext h2c
for pair in "vuln 8080" "patched 8090"; do
  set -- $pair; name=$1; port=$2
  cat > "$WORK/$name.conf" <<CONF
worker_processes 1; daemon on; pid $WORK/$name.pid;
error_log $WORK/logs/$name-error.log info; events { worker_connections 256; }
http { access_log off; server { listen 127.0.0.1:$port http2; root $WORK/docroot; location / {} } }
CONF
  "$WORK/wt-$name/_inst/sbin/nginx" -c "$WORK/$name.conf" -p "$WORK/" 2>/dev/null || true
done
sleep 1

# 3) run the accounting probe (and the 3-valued scanner) against both
for pair in "vuln 8080" "patched 8090"; do
  set -- $pair; name=$1; port=$2
  echo "=== $name ($port) :: probe (draining) ==="
  python3 -I "$ROOT/nginxn.py" probe --host 127.0.0.1 --port "$port" --path /big.bin --no-tls --mode draining | grep '>>>' || true
  "$WORK/wt-$name/_inst/sbin/nginx" -c "$WORK/$name.conf" -p "$WORK/" -T 2>/dev/null > "$WORK/$name-T.txt" || true
  "$WORK/wt-$name/_inst/sbin/nginx" -c "$WORK/$name.conf" -p "$WORK/" -V 2>  "$WORK/$name-V.txt" || true
  echo "--- scanner onhost ---"
  python3 -I "$ROOT/scanner/nginx2root_scan.py" onhost --v-file "$WORK/$name-V.txt" --t-file "$WORK/$name-T.txt" | grep -E 'CVE-2026|STATUS'
done

# 4) stop
for name in vuln patched; do "$WORK/wt-$name/_inst/sbin/nginx" -c "$WORK/$name.conf" -p "$WORK/" -s stop 2>/dev/null || true; done
echo "done. expected: both probes report OVER-CREDIT (precondition-sensitive, NOT a verdict);"
echo "scanner: vuln -> 123007 VULNERABLE-CANDIDATE; patched -> all NOT-AFFECTED. See lab/evidence/."
