#!/usr/bin/env bash
set -euo pipefail
SRC=/home/claude/work/nginxsrc
cd "$SRC"
build_one () {
  local tag="$1" ; local name="$2"
  local wt="/home/claude/work/wt-$name"
  rm -rf "$wt"
  git worktree add -f "$wt" "$tag" >/dev/null 2>&1
  cd "$wt"
  ./auto/configure \
    --prefix="$wt/_inst" \
    --with-http_v2_module \
    --without-http_rewrite_module \
    --without-http_gzip_module \
    --without-http_fastcgi_module \
    --without-http_uwsgi_module \
    --without-http_scgi_module \
    --without-http_memcached_module \
    --without-mail_pop3_module \
    --without-mail_imap_module \
    --without-mail_smtp_module \
    --with-cc-opt='-O2' >/tmp/conf-$name.log 2>&1
  make -j2 >/tmp/make-$name.log 2>&1
  make install >>/tmp/make-$name.log 2>&1
  echo "built $name ($tag): $("$wt/_inst/sbin/nginx" -v 2>&1)"
}
build_one release-1.31.8 vuln
build_one release-1.31.9 patched
echo "ALL_BUILDS_DONE"
