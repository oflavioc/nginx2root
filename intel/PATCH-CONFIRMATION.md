# Source-level patch confirmation (our analysis)

We cloned the upstream nginx source and diffed `release-1.31.8` (vulnerable)
against `release-1.31.9` (fixed), limited to the HTTP/2 module. The full diff is
archived at [`../lab/evidence/nginx-1.31.8-to-1.31.9-http2.patch`](../lab/evidence/nginx-1.31.8-to-1.31.9-http2.patch).
Two hunks are the fixes for the two HTTP/2 CVEs. This is ground truth derived by
us from the vendor source — independent of any third-party write-up.

## CVE-2026-123007 — the `send_window` over-credit

`src/http/v2/ngx_http_v2.h` gains a new field on the connection struct:

```c
     size_t                           send_window;
+    size_t                           send_queued;
     size_t                           recv_window;
```

`ngx_http_v2_state_window_update()` in `src/http/v2/ngx_http_v2.c` changes its
bound check to account for bytes queued-but-not-yet-sent:

```c
-    if (window > NGX_HTTP_V2_MAX_WINDOW - h2c->send_window) {
+    if (window > NGX_HTTP_V2_MAX_WINDOW - h2c->send_window - h2c->send_queued) {
```

**Why this is the bug.** When a stream is reset while its response data is still
queued, the cleanup path refunds the unsent allowance back into `send_window`.
Pre-patch, nothing tracked that queued amount separately, so the refund could push
the effective credit past `NGX_HTTP_V2_MAX_WINDOW`. The subsequent unsigned
subtraction in the window check then wraps to a huge positive value, so later
WINDOW_UPDATE frames are accepted without limit — the integer underflow (CWE-191)
that downstream becomes a heap out-of-bounds write. The fix carries `send_queued`
through the accounting so the refund can no longer over-credit.

## CVE-2026-123633 — connection kept on the reusable list

Same commit, `ngx_http_v2_create_stream()`:

```c
     h2c->processing++;

+    ngx_reusable_connection(h2c->connection, 0);
+
     if (h2c->connection->read->timer_set) {
```

**Why this is the bug.** Pre-patch, once a request stream begins processing the
connection is still marked reusable, so nginx may select it for closure while a
request is in flight — the use-after-free Wiz described. The fix removes the
connection from the reusable list the moment a stream is created.

## What the diff does NOT contain

The other three nginx2root CVEs (123634 resolver, 121810 HTTP/3, 113425 mail
proxy) live in different modules and are not in this HTTP/2 diff. The same 1.31.9
release fixes them; confirming those at source level would require diffing
`ngx_resolver.c`, `ngx_http_v3_*`, and `ngx_mail_proxy_module.c` respectively.

## Takeaway for detection

The fixed counter (`send_queued`) is internal, send-side state. It is never put on
the wire, which is exactly why no benign remote probe can read patch status: the
difference between 1.31.8 and 1.31.9 is invisible until the moment the pre-patch
build would over-credit. This is the source-level reason the scanner in this repo
returns *unknown* rather than a verdict for anything it cannot check on-host.
