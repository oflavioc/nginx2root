#!/usr/bin/env python3
"""
nginx2root_scan.py -- three-valued detector for the full nginx2root set
(CVE-2026-123007, -123633, -123634, -121810, -113425).

Design principle: NEVER turn a banner into a verdict. Every per-CVE answer is one
of three values:

  VULNERABLE-CANDIDATE   version in the affected range AND the required feature is
                         present (or, remotely, cannot be ruled out)
  NOT-AFFECTED           version >= the fixed release, OR the required feature is
                         provably absent
  UNKNOWN                cannot be determined from what this view can see
                         (the honest default -- most remote answers land here)

Two views, escalating in trust:

  remote   What a client can observe without authentication: TLS/ALPN (HTTP/2),
           Alt-Svc (HTTP/3), the Server banner version, and mail-port banners.
           Upstream proxying, resolver config, mirror/SSI and auth_http are NOT
           remotely observable, so CVEs that need them stay UNKNOWN by design.

  onhost   Parses `nginx -V` (version + build) and `nginx -T` (effective config)
           to decide which CVEs the configuration actually exposes. Higher
           confidence, but the banner/build version can still be a distro backport
           (see --note); the authoritative patch check is the package revision
           (dpkg -l nginx-core / rpm -q nginx / apk info nginx).

This tool is detection only. It sends no exploit traffic and corrupts nothing.
It complements nginxn.py (fingerprint/probe/exploit) in this repository.
"""
import argparse, json, re, socket, ssl, subprocess, sys

FIXED_STABLE = (1, 30, 7)   # 1.30.x stable line fixed here
FIXED_MAIN   = (1, 31, 9)   # mainline fixed here
LAST_AFFECTED_MAIN = (1, 31, 8)

# first affected release per CVE, and which feature gates it
CVES = {
    "CVE-2026-123007": {"first": (1, 9, 5),  "feature": "http2",    "sev": "major",
                        "desc": "HTTP/2 flow-control integer underflow -> heap OOB write"},
    "CVE-2026-123633": {"first": (1, 19, 7), "feature": "http2+up", "sev": "medium",
                        "desc": "HTTP/2 connection use-after-free (upstream + low free connections)"},
    "CVE-2026-123634": {"first": (1, 13, 4), "feature": "resolver", "sev": "medium",
                        "desc": "resolver UAF (request-variable proxy_pass + mirror/SSI subrequest)"},
    "CVE-2026-121810": {"first": (1, 25, 0), "feature": "http3+up", "sev": "medium",
                        "desc": "HTTP/3 (QUIC) connection use-after-free (upstream)"},
    "CVE-2026-113425": {"first": (0, 5, 33), "feature": "mail",     "sev": "major",
                        "desc": "mail proxy auth_http use-after-free"},
}


def ver_tuple(s):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", s or "")
    return tuple(int(x) for x in m.groups()) if m else None


def version_status(v):
    """Banner/build-version patch status, BEFORE feature gating.
    Returns 'fixed', 'affected-range', or 'unknown'. The backport caveat means
    'affected-range' is never a confirmation on its own."""
    if not v:
        return "unknown"
    if v[:2] == (1, 31):
        return "fixed" if v >= FIXED_MAIN else "affected-range"
    if v[:2] == (1, 30):
        return "fixed" if v >= FIXED_STABLE else "affected-range"
    # other branches: if at/above either fix point's numeric line, call fixed;
    # otherwise affected-range is the most we can say from a version alone.
    if v > LAST_AFFECTED_MAIN:
        return "fixed"
    return "affected-range"


def classify(cve, v, feature_state):
    """feature_state: True (present), False (absent), None (unknown).
    Returns (status, confidence, why)."""
    vs = version_status(v)
    meta = CVES[cve]
    if vs == "fixed":
        return "NOT-AFFECTED", "high", f"version {'.'.join(map(str,v))} >= fixed release"
    if v and v < meta["first"]:
        return "NOT-AFFECTED", "high", f"version predates first affected {'.'.join(map(str,meta['first']))}"
    # version is in the affected range (or unknown)
    if feature_state is False:
        return "NOT-AFFECTED", "medium", "required feature provably absent"
    if feature_state is True:
        conf = "medium" if vs == "affected-range" else "low"
        note = "affected version + feature present (backport caveat: confirm package revision)"
        return "VULNERABLE-CANDIDATE", conf, note
    # feature_state unknown
    if vs == "affected-range":
        return "UNKNOWN", "low", "affected version, required feature not observable from here"
    return "UNKNOWN", "low", "version and/or feature not determinable from here"


# ------------------------------------------------------------------ remote view
def remote_features(host, port):
    """Observe what a client can see. Returns dict of feature -> True/False/None."""
    feat = {"http2": None, "http3": None, "http2+up": None, "http3+up": None,
            "resolver": None, "mail": None}
    server = None
    # ALPN h2 over TLS
    try:
        ctx = ssl._create_unverified_context(); ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection((host, port), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                feat["http2"] = (ss.selected_alpn_protocol() == "h2")
    except Exception:
        pass
    # banner + Alt-Svc (HTTP/3 advertisement) via HTTP/1.1
    try:
        ctx = ssl._create_unverified_context(); ctx.set_alpn_protocols(["http/1.1"])
        with socket.create_connection((host, port), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                ss.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                data = b""
                while len(data) < 8192:
                    try:
                        c = ss.recv(2048)
                    except Exception:
                        break
                    if not c:
                        break
                    data += c
                head = data.split(b"\r\n\r\n", 1)[0].decode("latin1")
                for ln in head.split("\r\n"):
                    low = ln.lower()
                    if low.startswith("server:"):
                        server = ln.split(":", 1)[1].strip()
                    if low.startswith("alt-svc:") and "h3" in low:
                        feat["http3"] = True
    except Exception:
        pass
    # upstream / resolver / mirror are NOT remotely observable -> leave None
    return server, feat


def map_remote_feature(cve_feature, feat):
    """Map a CVE's required feature to remote observability."""
    if cve_feature == "http2":
        return feat["http2"]
    if cve_feature == "http2+up":
        return None if feat["http2"] else False  # needs h2 AND upstream; upstream unknown
    if cve_feature in ("http3", "http3+up"):
        return None if feat["http3"] else None    # absence of Alt-Svc != disabled
    return None  # resolver, mail: not observable over web port


def run_remote(host, port, as_json):
    server, feat = remote_features(host, port)
    v = ver_tuple(server)
    rows = []
    for cve, meta in CVES.items():
        fs = map_remote_feature(meta["feature"], feat)
        status, conf, why = classify(cve, v, fs)
        rows.append({"cve": cve, "status": status, "confidence": conf, "feature": meta["feature"], "why": why})
    out = {"view": "remote", "target": f"{host}:{port}", "server_banner": server or "-",
           "version": ".".join(map(str, v)) if v else None,
           "observed": {"http2": feat["http2"], "http3_altsvc": feat["http3"]}, "cves": rows}
    _emit(out, as_json)
    return 0


# ------------------------------------------------------------------ on-host view
def onhost_features(v_text, t_text):
    """Parse `nginx -V` (v_text) and `nginx -T` (t_text) into feature states."""
    t = t_text or ""
    # Robust to both `nginx -T` normalized output (one directive per line) and
    # compact hand-written configs (several directives on a line).
    http2 = bool(re.search(r"\bhttp2\s+on\s*;", t) or re.search(r"listen[^;\n]*\bhttp2\b", t))
    http3 = bool(re.search(r"\bhttp3\s+on\s*;", t) or re.search(r"listen[^;\n]*\bquic\b", t))
    has_upstream = bool(re.search(r"\bproxy_pass\b", t) or re.search(r"\bupstream\s+\w+\s*{", t))
    resolver = bool(re.search(r"\bresolver\s+\S", t))
    var_proxy = bool(re.search(r"\bproxy_pass\s+https?://\$", t))
    mirror = bool(re.search(r"\bmirror\s+/\S", t) or re.search(r"\bssi\s+on\s*;", t))
    mail = bool(re.search(r"\bmail\s*{", t) and re.search(r"\bproxy\s+on\s*;", t) and re.search(r"\bauth_http\b", t))
    return {
        "http2": http2,
        "http2+up": (http2 and has_upstream),
        "http3": http3,
        "http3+up": (http3 and has_upstream),
        "resolver": (resolver and var_proxy and mirror),
        "mail": mail,
    }


def run_onhost(v_text, t_text, as_json):
    v = ver_tuple(v_text)
    feats = onhost_features(v_text, t_text)
    rows = []
    for cve, meta in CVES.items():
        fs = feats.get(meta["feature"])
        status, conf, why = classify(cve, v, fs)
        rows.append({"cve": cve, "status": status, "confidence": conf, "feature": meta["feature"],
                     "feature_present": fs, "why": why})
    out = {"view": "onhost", "version": ".".join(map(str, v)) if v else None,
           "features": feats, "cves": rows,
           "note": "Build/banner version can be a distro backport. Confirm patch state with the "
                   "package revision: dpkg -l nginx-core | rpm -q nginx | apk info nginx."}
    _emit(out, as_json)
    return 0


def _emit(out, as_json):
    if as_json:
        print(json.dumps(out, indent=2)); return
    print(f"# nginx2root scan -- view={out['view']}")
    if out.get("server_banner"):
        print(f"  banner: {out['server_banner']}   http2={out['observed']['http2']}  h3-altsvc={out['observed']['http3_altsvc']}")
    if out.get("version"):
        print(f"  version: {out['version']}")
    print(f"{'CVE':20s} {'STATUS':22s} {'CONF':7s} WHY")
    print("-" * 100)
    for r in out["cves"]:
        print(f"{r['cve']:20s} {r['status']:22s} {r['confidence']:7s} {r['why']}")
    if out.get("note"):
        print("\nNOTE: " + out["note"])
    print("\nReminder: VULNERABLE-CANDIDATE is not a confirmation and UNKNOWN is not 'safe'. "
          "The only authoritative patch check is on-host package revision; the only authoritative "
          "exploitability check is an authorized active test in a lab you control.")


def main():
    ap = argparse.ArgumentParser(prog="nginx2root_scan.py",
                                 description="Three-valued nginx2root detector (5 CVEs).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("remote", help="unauthenticated client-observable view")
    r.add_argument("host")
    r.add_argument("--port", type=int, default=443)
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=lambda a: run_remote(a.host, a.port, a.json))

    o = sub.add_parser("onhost", help="parse `nginx -V` and `nginx -T` for exact exposure")
    o.add_argument("--run", action="store_true", help="invoke nginx -V / -T on this host")
    o.add_argument("--v-file", help="file with captured `nginx -V 2>&1` output")
    o.add_argument("--t-file", help="file with captured `nginx -T 2>&1` output")
    o.add_argument("--json", action="store_true")

    def _onhost(a):
        if a.run:
            v = subprocess.run(["nginx", "-V"], capture_output=True, text=True)
            t = subprocess.run(["nginx", "-T"], capture_output=True, text=True)
            v_text = (v.stdout or "") + (v.stderr or "")
            t_text = (t.stdout or "") + (t.stderr or "")
        else:
            v_text = open(a.v_file).read() if a.v_file else ""
            t_text = open(a.t_file).read() if a.t_file else ""
            if not (v_text or t_text):
                print("onhost: supply --run, or --v-file/--t-file"); return 2
        return run_onhost(v_text, t_text, a.json)

    o.set_defaults(func=_onhost)
    a = ap.parse_args()
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())
