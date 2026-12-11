# Evidence (my own lab artifacts)

Captures and records produced in my own isolated lab. No third-party host appears in any of these.

- `benign.pcap` — the benign fingerprint exchange (one TLS handshake offering ALPN h2, one GET for the Server banner). Shows the ROE-safe probe that classifies a host without touching flow control.
- `trigger.pcap` — the accounting trigger against a loopback container I own.
- `oracle-v2-positive.pcap` — the over-credit oracle against a vulnerable loopback build: the one-byte WINDOW_UPDATE is accepted and the post-probe PING is acknowledged on the corrupted window.
- `oracle-v2-negative.pcap` — the same oracle against a patched control: the 4 MiB update is rejected and the connection closes before the one-byte probe.
- `ubuntu-backport-proof.md` — the version-matched container table proving the `nginx/1.18.0 (Ubuntu)` banner is identical on patched and unpatched builds that behave oppositely.
