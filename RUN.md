# Reproducing in an isolated lab

This record does not ship the RCE chain. To reproduce, fetch the upstream code at runtime into a lab you own and run it only against a target you own. Never point it at a host you do not control: against a non-profiled build the only primitive is a worker crash, which is a denial of service.

## 1. Fetch the upstream (not stored here)

```sh
git clone https://github.com/sfewer-r7/CVE-2026-123007 rapid7-nginx2root
cd rapid7-nginx2root
git checkout ebff45f1b52e70f135fcdb70e3eb334095680fd3
```

Review the upstream terms before using or modifying it. It has no license file at this revision.

## 2. Stand up a vulnerable target you own

Use a freshly started single-worker container, which is the only condition the upstream chain is designed for:

```sh
docker run --rm -p 127.0.0.1:19443:443 <your-vulnerable-nginx-1.31.8-image>
```

## 3. Run against loopback only

```sh
exploit/.venv/bin/python exploit/exploit.py --target https://127.0.0.1:19443/ --cmd 'id' \
  --profile golden-nginx-1.31.8-debian13-amd64
```

The chain fails closed if the target does not match a shipped profile, so it will refuse a build it has no profile for rather than firing blindly.

## 4. Benign detection (safe, in-ROE)

For detection without any active exploitation, use the benign fingerprint from the public repository instead. One TLS handshake plus one GET per host, no crafted HTTP/2, no trigger. Remember the backport caveat: a banner in range is a candidate, never a confirmation.
