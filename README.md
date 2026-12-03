# PQC Bloat Lab & Header Probe

**What actually breaks when you turn on Post-Quantum Cryptography (PQC)?**

Most PQC discussions focus on lattice math. Meanwhile, engineering teams migrating from classical JWTs (`ES256`, `RS256`) to NIST PQC signatures (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA`) hit a practical wall: **signature sizes jump from 64 bytes to 2,420–7,856+ bytes**, silently breaking reverse proxies, API gateways, and `Authorization` header buffers.

This repo gives you:
1. **`pqc_probe.py`** — a zero-dependency Python CLI that probes any HTTP(S) endpoint with simulated classical and PQC-sized JWT `Authorization` headers.
2. **A reproducible Podman/Docker + Nginx lab** — demonstrates `ES256`/`RS256` passing and `ML-DSA` failing with `400 Request Header Or Cookie Too Large`, plus the one-line fix.

---

## Quickstart

### 1. Start the local lab
Using Podman (or Docker):
```bash
podman compose up -d
# or: docker compose up -d
```

### 2. Run the probe
```bash
python pqc_probe.py --url http://localhost:8080/api/me
```

Expected output against the strict Nginx buffer (`large_client_header_buffers 2 2k;`, 2KB max per header):
- `ES256` (64B sig, 305B header) → **PASS** (`200`)
- `RS256` (256B sig, 561B header) → **PASS** (`200`)
- `ML-DSA-44` (2,420B sig, 3,446B header) → **FAIL** (`400`)
- `ML-DSA-65` (3,309B sig, 4,631B header) → **FAIL** (`400`)
- `ML-DSA-87` (4,627B sig, 6,389B header) → **FAIL** (`400`)
- `SLH-DSA-128s` (7,856B sig, 10,698B header) → **FAIL** (`400`)

> **Tip:** When probing a real auth-protected staging endpoint, `pqc_probe.py` treats `401`/`403` as `PASS` by default (the proxy accepted the header size and forwarded it to your app). Use `--strict-auth` to treat `401`/`403` as `FAIL`, `-k` for self-signed TLS certs, and `--json` for CI output.

### 3. Apply the fix
In `nginx.conf`, update `large_client_header_buffers 2 2k;` to:
```nginx
large_client_header_buffers 4 16k;
```
Recreate Nginx and re-run `pqc_probe.py`:
```bash
podman compose up -d --force-recreate nginx
python pqc_probe.py --url http://localhost:8080/api/me
```

---

## Why This Matters (NIST FIPS 204 / 205)

| Algorithm | Signature Size | Base64url Signature | Simulated `Authorization` Header |
| :--- | :--- | :--- | :--- |
| `ES256` (ECDSA P-256) | 64 B | 86 chars | 305 B |
| `RS256` (RSA-2048) | 256 B | 342 chars | 561 B |
| `ML-DSA-44` (FIPS 204) | 2,420 B | 3,227 chars | 3,446 B |
| `ML-DSA-65` (FIPS 204) | 3,309 B | 4,412 chars | 4,631 B |
| `ML-DSA-87` (FIPS 204) | 4,627 B | 6,170 chars | 6,389 B |
| `SLH-DSA-128s` (FIPS 205) | 7,856 B | 10,475 chars | 10,698 B |

*(Note: `pqc_probe.py` uses Python's `urllib.request` over HTTP/1.1.)*

## Running Unit Tests
```bash
python -m unittest discover -s . -p "test_*.py"
```

## Teardown
```bash
podman compose down
```
