#!/usr/bin/env python3
"""
pqc_probe.py — Simulate Post-Quantum Cryptography (PQC) JWT/header bloat
against an HTTP(S) endpoint to detect gateway, proxy, or app limits
before migrating from classical (ES256/RS256) to PQC (ML-DSA / SLH-DSA).
"""

from __future__ import annotations

import argparse
import base64
import json
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from typing import Iterable

__version__ = "0.1.0"

ENCODING_UTF8 = "utf-8"
ENCODING_ASCII = "ascii"
HTTP_PREFIX = "http://"
HTTPS_PREFIX = "https://"
HTTP_METHOD_GET = "GET"
HEADER_AUTHORIZATION = "Authorization"
HEADER_USER_AGENT = "User-Agent"
BEARER_PREFIX = "Bearer "
JWT_TYPE = "JWT"
STATUS_ERROR = "ERR"
DETAIL_OK = "OK"
LABEL_PASS = "PASS"
LABEL_FAIL = "FAIL"
TOO_LARGE_MARKER = "too large"


@dataclass(frozen=True)
class AlgorithmSpec:
    """Cryptographic signature algorithm specification."""

    name: str
    sig_bytes: int
    standard: str


@dataclass(frozen=True)
class ProbeResult:
    """Result of probing an endpoint with a simulated algorithm header."""

    alg: str
    sig_bytes: int
    header_bytes: int
    status: int | str
    ok: bool
    detail: str


DEFAULT_ALGORITHMS: tuple[AlgorithmSpec, ...] = (
    AlgorithmSpec("ES256", 64, "ECDSA P-256"),
    AlgorithmSpec("RS256", 256, "RSA-2048"),
    AlgorithmSpec("ML-DSA-44", 2420, "NIST FIPS 204"),
    AlgorithmSpec("ML-DSA-65", 3309, "NIST FIPS 204"),
    AlgorithmSpec("ML-DSA-87", 4627, "NIST FIPS 204"),
    AlgorithmSpec("SLH-DSA-128s", 7856, "NIST FIPS 205"),
)


def b64url_encode(data: bytes) -> str:
    """Encode bytes using unpadded URL-safe Base64."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode(ENCODING_ASCII)


class JwtBuilder:
    """Builds compact simulated JWTs sized to match target signature algorithms."""

    DEFAULT_CLAIMS = {
        "sub": "pqc-probe-user",
        "iss": "https://auth.example.com",
        "iat": 1796280000,
        "exp": 1796283600,
        "scope": "read:data write:data",
    }

    def __init__(self, claims: dict | None = None) -> None:
        self._claims = claims or self.DEFAULT_CLAIMS

    @staticmethod
    def _compact_json(obj: dict) -> bytes:
        return json.dumps(obj, separators=(",", ":")).encode(ENCODING_UTF8)

    def build(self, spec: AlgorithmSpec) -> str:
        """Return a simulated `<header>.<payload>.<signature>` JWT string."""
        header = b64url_encode(self._compact_json({"alg": spec.name, "typ": JWT_TYPE}))
        payload = b64url_encode(self._compact_json(self._claims))
        signature = b64url_encode(b"A" * spec.sig_bytes)
        return f"{header}.{payload}.{signature}"


class HeaderProbe:
    """Probes an HTTP(S) endpoint with simulated PQC Authorization headers."""

    def __init__(
        self,
        url: str,
        timeout: float = 5.0,
        ssl_ctx: ssl.SSLContext | None = None,
        ignore_auth_errors: bool = True,
        builder: JwtBuilder | None = None,
    ) -> None:
        if not url.startswith((HTTP_PREFIX, HTTPS_PREFIX)):
            raise ValueError(f"url must start with {HTTP_PREFIX} or {HTTPS_PREFIX}")
        self.url = url
        self.timeout = timeout
        self.ssl_ctx = ssl_ctx
        self.ignore_auth_errors = ignore_auth_errors
        self.builder = builder or JwtBuilder()

    def probe_one(self, spec: AlgorithmSpec) -> ProbeResult:
        """Send a single GET request with a simulated JWT for `spec`."""
        auth_header = f"{BEARER_PREFIX}{self.builder.build(spec)}"
        req = urllib.request.Request(
            self.url,
            headers={
                HEADER_AUTHORIZATION: auth_header,
                HEADER_USER_AGENT: f"pqc-bloat-probe/{__version__}",
            },
            method=HTTP_METHOD_GET,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ssl_ctx) as resp:
                return ProbeResult(
                    alg=spec.name,
                    sig_bytes=spec.sig_bytes,
                    header_bytes=len(auth_header),
                    status=resp.status,
                    ok=200 <= resp.status < 400,
                    detail=DETAIL_OK,
                )
        except urllib.error.HTTPError as err:
            return self._handle_http_error(err, spec, len(auth_header))
        except Exception as err:
            return ProbeResult(
                alg=spec.name,
                sig_bytes=spec.sig_bytes,
                header_bytes=len(auth_header),
                status=STATUS_ERROR,
                ok=False,
                detail=str(err),
            )

    def _handle_http_error(
        self, err: urllib.error.HTTPError, spec: AlgorithmSpec, header_bytes: int
    ) -> ProbeResult:
        body_snippet = ""
        try:
            raw = err.read(256).decode(ENCODING_UTF8, errors="ignore").strip()
            if TOO_LARGE_MARKER in raw.lower():
                body_snippet = " (Header/Request Too Large)"
        except Exception:
            pass
        finally:
            err.close()

        is_auth_pass = self.ignore_auth_errors and err.code in (401, 403)
        detail = (
            f"{err.reason} — header accepted by proxy"
            if is_auth_pass
            else f"{err.reason}{body_snippet}"
        )
        return ProbeResult(
            alg=spec.name,
            sig_bytes=spec.sig_bytes,
            header_bytes=header_bytes,
            status=err.code,
            ok=is_auth_pass,
            detail=detail,
        )

    def probe_all(self, specs: Iterable[AlgorithmSpec] = DEFAULT_ALGORITHMS) -> list[ProbeResult]:
        """Probe all given algorithm specs in order."""
        return [self.probe_one(spec) for spec in specs]


class ResultFormatter:
    """Formats probe results for human-readable terminal or JSON output."""

    @staticmethod
    def to_table(url: str, results: list[ProbeResult]) -> str:
        lines = [
            f"Probing {url} for PQC Authorization header limits...\n",
            f"{'Algorithm':<14} {'Sig Bytes':>10} {'Header Bytes':>13} {'Status':>8}  {'Result'}",
            "-" * 74,
        ]
        for res in results:
            mark = LABEL_PASS if res.ok else LABEL_FAIL
            lines.append(
                f"{res.alg:<14} {res.sig_bytes:>10} {res.header_bytes:>13} "
                f"{str(res.status):>8}  {mark} ({res.detail})"
            )
        return "\n".join(lines)

    @staticmethod
    def to_json(url: str, results: list[ProbeResult]) -> str:
        return json.dumps(
            {"url": url, "results": [asdict(r) for r in results]},
            indent=2,
        )


def build_ssl_context(insecure: bool) -> ssl.SSLContext | None:
    """Create an unverified SSL context when `--insecure` is requested."""
    if not insecure:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Probe an HTTP(S) endpoint for PQC JWT/Authorization header bloat limits."
    )
    parser.add_argument("--url", required=True, help="Target URL (e.g. http://localhost:8080/api/me)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Request timeout in seconds")
    parser.add_argument(
        "-k", "--insecure", action="store_true", help="Skip TLS certificate verification"
    )
    parser.add_argument(
        "--ignore-auth-errors",
        action="store_true",
        default=True,
        help="Treat 401/403 as PASS (header accepted by proxy, dummy signature rejected by app). Default: true.",
    )
    parser.add_argument(
        "--strict-auth",
        action="store_false",
        dest="ignore_auth_errors",
        help="Treat 401/403 as FAIL.",
    )
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        probe = HeaderProbe(
            url=args.url,
            timeout=args.timeout,
            ssl_ctx=build_ssl_context(args.insecure),
            ignore_auth_errors=args.ignore_auth_errors,
        )
        results = probe.probe_all()
    except ValueError as err:
        print(f"Error: {err}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return 130

    output = (
        ResultFormatter.to_json(args.url, results)
        if args.json
        else ResultFormatter.to_table(args.url, results)
    )
    print(output)
    return 1 if any(not r.ok for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
