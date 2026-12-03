"""Unit tests for pqc_probe.py."""

import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from pqc_probe import (
    DEFAULT_ALGORITHMS,
    AlgorithmSpec,
    HeaderProbe,
    JwtBuilder,
    ProbeResult,
    ResultFormatter,
    b64url_encode,
)


class TestJwtBuilder(unittest.TestCase):
    def test_b64url_encode_unpadded(self):
        self.assertEqual(b64url_encode(b"a"), "YQ")
        self.assertEqual(b64url_encode(b"ab"), "YWI")
        self.assertEqual(b64url_encode(b"abc"), "YWJj")

    def test_build_has_three_parts(self):
        builder = JwtBuilder()
        token = builder.build(AlgorithmSpec("ML-DSA-65", 3309, "NIST FIPS 204"))
        parts = token.split(".")
        self.assertEqual(len(parts), 3)
        self.assertEqual(len(parts[2]), 4412)  # ceil(3309 * 4 / 3)


class TestHeaderProbe(unittest.TestCase):
    def test_invalid_url_raises(self):
        with self.assertRaises(ValueError):
            HeaderProbe("localhost:8080/api/me")

    @patch("urllib.request.urlopen")
    def test_401_passes_when_ignore_auth_errors_true(self, mock_urlopen):
        err = urllib.error.HTTPError(
            url="http://example.com",
            code=401,
            msg="Unauthorized",
            hdrs=None,
            fp=io.BytesIO(b"Unauthorized"),
        )
        mock_urlopen.side_effect = err
        probe = HeaderProbe("http://example.com", ignore_auth_errors=True)
        res = probe.probe_one(DEFAULT_ALGORITHMS[0])
        self.assertTrue(res.ok)
        self.assertEqual(res.status, 401)

    @patch("urllib.request.urlopen")
    def test_401_fails_when_strict_auth(self, mock_urlopen):
        err = urllib.error.HTTPError(
            url="http://example.com",
            code=401,
            msg="Unauthorized",
            hdrs=None,
            fp=io.BytesIO(b"Unauthorized"),
        )
        mock_urlopen.side_effect = err
        probe = HeaderProbe("http://example.com", ignore_auth_errors=False)
        res = probe.probe_one(DEFAULT_ALGORITHMS[0])
        self.assertFalse(res.ok)
        self.assertEqual(res.status, 401)

    @patch("urllib.request.urlopen")
    def test_400_header_too_large_fails(self, mock_urlopen):
        err = urllib.error.HTTPError(
            url="http://example.com",
            code=400,
            msg="Bad Request",
            hdrs=None,
            fp=io.BytesIO(b"400 Request Header Or Cookie Too Large"),
        )
        mock_urlopen.side_effect = err
        probe = HeaderProbe("http://example.com")
        res = probe.probe_one(DEFAULT_ALGORITHMS[3])
        self.assertFalse(res.ok)
        self.assertIn("Header/Request Too Large", res.detail)


class TestResultFormatter(unittest.TestCase):
    def test_to_json(self):
        results = [ProbeResult("ES256", 64, 294, 200, True, "OK")]
        parsed = json.loads(ResultFormatter.to_json("http://localhost:8080", results))
        self.assertEqual(parsed["url"], "http://localhost:8080")
        self.assertEqual(parsed["results"][0]["alg"], "ES256")


if __name__ == "__main__":
    unittest.main()
