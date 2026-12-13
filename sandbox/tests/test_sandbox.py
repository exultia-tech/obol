import struct
import unittest

from obol_sandbox.imageguard import UnsafeImageError, sniff_image_type_and_dims
from obol_sandbox.logparser import parse_verification_log
from obol_sandbox.ssrf import SsrfBlockedError, validate_public_http_url


def make_png(width: int, height: int) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + ihdr + b"\x00\x00\x00\x00"


class SandboxTests(unittest.TestCase):
    def test_ssrf_blocks_private_loopback_metadata_and_bad_schemes(self) -> None:
        for bad in [
            "file:///etc/passwd",
            "http://127.0.0.1/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/admin",
            "http://[::1]/",
        ]:
            with self.assertRaises(SsrfBlockedError):
                validate_public_http_url(bad)

        def fake_dns(host, port, type=None):
            return [(2, 1, 6, "", ("192.168.1.10", port))]

        with self.assertRaises(SsrfBlockedError):
            validate_public_http_url("https://internal-rebind.example/img.png", resolver=fake_dns)

        def public_dns(host, port, type=None):
            return [(2, 1, 6, "", ("93.184.216.34", port))]

        url, ips = validate_public_http_url("https://cdn.example.org/cover.png", resolver=public_dns)
        self.assertEqual(url, "https://cdn.example.org/cover.png")
        self.assertEqual(ips, ["93.184.216.34"])

    def test_image_guard_blocks_svg_and_tracking_pixels(self) -> None:
        with self.assertRaises(UnsafeImageError):
            sniff_image_type_and_dims(b"<svg onload=alert(1)></svg>")
        with self.assertRaises(UnsafeImageError):
            sniff_image_type_and_dims(make_png(1, 1))
        mime, w, h = sniff_image_type_and_dims(make_png(500, 500))
        self.assertEqual((mime, w, h), ("image/png", 500, 500))

    def test_log_parser_scores_valid_and_rejects_unknown_manifests(self) -> None:
        manifest = (
            b"OBOL-VERIFY v1.0\nChecksum: SHA-256\nStatus: VERIFIED\n"
            b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  archive.tar.zst\n"
            b"Verification OK\n"
        )
        res = parse_verification_log(manifest)
        self.assertEqual(res.verifier, "OBOL-VERIFY")
        self.assertEqual(res.score, 100)
        self.assertTrue(res.checksum_ok)

        sums = b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  dataset.parquet\n"
        res_sums = parse_verification_log(sums)
        self.assertEqual(res_sums.verifier, "SHA256SUMS")
        self.assertEqual(res_sums.score, 100)
        self.assertTrue(res_sums.checksum_ok)

        bad = b"not a valid manifest"
        res_bad = parse_verification_log(bad)
        self.assertEqual(res_bad.score, 0)


if __name__ == "__main__":
    unittest.main()
