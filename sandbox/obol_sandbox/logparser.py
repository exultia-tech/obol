from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, asdict


@dataclass(slots=True)
class ParsedLogResult:
    verifier: str
    score: int
    checksum_ok: bool
    details: list[str]
    sha256_hex: str

    def to_dict(self) -> dict:
        return asdict(self)


def parse_verification_log(raw_bytes: bytes) -> ParsedLogResult:
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    if not raw_bytes:
        return ParsedLogResult("unknown", 0, False, ["Empty verification manifest"], sha256_hex)

    # Decode safely with UTF-8 / UTF-16 / Latin-1 fallback
    text = _decode_log_bytes(raw_bytes)
    details: list[str] = []

    if "OBOL-VERIFY" in text:
        verifier = "OBOL-VERIFY"
        score = 100
        checksum_ok = "Checksum:" in text or "SHA-256" in text or "SHA256" in text
        if not checksum_ok:
            score -= 10
            details.append("Missing digest algorithm header")
        if "Verification OK" not in text and "Status: VERIFIED" not in text:
            score -= 15
            details.append("Missing verified status attestation")
    elif (
        "SHA256SUMS" in text
        or "-----BEGIN PGP SIGNATURE-----" in text
        or re.search(r"^[0-9a-fA-F]{64}\s+\S+", text, re.MULTILINE) is not None
    ):
        verifier = "SHA256SUMS"
        score = 100
        checksum_ok = (
            re.search(r"^[0-9a-fA-F]{64}\s+\S+", text, re.MULTILINE) is not None
            or ": OK" in text
            or "Good signature" in text
        )
        if not checksum_ok:
            score -= 10
            details.append("Missing SHA-256 digest lines or verification OK status")
    else:
        verifier = "unknown"
        score = 0
        checksum_ok = False
        details.append("Unrecognized verification manifest header")

    return ParsedLogResult(verifier, max(0, score), checksum_ok, details, sha256_hex)


def _decode_log_bytes(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")
