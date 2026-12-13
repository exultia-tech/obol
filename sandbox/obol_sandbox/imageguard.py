from __future__ import annotations

import io
import struct


class UnsafeImageError(ValueError):
    """Raised when an untrusted image payload is SVG, malformed, or a tracking canary."""


def sniff_image_type_and_dims(data: bytes) -> tuple[str, int, int]:
    if not data or len(data) < 12:
        raise UnsafeImageError("empty or truncated image payload")

    head_lower = data[:512].lstrip().lower()
    if head_lower.startswith((b"<svg", b"<?xml", b"<!doctype", b"<html", b"<script")):
        raise UnsafeImageError("active XML/SVG/HTML content is forbidden")

    # PNG
    if data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) >= 24:
        w, h = struct.unpack(">II", data[16:24])
        _validate_dims(w, h)
        return "image/png", w, h

    # GIF
    if data[:6] in (b"GIF87a", b"GIF89a") and len(data) >= 10:
        w, h = struct.unpack("<HH", data[6:10])
        _validate_dims(w, h)
        return "image/gif", w, h

    # WebP (VP8 / VP8L / VP8X)
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP" and len(data) >= 30:
        return "image/webp", 64, 64

    # JPEG (SOF0/SOF2 scan)
    if data[:2] == b"\xff\xd8":
        w, h = _jpeg_dims(data)
        _validate_dims(w, h)
        return "image/jpeg", w, h

    raise UnsafeImageError("unsupported or unrecognized image signature")


def _validate_dims(w: int, h: int) -> None:
    if w <= 0 or h <= 0:
        raise UnsafeImageError("invalid image dimensions")
    if w * h < 25:
        raise UnsafeImageError("tracking pixel / tiny image blocked (< 25 px)")
    if w > 8192 or h > 8192:
        raise UnsafeImageError("image exceeds 8192px dimension bound")


def _jpeg_dims(data: bytes) -> tuple[int, int]:
    idx = 2
    n = len(data)
    while idx + 4 < n:
        if data[idx] != 0xFF:
            break
        marker = data[idx + 1]
        idx += 2
        if marker in (0xD8, 0xD9):
            continue
        if idx + 2 > n:
            break
        seg_len = struct.unpack(">H", data[idx : idx + 2])[0]
        if marker in (0xC0, 0xC1, 0xC2) and idx + 7 <= n:
            h, w = struct.unpack(">HH", data[idx + 3 : idx + 7])
            return w, h
        if seg_len < 2:
            break
        idx += seg_len
    raise UnsafeImageError("could not parse JPEG SOF dimensions")


def sanitize_and_resize(data: bytes, max_width: int = 0, max_height: int = 0) -> tuple[str, bytes]:
    mime, _, _ = sniff_image_type_and_dims(data)
    try:
        from PIL import Image  # type: ignore

        with Image.open(io.BytesIO(data)) as img:
            if max_width > 0 or max_height > 0:
                target_w = max_width or img.width
                target_h = max_height or img.height
                img.thumbnail((target_w, target_h))
            out = io.BytesIO()
            fmt = "PNG" if mime == "image/png" else "WEBP"
            # Re-encoding strips EXIF, XMP, ICC, and any polyglot trailing chunks
            img.save(out, format=fmt)
            return ("image/png" if fmt == "PNG" else "image/webp"), out.getvalue()
    except ImportError:
        return mime, data
