#!/usr/bin/env python3
"""aicheck - look for AI-generation provenance signals in image files.

Reads JPEG, PNG and WebP files and reports the signals that say an image
was made or edited by an AI tool: C2PA manifests, XMP fields that declare
synthetic media, EXIF software tags, and PNG text chunks holding prompts.

The verdict is only ever "signals found" or "no signals found". Metadata
can be stripped or forged, and invisible watermarks (Google's SynthID and
similar) leave no trace this tool can see, so a clean result never proves
an image is real.
"""

import argparse
import json
import os
import sys
import zlib

NOTE = ("note: no signals found does not mean the image is real - "
        "metadata can be stripped and invisible watermarks "
        "(e.g. SynthID) are not detectable by this tool.")

# Substrings that mark a known AI image tool in metadata text.
AI_SIGNATURES = (
    "midjourney", "dall-e", "dalle", "dall·e", "stable diffusion",
    "stablediffusion", "sdxl", "adobe firefly", "firefly",
    "bing image creator", "image creator", "copilot designer",
    "ideogram", "leonardo.ai", "comfyui", "novelai", "nightcafe",
    "craiyon", "dreamstudio", "playground ai", "automatic1111",
    "invokeai", "getimg", "imagen", "adobe express",
)

DECLARED_AI = ("trainedalgorithmicmedia",
               "compositewithtrainedalgorithmicmedia")


# ---------------------------------------------------------------- parsing

def jpeg_segments(data):
    """Yield (marker, payload) for each JPEG segment before the scan data."""
    if data[:2] != b"\xff\xd8":
        return
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker in (0x00, 0x01, 0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xDA:  # start of scan: entropy data follows
            break
        size = int.from_bytes(data[pos + 2:pos + 4], "big")
        if size < 2:
            break
        yield marker, data[pos + 4:pos + 2 + size]
        pos += 2 + size


def png_chunks(data):
    """Yield (chunk type, payload) for a PNG byte string."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return
    pos = 8
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8]
        yield ctype, data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if ctype == b"IEND":
            break


def webp_chunks(data):
    """Yield (fourcc, payload) for a RIFF/WebP byte string."""
    if data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return
    pos = 12
    while pos + 8 <= len(data):
        fourcc = data[pos:pos + 4]
        size = int.from_bytes(data[pos + 4:pos + 8], "little")
        yield fourcc, data[pos + 8:pos + 8 + size]
        pos += 8 + size + (size & 1)


def read_exif_strings(tiff):
    """ASCII fields from IFD0 of a TIFF block (both endiannesses)."""
    out = {}
    if len(tiff) < 8:
        return out
    if tiff[:2] == b"II":
        bo = "little"
    elif tiff[:2] == b"MM":
        bo = "big"
    else:
        return out
    if int.from_bytes(tiff[2:4], bo) != 42:
        return out
    names = {0x010E: "ImageDescription", 0x010F: "Make",
             0x0131: "Software", 0x013B: "Artist"}
    ifd = int.from_bytes(tiff[4:8], bo)
    if ifd + 2 > len(tiff):
        return out
    count = int.from_bytes(tiff[ifd:ifd + 2], bo)
    for i in range(count):
        entry = ifd + 2 + 12 * i
        if entry + 12 > len(tiff):
            break
        tag = int.from_bytes(tiff[entry:entry + 2], bo)
        typ = int.from_bytes(tiff[entry + 2:entry + 4], bo)
        cnt = int.from_bytes(tiff[entry + 4:entry + 8], bo)
        if tag not in names or typ != 2 or not 0 < cnt < 4096:
            continue
        if cnt <= 4:
            raw = tiff[entry + 8:entry + 8 + cnt]
        else:
            off = int.from_bytes(tiff[entry + 8:entry + 12], bo)
            raw = tiff[off:off + cnt]
        out[names[tag]] = raw.rstrip(b"\x00").decode("utf-8", "replace")
    return out


# ---------------------------------------------------------------- scanning

def scan_jpeg(data):
    signals, texts = [], []
    for marker, payload in jpeg_segments(data):
        if marker == 0xE1:  # APP1
            if payload.startswith(b"http://ns.adobe.com/xap/1.0/\x00"):
                texts.append(("XMP packet",
                              payload[29:].decode("utf-8", "replace")))
            elif payload.startswith(b"Exif\x00\x00"):
                for field, value in read_exif_strings(payload[6:]).items():
                    texts.append(("EXIF " + field, value))
        elif marker == 0xEB:  # APP11, used by JUMBF/C2PA
            if b"jumb" in payload and b"c2pa" in payload:
                signals.append("C2PA content credentials manifest "
                               "(JPEG APP11/JUMBF)")
        elif marker == 0xFE:  # COM
            texts.append(("JPEG comment",
                          payload.decode("utf-8", "replace")))
    return signals, texts


def scan_png(data):
    signals, texts = [], []
    for ctype, payload in png_chunks(data):
        if ctype == b"caBX":
            signals.append("C2PA content credentials manifest (PNG caBX)")
        elif ctype == b"eXIf":
            for field, value in read_exif_strings(payload).items():
                texts.append(("EXIF " + field, value))
        elif ctype == b"tEXt":
            key, _, value = payload.partition(b"\x00")
            texts.append(("PNG text '%s'" % key.decode("latin-1", "replace"),
                          value.decode("latin-1", "replace")))
        elif ctype == b"zTXt":
            key, _, rest = payload.partition(b"\x00")
            try:
                value = zlib.decompress(rest[1:]).decode("utf-8", "replace")
            except zlib.error:
                continue
            texts.append(("PNG text '%s'" % key.decode("latin-1", "replace"),
                          value))
        elif ctype == b"iTXt":
            parts = payload.split(b"\x00", 5)
            if len(parts) < 6:
                continue
            key, compressed = parts[0], parts[1] == b"\x01"
            body = parts[5]
            if compressed:
                try:
                    body = zlib.decompress(body)
                except zlib.error:
                    continue
            text = body.decode("utf-8", "replace")
            label = key.decode("latin-1", "replace")
            if label.lower() == "xml:com.adobe.xmp":
                texts.append(("XMP packet", text))
            else:
                texts.append(("PNG text '%s'" % label, text))
    return signals, texts


def scan_webp(data):
    signals, texts = [], []
    for fourcc, payload in webp_chunks(data):
        if fourcc == b"EXIF":
            for field, value in read_exif_strings(payload).items():
                texts.append(("EXIF " + field, value))
        elif fourcc == b"XMP ":
            texts.append(("XMP packet", payload.decode("utf-8", "replace")))
    return signals, texts


SCANNERS = {".jpg": scan_jpeg, ".jpeg": scan_jpeg,
            ".png": scan_png, ".webp": scan_webp}


def match_signatures(texts):
    """Find declared-AI marks and known tool names in metadata text."""
    signals = []
    for source, text in texts:
        low = text.lower().replace(" ", "")
        for mark in DECLARED_AI:
            if mark in low:
                signals.append("%s declares AI-generated media "
                               "(IPTC digital source type)" % source)
                break
        plain = text.lower()
        for sig in AI_SIGNATURES:
            if sig in plain:
                signals.append("%s mentions \"%s\"" % (source, sig))
                break
        if "c2pa" in low and source == "XMP packet":
            signals.append("XMP references C2PA content credentials")
    return signals


def scan_file(path):
    """Return (signals, error) for one image file."""
    ext = os.path.splitext(path)[1].lower()
    scanner = SCANNERS.get(ext)
    if scanner is None:
        return None, "unsupported type %s (use JPEG, PNG or WebP)" % ext
    try:
        with open(path, "rb") as fh:
            data = fh.read(32 * 1024 * 1024)
    except OSError as exc:
        return None, str(exc)
    signals, texts = scanner(data)
    if not texts and not signals and ext in (".jpg", ".jpeg", ".png", ".webp"):
        header_ok = ((ext in (".jpg", ".jpeg") and data[:2] == b"\xff\xd8")
                     or (ext == ".png" and data[:8] == b"\x89PNG\r\n\x1a\n")
                     or (ext == ".webp" and data[8:12] == b"WEBP"))
        if not header_ok:
            return None, "not a valid %s file" % ext.lstrip(".")
    seen, merged = set(), list(signals)
    for sig in match_signatures(texts):
        if sig not in seen:
            seen.add(sig)
            merged.append(sig)
    return merged, None


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="aicheck",
        description="Look for AI-generation provenance signals in images.")
    parser.add_argument("images", nargs="+", help="JPEG, PNG or WebP files")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    args = parser.parse_args(argv)

    report, any_signals, had_error = [], False, False
    for path in args.images:
        if not os.path.isfile(path):
            print("aicheck: no such file: %s" % path, file=sys.stderr)
            had_error = True
            continue
        signals, error = scan_file(path)
        if error:
            print("aicheck: %s: %s" % (path, error), file=sys.stderr)
            had_error = True
            continue
        any_signals = any_signals or bool(signals)
        report.append({"file": path, "signals": signals})
        if not args.json:
            print("%s" % path)
            for sig in signals:
                print("  [signal] %s" % sig)
            if signals:
                print("  %d signal(s) found." % len(signals))
            else:
                print("  no AI-generation signals found.")

    if had_error:
        return 2
    if args.json:
        json.dump({"results": report, "note": NOTE}, sys.stdout, indent=2)
        print()
    else:
        print()
        print(NOTE)
    return 1 if any_signals else 0


if __name__ == "__main__":
    sys.exit(main())
