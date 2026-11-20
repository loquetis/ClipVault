"""Pure-Python image helpers: Windows clipboard DIB -> PNG (full + thumbnail) and our own PNG -> DIB (to put an
image back on the clipboard). No Pillow. Only 1/4/8-bit palette, 24-bit and 32-bit uncompressed bitmaps are
supported; anything else raises Unsupported (the item is skipped with a reason)."""
import struct
import zlib

MAX_PIXELS = 36_000_000          # ~ 8K x 4.5K
THUMB_MAX = 280


class Unsupported(Exception):
    pass


def _chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)


def encode_png(width, height, rows_rgb, level=3):
    """rows_rgb: iterable of bytes objects, each width*3 (R,G,B). Filter type 0 on every row (our decoder relies on it)."""
    raw = bytearray()
    for r in rows_rgb:
        raw.append(0)
        raw += r
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + _chunk(b"IDAT", zlib.compress(bytes(raw), level)) + _chunk(b"IEND", b""))


def parse_dib(dib):
    """-> (width, height, bpp, top_down, palette, pixel_offset, masks). Validates sizes against the buffer."""
    if len(dib) < 40:
        raise Unsupported("bitmap header too short")
    hsize, w, h, planes, bpp, comp, size_img, _xp, _yp, clr_used, _ci = struct.unpack_from("<IiiHHIIiiII", dib, 0)
    if hsize < 40 or hsize > len(dib):
        raise Unsupported("unknown bitmap header")
    top_down = h < 0
    h = abs(h)
    if w <= 0 or h <= 0 or w * h > MAX_PIXELS:
        raise Unsupported("image too large or empty (%dx%d)" % (w, h))
    masks = None
    off = hsize
    if comp == 3 and hsize == 40:                      # BI_BITFIELDS: three masks follow the header
        if len(dib) < 52:
            raise Unsupported("bitmap masks missing")
        masks = struct.unpack_from("<III", dib, 40)
        off = 52
    elif comp not in (0, 3):
        raise Unsupported("compressed bitmap (type %d)" % comp)
    elif comp == 3 and hsize >= 52:
        masks = struct.unpack_from("<III", dib, 40)
    if bpp not in (1, 4, 8, 24, 32):
        raise Unsupported("%d-bit bitmap" % bpp)
    palette = None
    if bpp <= 8:
        n = clr_used or (1 << bpp)
        n = min(n, 1 << bpp)
        if off + n * 4 > len(dib):
            raise Unsupported("palette truncated")
        palette = [(dib[off + i * 4 + 2], dib[off + i * 4 + 1], dib[off + i * 4]) for i in range(n)]
        off += n * 4
    stride = ((w * bpp + 31) // 32) * 4
    if off + stride * h > len(dib):
        raise Unsupported("pixel data truncated")
    return w, h, bpp, top_down, palette, off, masks


def _row_rgb(dib, base, w, bpp, palette, masks):
    """RGB bytes for one source row, starting at byte offset `base`."""
    if bpp == 24:
        row = dib[base:base + w * 3]
        out = bytearray(w * 3)
        out[0::3] = row[2::3]; out[1::3] = row[1::3]; out[2::3] = row[0::3]
        return bytes(out)
    if bpp == 32:
        row = dib[base:base + w * 4]
        out = bytearray(w * 3)
        if masks and masks != (0xFF0000, 0xFF00, 0xFF):  # unusual channel order: honour the masks for 8-bit-aligned channels
            order = []
            for m in masks:
                if m not in (0xFF, 0xFF00, 0xFF0000, 0xFF000000):
                    raise Unsupported("unusual 32-bit channel masks")
                order.append({0xFF: 0, 0xFF00: 1, 0xFF0000: 2, 0xFF000000: 3}[m])
            out[0::3] = row[order[0]::4]; out[1::3] = row[order[1]::4]; out[2::3] = row[order[2]::4]
        else:
            out[0::3] = row[2::4]; out[1::3] = row[1::4]; out[2::3] = row[0::4]
        return bytes(out)
    out = bytearray(w * 3)                              # palette
    per_byte = 8 // bpp
    mask = (1 << bpp) - 1
    for x in range(w):
        b = dib[base + x // per_byte]
        idx = (b >> (8 - bpp - (x % per_byte) * bpp)) & mask
        r, g, bl = palette[idx] if idx < len(palette) else (0, 0, 0)
        out[x * 3] = r; out[x * 3 + 1] = g; out[x * 3 + 2] = bl
    return bytes(out)


def dib_to_png(dib):
    """-> (png_bytes, thumb_png_bytes, width, height)"""
    w, h, bpp, top_down, palette, off, masks = parse_dib(dib)
    stride = ((w * bpp + 31) // 32) * 4

    def base(y):                                        # y = output row from the top
        src = y if top_down else h - 1 - y
        return off + src * stride
    full = encode_png(w, h, (_row_rgb(dib, base(y), w, bpp, palette, masks) for y in range(h)))
    f = max(1, -(-max(w, h) // THUMB_MAX))
    tw, th = -(-w // f), -(-h // f)
    rows = []
    for y in range(0, h, f):
        r = _row_rgb(dib, base(y), w, bpp, palette, masks)
        t = bytearray(tw * 3)
        t[0::3] = r[0::3 * f][:tw]; t[1::3] = r[1::3 * f][:tw]; t[2::3] = r[2::3 * f][:tw]
        rows.append(bytes(t))
    thumb = encode_png(tw, th, rows[:th], level=6)
    return full, thumb, w, h


def png_info(png):
    """(width, height) of a PNG, or None if it does not look like one."""
    if len(png) < 33 or png[:8] != b"\x89PNG\r\n\x1a\n" or png[12:16] != b"IHDR":
        return None
    w, h = struct.unpack(">II", png[16:24])
    return (w, h) if w > 0 and h > 0 else None


def png_to_dib(png):
    """Decode one of OUR PNGs (8-bit RGB, filter 0) into a 24-bit bottom-up DIB for SetClipboardData(CF_DIB)."""
    info = png_info(png)
    if not info or png[24:29] != b"\x08\x02\x00\x00\x00":
        raise Unsupported("not a ClipVault image")
    w, h = info
    if w * h > MAX_PIXELS:
        raise Unsupported("too large")
    pos, idat = 8, b""
    while pos + 8 <= len(png):
        ln, tag = struct.unpack(">I4s", png[pos:pos + 8])
        if ln > len(png):
            raise Unsupported("corrupt png")
        if tag == b"IDAT":
            idat += png[pos + 8:pos + 8 + ln]
        pos += 12 + ln
    raw = zlib.decompress(idat)
    if len(raw) != (w * 3 + 1) * h:
        raise Unsupported("unexpected png layout")
    stride = ((w * 24 + 31) // 32) * 4
    pad = b"\x00" * (stride - w * 3)
    rows = []
    for y in range(h - 1, -1, -1):
        o = y * (w * 3 + 1)
        if raw[o] != 0:
            raise Unsupported("filtered png")
        r = raw[o + 1:o + 1 + w * 3]
        b = bytearray(w * 3)
        b[0::3] = r[2::3]; b[1::3] = r[1::3]; b[2::3] = r[0::3]
        rows.append(bytes(b) + pad)
    header = struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, stride * h, 2835, 2835, 0, 0)
    return header + b"".join(rows)
