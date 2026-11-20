"""Fakes for ClipVault tests: a platform with reversible 'encryption' that fails on tampering, a fake clipboard service, DIB builders."""
import os, struct, sys, threading
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import vault

class FakePlat:
    PREFIX = b"FKE1"
    def __init__(self):
        self.writes = []; self.fail_write = None; self.auto = False; self.focus_called = []; self.focus_result = False; self.auto_error = None
    def protect(self, b): return self.PREFIX + bytes(x ^ 0x5A for x in b)
    def unprotect(self, b):
        if not b.startswith(self.PREFIX): raise OSError("not protected by this user")
        return bytes(x ^ 0x5A for x in b[len(self.PREFIX):])
    def write_text(self, t):
        if self.fail_write: return self.fail_write
        self.writes.append(("text", t)); return None
    def write_image(self, dib, png):
        if self.fail_write: return self.fail_write
        self.writes.append(("image", dib, png)); return None
    def autostart_get(self): return self.auto
    def autostart_set(self, on):
        if self.auto_error: raise OSError(self.auto_error)
        self.auto = on
    def focus_window(self, t="ClipVault"): self.focus_called.append(t); return self.focus_result

class FakeService:
    last = None
    def __init__(self, on_snapshot, on_open, on_toggle_pause, on_quit, is_paused):
        self.cb = dict(on_snapshot=on_snapshot, on_open=on_open, on_toggle_pause=on_toggle_pause, on_quit=on_quit)
        self.is_paused = is_paused; self.listener_ok = True; self.tray_ok = True; self.error = ""; self.started = False; self.stopped = False; self.refreshed = 0
        FakeService.last = self
    def start(self): self.started = True; return self.listener_ok
    def stop(self): self.stopped = True
    def refresh(self): self.refreshed += 1
    def push(self, snap): return self.cb["on_snapshot"](snap)

def text_snap(t, source="notepad.exe", exclude=None, seq=1):
    return vault.Snapshot(seq=seq, kind="text", text=t, exclude=exclude, source=source)

def make_dib(w, h, bpp=24, top_down=False, color=lambda x, y: (x * 37 % 256, y * 53 % 256, (x + y) * 11 % 256), palette=None, comp=0, masks=None):
    """Windows DIB (BITMAPINFOHEADER). color(x,y) -> (r,g,b)."""
    stride = ((w * bpp + 31) // 32) * 4
    pal_list = (palette or [(i * 16 % 256, i * 29 % 256, i * 7 % 256) for i in range(1 << bpp)]) if bpp <= 8 else None
    rows = []
    for y in range(h):
        row = bytearray(stride)
        for x in range(w):
            r, g, b = color(x, y)
            if bpp == 24: row[x * 3:x * 3 + 3] = bytes([b, g, r])
            elif bpp == 32: row[x * 4:x * 4 + 4] = bytes([b, g, r, 0])
            elif bpp == 8: row[x] = (r + g + b) % len(pal_list)
            elif bpp == 4:
                idx = (r + g + b) % 16; row[x // 2] |= idx << (4 if x % 2 == 0 else 0)
            elif bpp == 1:
                row[x // 8] |= ((r + g) % 2) << (7 - x % 8)
        rows.append(bytes(row))
    pix = b"".join(rows if top_down else reversed(rows))
    pal = b""
    ncol = 0
    if bpp <= 8:
        pal = b"".join(bytes([b, g, r, 0]) for r, g, b in pal_list); ncol = len(pal_list)
    mk = struct.pack("<III", *masks) if masks else b""
    hdr = struct.pack("<IiiHHIIiiII", 40, w, -h if top_down else h, 1, bpp, comp, len(pix), 2835, 2835, ncol, 0)
    return hdr + mk + pal + pix

def img_snap(w=8, h=6, seed=0, source="chrome.exe"):
    return vault.Snapshot(seq=2, kind="image", dib=make_dib(w, h, color=lambda x, y: ((x * 31 + seed) % 256, (y * 17 + seed) % 256, seed % 256)), source=source)

def noise_snap(w=1000, h=700, source="paint.exe"):
    stride = ((w * 24 + 31) // 32) * 4
    return vault.Snapshot(kind="image", source=source, dib=struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, stride * h, 0, 0, 0, 0) + os.urandom(stride * h))
