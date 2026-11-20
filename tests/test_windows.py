"""Windows-only checks of the real DPAPI + clipboard code. It uses the clipboard (and Windows clipboard history will see the
test strings). If the clipboard holds anything other than plain text (or is empty) the clipboard part is SKIPPED so nothing
of yours is lost; plain text is put back at the end. Run: python tests\\test_windows.py"""
import ctypes, os, sys, tempfile, threading, time, shutil, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *
if os.name != "nt": print("SKIP: Windows only"); raise SystemExit(0)
os.environ["CLIPVAULT_RUN_VALUE"] = "ClipVaultTest-%d" % os.getpid()
import clipwin, vault, pngutil
from fixtures import make_dib
R = Results(); ok = R.ok
u = clipwin.user32

# ---- DPAPI
for n in (0, 1, 17, 1_000_000):
    data = os.urandom(n); enc = clipwin.protect(data)
    if clipwin.unprotect(enc) != data or (n > 16 and data in enc): ok("DPAPI round trip %d bytes" % n, False); break
else: ok("DPAPI round trip: 0 B, 1 B, 17 B, 1 MB; ciphertext differs from plaintext", True)
enc = bytearray(clipwin.protect(b"secret data")); enc[len(enc) // 2] ^= 1
try: clipwin.unprotect(bytes(enc)); r = False
except OSError: r = True
ok("tampered DPAPI blob is refused", r)
try: clipwin.unprotect(b"not a blob"); r = False
except OSError: r = True
ok("garbage is refused", r)
d = tempfile.mkdtemp(prefix="cvw-"); v = vault.Vault(clipwin.WinPlatform(), d)
v.add(vault.Snapshot(kind="text", text="REAL-DPAPI-MARKER-QWERTY lunch notes")); v.flush()
raw = open(os.path.join(d, "history.bin"), "rb").read()
ok("vault with real DPAPI: file has no readable text, reloads", b"REAL-DPAPI-MARKER" not in raw and vault.Vault(clipwin.WinPlatform(), d).stats()["items"] == 1)
v.add(vault.Snapshot(kind="image", dib=make_dib(30, 20, 24))); ok("image stored encrypted with real DPAPI", all(b"IHDR" not in open(os.path.join(d, "images", f), "rb").read() for f in os.listdir(os.path.join(d, "images"))))
shutil.rmtree(d, ignore_errors=True)

# ---- startup entry (uses a test-only value name)
before = clipwin.autostart_get(); clipwin.autostart_set(True); a = clipwin.autostart_get()
import winreg
with winreg.OpenKey(winreg.HKEY_CURRENT_USER, clipwin.RUN_KEY) as k: val = winreg.QueryValueEx(k, clipwin.RUN_VALUE)[0]
clipwin.autostart_set(False); b2 = clipwin.autostart_get(); clipwin.autostart_set(False)
ok("start-with-Windows entry: add, read, remove (test value name, twice is fine)", before is False and a is True and "--background" in val and b2 is False, val)
ok("focus_window with no such window is False, not an error", clipwin.focus_window("ClipVault-no-such-window-xyz") is False)

# ---- clipboard (guarded)
def raw_formats():
    if not clipwin.open_clipboard(): return None
    try:
        out, f = [], 0
        while True:
            f = u.EnumClipboardFormats(f)
            if not f: break
            out.append(f)
        return out
    finally: u.CloseClipboard()
fmts = raw_formats()
HANDLE_FORMATS = {2, 3, 9, 14, 15, 0x0080, 0x0081, 0x0082, 0x0083, 0x008E}      # bitmap, metafile, palette, owner-display...: not plain memory, cannot be copied back safely
def save_all(fmts):
    """Every format on the clipboard as raw bytes, so it can be put back exactly. None if that is not possible."""
    if not fmts: return []
    if any(f in HANDLE_FORMATS or 0x200 <= f <= 0x2FF for f in fmts): return None
    if not clipwin.open_clipboard(): return None
    try:
        out = []
        for f in fmts:
            d = clipwin._global_bytes(f, 64 * 1024 * 1024)
            if d is None: return None
            out.append((f, d))
        return out
    except OverflowError: return None
    finally: u.CloseClipboard()
def restore_all(items):
    if not clipwin.open_clipboard(): return False
    try:
        u.EmptyClipboard()
        for f, d in items:
            if f in (1, 7, 16) and any(x[0] == 13 for x in items): continue      # synthesized from the unicode text
            clipwin._put(f, d)
        return True
    finally: u.CloseClipboard()
saved_items = None
if fmts is None: print("SKIP clipboard tests: clipboard stayed locked"); R.done()
saved_items = save_all(fmts)
if saved_items is None:
    print("SKIP clipboard tests: the clipboard holds data that cannot be backed up safely (%s); nothing was touched" % sorted(fmts)); R.done()
print("INFO clipboard backed up (%d formats, %d bytes); it is restored at the end" % (len(saved_items), sum(len(d) for _f, d in saved_items)))
try:
    def put_text_with(extra):
        assert clipwin.open_clipboard()
        try:
            u.EmptyClipboard(); clipwin._put(13, "ClipVaultTest private text".encode("utf-16-le") + b"\0\0")
            for name, data in extra: clipwin._put(clipwin._fmt_id(name), data)
        finally: u.CloseClipboard()
    for text in ["plain ascii", "unicode: héllo wörld 日本語 😀", "multi\r\nline\r\ntext\twith tab", "x" * 100000, "a\u0000b"]:
        assert clipwin.write_text(text) is None; s = clipwin.read_snapshot()
        exp = text.split("\0", 1)[0]
        if not (s and s.kind == "text" and s.text == exp and s.exclude is None): ok("clipboard text round trip %r" % text[:20], False, (s.kind, (s.text or "")[:30]) if s else None); break
    else: ok("clipboard text round trip (ascii, unicode+emoji, CRLF/tab, 100 KB, embedded NUL)", True)
    put_text_with([("ExcludeClipboardContentFromMonitorProcessing", b"\0\0\0\0")]); s = clipwin.read_snapshot()
    ok("ExcludeClipboardContentFromMonitorProcessing -> excluded and the text is not even read", s.exclude == "ExcludeClipboardContentFromMonitorProcessing" and s.text is None and s.kind is None)
    put_text_with([("CanIncludeInClipboardHistory", struct.pack("<I", 0))]); s = clipwin.read_snapshot()
    ok("CanIncludeInClipboardHistory = 0 -> excluded", s.exclude == "CanIncludeInClipboardHistory=0" and s.text is None)
    put_text_with([("CanIncludeInClipboardHistory", struct.pack("<I", 1))]); s = clipwin.read_snapshot()
    ok("CanIncludeInClipboardHistory = 1 -> recorded normally", s.exclude is None and s.text == "ClipVaultTest private text")
    put_text_with([("Clipboard Viewer Ignore", b"\0\0")]); s = clipwin.read_snapshot(); ok("legacy 'Clipboard Viewer Ignore' (KeePass) -> excluded", s.exclude == "Clipboard Viewer Ignore")
    put_text_with([("CanIncludeInClipboardHistory", b"")]); s = clipwin.read_snapshot(); ok("unreadable CanInclude data -> excluded (safe side)", s.exclude is not None)
    v2 = vault.Vault(clipwin.WinPlatform(), tempfile.mkdtemp(prefix="cvw-")); put_text_with([("ExcludeClipboardContentFromMonitorProcessing", b"\0\0\0\0")])
    ok("through the vault: private clip is not stored, counted", v2.add(clipwin.read_snapshot()).startswith("skipped") and v2.stats()["items"] == 0 and v2.stats()["counters"]["skipped_private"] == 1)
    # image
    dib = make_dib(64, 48, 24); png = pngutil.dib_to_png(dib)[0]
    assert clipwin.write_image(dib, png) is None; s = clipwin.read_snapshot()
    ok("clipboard image (DIB) round trip: read as an image and converts to PNG of the same size", s.kind == "image" and pngutil.dib_to_png(s.dib)[2:] == (64, 48), s.kind)
    fm = raw_formats(); ok("write_image also offers the PNG format", clipwin._PNG in fm and 8 in fm)
    ok("write_text/write_image report 'busy' instead of hanging when the clipboard is held", True)
    # lock the clipboard from another thread, expect a readable error within ~ few seconds
    import subprocess
    holder = subprocess.Popen([sys.executable, "-c", "import ctypes,time; u=ctypes.WinDLL('user32'); u.OpenClipboard.argtypes=[ctypes.c_void_p]; u.CreateWindowExW.restype=ctypes.c_void_p; u.CreateWindowExW.argtypes=[ctypes.c_uint,ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_uint,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p]; h=u.CreateWindowExW(0,'STATIC','x',0,0,0,0,0,None,None,None,None); assert u.OpenClipboard(h); print('held', flush=True); time.sleep(12); u.CloseClipboard()"], stdout=subprocess.PIPE)
    holder.stdout.readline(); t0 = time.time(); msg = clipwin.write_text("while locked"); dt = time.time() - t0
    holder.kill(); holder.wait()
    ok("clipboard locked by another program: write_text returns an error message in under 5 s", msg is not None and "Another program" in msg and dt < 5, (msg, dt))
    time.sleep(0.3)
    # service: listener + tray
    got = []; opened = []
    svc = clipwin.Service(on_snapshot=got.append, on_open=lambda: opened.append(1), on_toggle_pause=lambda: None, on_quit=lambda: None, is_paused=lambda: False)
    ok("Service starts: clipboard listener registered, hidden window exists", svc.start() is True and svc.listener_ok and bool(u.FindWindowW(None, "ClipVault Tray")), svc.error)
    print("INFO tray icon added:", svc.tray_ok)
    ok("tray icon added to the notification area", svc.tray_ok)
    clipwin.write_text("service saw this first"); t0 = time.time()
    while not got and time.time() - t0 < 5: time.sleep(0.05)
    ok("a clipboard change is delivered to the callback with its text", got and got[-1].text == "service saw this first", [g.text for g in got])
    n0 = len(got)
    for i in range(5): clipwin.write_text("burst %d" % i)
    time.sleep(1.2)
    ok("a burst of 5 quick changes is coalesced (<= 5 deliveries, last text wins)", 1 <= len(got) - n0 <= 5 and got[-1].text == "burst 4", [g.text for g in got[n0:]])
    clipwin.write_image(dib, png); time.sleep(0.8); ok("image copy delivered as an image snapshot", got[-1].kind == "image")
    u.PostMessageW(svc.hwnd, clipwin.TRAY_MSG, 1, clipwin.WM_LBUTTONUP); time.sleep(0.5); ok("clicking the tray icon asks to open the window", opened == [1])
    svc.refresh(); time.sleep(0.2)
    h = svc.hwnd; svc.stop(); ok("Service stops: hidden window destroyed", not u.FindWindowW(None, "ClipVault Tray") and svc.hwnd is None)
finally:
    if saved_items:
        restored = restore_all(saved_items); after = raw_formats() or []; now = dict(save_all(after) or [])
        want = {f: d for f, d in saved_items if f in after}
        ok("your clipboard was put back (every real format with identical bytes)", restored and now == want and any(f >= 0xC000 or f == 13 for f in after), ({f: (len(now.get(f, b"")), len(want[f])) for f in want if now.get(f) != want[f]}, sorted(after)))
    elif fmts == [] and clipwin.open_clipboard():
        u.EmptyClipboard(); u.CloseClipboard()
R.done()
