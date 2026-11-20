"""Engine tests (any OS): secret detection, image conversion, encrypted history, pins, search, limits, privacy rules."""
import io, os, random, shutil, struct, sys, tempfile, time, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *
from fixtures import *
import pngutil, sensitive, storage, vault
from PIL import Image
R = Results(); ok = R.ok

# ---------------------------------------------------------------- sensitive
keep = ["hello world", "Meeting at 3pm tomorrow with Alice", "https://example.com/path?a=1&b=2", "C:\\Users\\demo\\file.txt", "/usr/local/bin/python", "alice@example.com", "550e8400-e29b-41d4-a716-446655440000",
        "def foo(x):\n    return x+1", "getUserName", "my_variable_name", "Password", "password reset email sent", "1234567890", "2026-11-19", "Corey Blackwell",
        "The quick brown fox jumps over the lazy dog 12345", "example.com", "README.md", "v1.2.3-beta.4", "d41d8cd98f00b204e9800998ecf8427e", "192.168.1.1", "Hello123", "4111 1111 1111 1112",
        "SELECT * FROM users WHERE id = 5;", "git commit -m 'fix: thing'", "Lorem ipsum dolor sit amet, consectetur adipiscing elit " * 20, "10.0.19045.5011", "ClipVault", "TODO: remember the milk", "https://github.com/user/repo/pull/123"]
bad = ["Tr0ub4dor&3", "xK9#mP2$vL8@", "correct-Horse-9-battery!", "sk-proj-abcdefghijklmnopqrstuvwxyz123456", "ghp_" + "a1B2c3D4e5" * 4, "AKIAIOSFODNN7EXAMPLE",
       "-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END RSA PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", "password: hunter2hunter", "api_key=abcd1234efgh", "PASSWORD = 'letmein99'",
       "4111 1111 1111 1111", "4111-1111-1111-1111", "5500005555555559", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "Bearer abcdefghijklmnop1234567890",
       "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7", "P@ssw0rd!", "xoxb-1234567890-abcdefghij", "AIzaSyA-1234567890abcdefghijklmnopqrstuv"]
fp = [k[:30] for k in keep if sensitive.reason(k)]; fn = [b[:30] for b in bad if not sensitive.reason(b)]
ok("normal text, code, URLs, paths, emails, ids, versions are kept (%d samples)" % len(keep), not fp, fp)
ok("passwords, tokens, keys, card numbers are caught (%d samples)" % len(bad), not fn, fn)
ok("reasons never contain the secret", all(("hunter2" not in (sensitive.reason(b) or "")) for b in bad))
ok("card numbers must pass Luhn", sensitive.reason("4111 1111 1111 1112") is None and sensitive.reason("4111 1111 1111 1111") == "card number")
ok("a very long text is not scanned line by line (fast) and a PEM block inside is still found", sensitive.reason("x " * 50000) is None and sensitive.reason("-----BEGIN PRIVATE KEY-----\n" + "A" * 30000) == "private key")
t0 = time.time(); [sensitive.reason(("word " * 60) + str(i)) for i in range(2000)]; ok("detector is fast (2000 texts < 2 s)", time.time() - t0 < 2, time.time() - t0)

# ---------------------------------------------------------------- pngutil
def px(png): return Image.open(io.BytesIO(png)).convert("RGB")
for bpp in (24, 32):
    for td in (False, True):
        for (w, h) in ((1, 1), (7, 5), (33, 20), (100, 3)):
            dib = make_dib(w, h, bpp, td); full, th, W, H = pngutil.dib_to_png(dib); im = px(full)
            good = (W, H) == (w, h) and im.size == (w, h) and all(im.getpixel((x, y)) == (x * 37 % 256, y * 53 % 256, (x + y) * 11 % 256) for x in range(w) for y in range(h))
            if not good: ok("dib %dbpp topdown=%s %dx%d -> png pixels identical" % (bpp, td, w, h), False); break
    else: continue
ok("24/32-bit, bottom-up/top-down, odd widths: PNG pixels identical to the bitmap (PIL decodes them)", True)
for bpp in (1, 4, 8):
    dib = make_dib(13, 9, bpp); full, th, W, H = pngutil.dib_to_png(dib); im = px(full)
    ok("%d-bit palette bitmap converts to PNG" % bpp, im.size == (13, 9))
pal = [(255, 0, 0), (0, 255, 0), (0, 0, 255), (10, 20, 30)]
d8 = make_dib(4, 2, 8, palette=pal, color=lambda x, y: (x % 4, 0, 0)); im = px(pngutil.dib_to_png(d8)[0])
ok("palette colours are mapped correctly", [im.getpixel((x, 0)) for x in range(4)] == pal, [im.getpixel((x, 0)) for x in range(4)])
big = make_dib(1200, 700, 24); full, th, W, H = pngutil.dib_to_png(big); ti = px(th)
ok("thumbnail is small (<= 280 px) and keeps the shape", max(ti.size) <= 280 and abs(ti.size[0] / ti.size[1] - 1200 / 700) < 0.05 and px(full).size == (1200, 700), ti.size)
dib = make_dib(20, 11, 24); full = pngutil.dib_to_png(dib)[0]; back = pngutil.png_to_dib(full); full2 = pngutil.dib_to_png(back)[0]
ok("png -> dib -> png round trip is exact", px(full).tobytes() == px(full2).tobytes())
masks = make_dib(3, 2, 32, comp=3, masks=(0xFF0000, 0xFF00, 0xFF)); ok("BI_BITFIELDS 32-bit with standard masks", px(pngutil.dib_to_png(masks)[0]).size == (3, 2))
def raises(fn, *a):
    try: fn(*a); return False
    except pngutil.Unsupported: return True
ok("16-bit, RLE-compressed, truncated, empty, header-only, huge: refused cleanly", raises(pngutil.dib_to_png, make_dib(4, 4, 24)[:50]) and raises(pngutil.dib_to_png, b"") and raises(pngutil.dib_to_png, b"x" * 39) and
   raises(pngutil.dib_to_png, struct.pack("<IiiHHIIiiII", 40, 4, 4, 1, 16, 0, 0, 0, 0, 0, 0) + b"\0" * 64) and raises(pngutil.dib_to_png, struct.pack("<IiiHHIIiiII", 40, 4, 4, 1, 8, 1, 0, 0, 0, 0, 0) + b"\0" * 2000) and
   raises(pngutil.dib_to_png, struct.pack("<IiiHHIIiiII", 40, 100000, 100000, 1, 24, 0, 0, 0, 0, 0, 0) + b"\0" * 100) and raises(pngutil.dib_to_png, struct.pack("<IiiHHIIiiII", 40, 0, 5, 1, 24, 0, 0, 0, 0, 0, 0)))
bad = 0
for n in range(500):
    d = bytearray(make_dib(random.randint(1, 20), random.randint(1, 20), random.choice([24, 32, 8, 4, 1])))
    for _ in range(random.randrange(0, 12)): d[random.randrange(len(d))] = random.randrange(256)
    d = bytes(d[:random.randrange(1, len(d) + 1)])
    try: pngutil.dib_to_png(d)
    except pngutil.Unsupported: pass
    except Exception: bad += 1
ok("fuzz: 500 corrupted bitmaps only ever raise Unsupported", bad == 0, bad)
ok("png_info / png_to_dib reject foreign data", pngutil.png_info(b"GIF89a....") is None and raises(pngutil.png_to_dib, b"\x89PNG\r\n\x1a\n" + b"\0" * 40) and raises(pngutil.png_to_dib, b"junk"))
foreign = io.BytesIO(); Image.new("RGBA", (5, 5), (1, 2, 3, 255)).save(foreign, "PNG"); ok("a PNG from another program (RGBA, filtered) is refused by png_to_dib, not mis-decoded", raises(pngutil.png_to_dib, foreign.getvalue()))

# ---------------------------------------------------------------- vault
def newv(plat=None, clock=None, d=None):
    d = d or tempfile.mkdtemp(prefix="cv-"); p = plat or FakePlat()
    return vault.Vault(p, d, clock or time.time), p, d
v, p, d = newv()
SECRET = "UNIQUE-PLAINTEXT-MARKER-123 quick note about lunch"
ok("text is added", v.add(text_snap(SECRET)) == "added" and v.stats()["items"] == 1)
ok("same text again moves it to the top (no duplicate) and counts copies", v.add(text_snap("another note")) == "added" and v.add(text_snap(SECRET)) == "moved" and v.stats()["items"] == 2 and v.list()["items"][0]["preview"] == SECRET and v.list()["items"][0]["count"] == 2)
ok("empty / whitespace-only text is ignored", v.add(text_snap("")) == "empty" and v.add(text_snap("  \n\t ")) == "empty" and v.add(text_snap(None)) == "empty" and vault.Snapshot().kind is None and v.add(vault.Snapshot()) == "empty")
v.flush(); raw = open(os.path.join(d, "history.bin"), "rb").read()
ok("history.bin is written through the platform's encryption and has no readable text", raw.startswith(b"CVLT1" + b"FKE1") and b"UNIQUE-PLAINTEXT" not in raw and b"lunch" not in raw and b"another note" not in raw)
v2 = vault.Vault(p, d); ok("history reloads after a restart", v2.stats()["items"] == 2 and v2.text(v2.list()["items"][0]["id"]) == SECRET)
ok("pause: nothing recorded, counters untouched", (setattr(v, "paused", True) or True) and v.add(text_snap("while paused")) == "paused" and v.stats()["items"] == 2 and v.stats()["counters"]["skipped_other"] == 0)
v.paused = False
ok("private marker from a password manager is never stored and is counted", v.add(text_snap("hunter-two-pass", exclude="ExcludeClipboardContentFromMonitorProcessing")) .startswith("skipped:marked private") and v.stats()["counters"]["skipped_private"] == 1 and v.stats()["items"] == 2)
ok("secret-looking text is skipped, counted, content not kept in the reason", v.add(text_snap("xK9#mP2$vL8@")).startswith("skipped:looks like a secret") and v.stats()["counters"]["skipped_sensitive"] == 1 and "xK9" not in v.stats()["last_skip"])
v.set_settings({"skip_sensitive": False}); ok("secret skipping can be switched off", v.add(text_snap("xK9#mP2$vL8@")) == "added"); v.set_settings({"skip_sensitive": True})
ok("text over the size limit is skipped; small text still fine", v.add(text_snap("a b " * 40000)).startswith("skipped:text larger") and v.add(text_snap("small enough")) == "added")
s = vault.Snapshot(kind="text", text="y"); s.too_big = True; ok("clipboard content over the hard cap (too_big) is skipped", v.add(s) == "skipped:content too large")
ok("search: case-insensitive, all terms, text and source", v.list("LUNCH note")["total"] == 1 and v.list("lunch nonexistent")["total"] == 0 and v.list("notepad")["total"] >= 2 and v.list("   ")["total"] == v.list()["total"])
ok("search handles regex characters and long input safely", v.list("(.*[")["total"] == 0 and v.list("a" * 5000)["total"] == 0)
ids = [i["id"] for i in v.list()["items"]]; first = ids[-1]
ok("pin moves an item to the top regardless of age, unpin returns it", v.pin(first, True) and v.list()["items"][0]["id"] == first and v.list(pinned=True)["total"] == 1 and v.pin(first, False) and v.list(pinned=True)["total"] == 0 and not v.pin(99999, True))
v.pin(first, True)
ok("delete", v.delete(ids[0]) and not v.delete(ids[0]) and v.get(ids[0]) is None)
ok("paging", v.list(offset=0, limit=1)["items"] != v.list(offset=1, limit=1)["items"] and v.list(limit=1)["total"] == v.stats()["items"])
# limits
clk = [1_000_000.0]
v3, p3, d3 = newv(clock=lambda: clk[0])
v3.set_settings({"max_items": 20})
for i in range(30): clk[0] += 10; v3.add(text_snap("note number %d about topic %d" % (i, i * 7)))
ok("item limit keeps the newest 20", v3.stats()["items"] == 20 and v3.list()["items"][0]["preview"].startswith("note number 29") and v3.list()["items"][-1]["preview"].startswith("note number 10"))
oldest = v3.list()["items"][-1]["id"]; v3.pin(oldest, True)
for i in range(30, 40): clk[0] += 10; v3.add(text_snap("note number %d about topic %d" % (i, i * 7)))
ok("pinned items survive the item limit", v3.get(oldest) is not None and v3.stats()["items"] == 21)
v3.set_settings({"max_age_days": 1}); clk[0] += 2 * 86400; v3.enforce()
ok("age limit removes old unpinned items but keeps pinned", v3.stats()["items"] == 1 and v3.get(oldest) is not None)
clk[0] += 10; v3.add(text_snap("fresh")); ok("new item after aging out", v3.stats()["items"] == 2)
v3.set_settings({"max_age_days": 0}); clk[0] += 400 * 86400; v3.enforce(); ok("max_age_days=0 means never", v3.stats()["items"] == 2)
v4, p4, d4 = newv(); v4.set_settings({"max_total_mb": 20})
for i in range(14): v4.add(noise_snap())
sz = sum(i["size"] for i in v4.list()["items"]); ok("total size limit drops the oldest images", v4.stats()["items"] < 14 and v4.total_bytes() <= 20 * 1024 * 1024 and v4.list()["items"][0]["kind"] == "image", (v4.stats()["items"], v4.total_bytes()))
ok("dropped images' files are deleted from disk", len(os.listdir(os.path.join(d4, "images"))) == v4.stats()["items"])
# settings validation
for bad in [{"max_items": 5}, {"max_items": "500"}, {"max_items": True}, {"max_age_days": -1}, {"capture_images": "yes"}, {"nope": 1}, {"max_image_mb": 0}]:
    try: v.set_settings(bad); r = False
    except ValueError: r = True
    if not r: ok("set_settings rejects %r" % (bad,), False)
ok("settings validated", True)
ok("settings persist", vault.Vault(p, d).s["skip_sensitive"] is True)
open(os.path.join(d, "settings.json"), "w").write('{"max_items": "x", "skip_sensitive": 3, "max_text_kb": 99999999}')
ok("corrupt settings fall back to defaults", vault.Vault(p, d).s == vault.DEFAULTS)
# images
v5, p5, d5 = newv(); i1 = img_snap(40, 30, seed=5)
ok("image added; second identical image moves", v5.add(i1) == "added" and v5.add(img_snap(40, 30, seed=5)) == "moved" and v5.add(img_snap(40, 30, seed=6)) == "added")
it = v5.list()["items"][0]; png = v5.image(it["id"]); th = v5.image(it["id"], thumb=True)
ok("image view: kind, size, dimensions; stored PNG decodes; thumbnail decodes", it["kind"] == "image" and it["w"] == 40 and it["h"] == 30 and px(png).size == (40, 30) and px(th).size[0] <= 280)
files = os.listdir(os.path.join(d5, "images")); blob = open(os.path.join(d5, "images", files[0]), "rb").read()
ok("image files are encrypted (no PNG signature in the file)", blob.startswith(b"CVI1FKE1") and b"\x89PNG" not in blob and b"IHDR" not in blob, files)
v5.flush(); v5b = vault.Vault(p5, d5); ok("images reload after restart", v5b.stats()["items"] == 2 and v5b.image(v5b.list()["items"][0]["id"]) is not None)
ok("text search does not match images by content, source name still works", v5.list("chrome")["total"] == 2 and v5.list("zzz")["total"] == 0 and v5.list(kind="image")["total"] == 2 and v5.list(kind="text")["total"] == 0)
v5.set_settings({"capture_images": False}); ok("image capture can be switched off", v5.add(img_snap(5, 5, seed=9)) == "empty"); v5.set_settings({"capture_images": True})
v5.set_settings({"max_image_mb": 1}); ok("image over the limit skipped", v5.add(vault.Snapshot(kind="image", dib=make_dib(1500, 1500, 24, color=lambda x, y: (random.randrange(256), random.randrange(256), random.randrange(256)) if (x + y) % 17 == 0 else (x % 256, y % 256, 7)), source="x")).startswith("skipped:image larger")); v5.set_settings({"max_image_mb": 10})
ok("unsupported / corrupt bitmap is skipped with a reason, not a crash", v5.add(vault.Snapshot(kind="image", dib=b"garbage" * 10)).startswith("skipped:image not stored") and v5.add(vault.Snapshot(kind="image", dib=None)).startswith("skipped:"))
# copy back
pid = v5.list()["items"][0]["id"]; ok("copy back an image: platform gets a valid DIB + the PNG", v5.copy_back(pid) is None and p5.writes[-1][0] == "image" and pngutil.dib_to_png(p5.writes[-1][1])[2:] == (40, 30) and p5.writes[-1][2][:4] == b"\x89PNG")
tid = v.list(kind="text")["items"][0]["id"]; ok("copy back text", v.copy_back(tid) is None and p.writes[-1] == ("text", v.text(tid)))
p.fail_write = "Another program is using the clipboard right now. Try again."; ok("copy back reports the platform's error", "Another program" in v.copy_back(tid)); p.fail_write = None
ok("copy back of a missing item", "no longer exists" in v.copy_back(424242))
# clear
v6, p6, d6 = newv(); [v6.add(text_snap("clear me %d about x" % i)) for i in range(5)]; v6.add(img_snap(9, 9, seed=3)); keepid = v6.list()["items"][-1]["id"]; v6.pin(keepid, True)
ok("clear all keeping pinned", v6.clear(True) == 5 and v6.stats()["items"] == 1 and v6.get(keepid) is not None)
ok("clear all including pinned also removes image files", v6.clear(False) == 1 and v6.stats()["items"] == 0 and os.listdir(os.path.join(d6, "images")) == [])
# corruption / other user
d7 = tempfile.mkdtemp(prefix="cv-"); v7 = vault.Vault(FakePlat(), d7); v7.add(text_snap("will be unreadable later")); v7.flush()
class OtherUser(FakePlat):
    def unprotect(self, b): raise OSError("DPAPI: not your data")
v8 = vault.Vault(OtherUser(), d7)
ok("history from another Windows account: moved aside, notice shown, fresh history", v8.stats()["items"] == 0 and "could not be decrypted" in v8.notice and any(n.startswith("history.bin.unreadable-") for n in os.listdir(d7)) and not os.path.exists(os.path.join(d7, "history.bin")))
d9 = tempfile.mkdtemp(prefix="cv-"); open(os.path.join(d9, "history.bin"), "wb").write(b"garbage not a vault"); v9 = vault.Vault(FakePlat(), d9)
ok("garbage history file handled", v9.stats()["items"] == 0 and v9.notice and v9.add(text_snap("works after")) == "added")
d10 = tempfile.mkdtemp(prefix="cv-"); v10 = vault.Vault(FakePlat(), d10); v10.add(text_snap("keep me please")); v10.add(img_snap(5, 5)); v10.flush()
open(os.path.join(d10, "images", "999.bin"), "wb").write(b"orphan"); [os.remove(os.path.join(d10, "images", f)) for f in os.listdir(os.path.join(d10, "images")) if f != "999.bin"]
v11 = vault.Vault(FakePlat(), d10); ok("image record whose file vanished is dropped; orphan files swept", v11.stats()["items"] == 1 and os.listdir(os.path.join(d10, "images")) == [])
dd = tempfile.mkdtemp(prefix="cv-"); pp = FakePlat(); vv = vault.Vault(pp, dd)
import json as _j
blob = pp.protect(zlib.compress(_j.dumps({"v": 1, "next_id": "x", "items": [1, None, {"id": "a"}, {"id": 1, "kind": "text", "text": 5}, {"id": 2, "kind": "text", "text": "ok", "time": "bad", "pinned": "yes"}, {"id": 3, "kind": "image"}]}).encode()))
open(os.path.join(dd, "history.bin"), "wb").write(b"CVLT1" + blob); vx = vault.Vault(pp, dd)
ok("malformed records inside a valid file are dropped, good ones kept and sanitised", vx.stats()["items"] == 1 and vx.get(2)["pinned"] is False and isinstance(vx.get(2)["time"], float) and vx.next_id == 3, vx.items)
# atomic write leaves no temp file; flush only when dirty
ok("flush writes only when something changed; no .tmp left", v.flush() in (True, False) and not any(n.endswith(".tmp") for n in os.listdir(d)) and v.flush() is False)
# concurrency
import threading
v12, p12, d12 = newv(); errs = []
def worker(k):
    try:
        for i in range(60): v12.add(text_snap("thread %d line %d some words" % (k, i))); v12.list("thread"); v12.flush()
    except Exception as e: errs.append(e)
ts = [threading.Thread(target=worker, args=(k,)) for k in range(6)]; [t.start() for t in ts]; [t.join() for t in ts]
ok("concurrent adds/searches/flushes from 6 threads: no errors, all items kept (limit 500)", not errs and v12.stats()["items"] == 360 and vault.Vault(p12, d12).stats()["items"] == 360, errs[:1])
for dd_ in (d, d3, d4, d5, d6, d7, d9, d10, d12, dd): shutil.rmtree(dd_, ignore_errors=True)
R.done()
