"""Make screenshot.png with demo data (made-up copies), headless Chrome 1280x820."""
import os, struct, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *
from fixtures import *
from playwright.sync_api import sync_playwright
from PIL import Image, ImageDraw
PORT = 18815; os.environ["CLIPVAULT_PORT"] = str(PORT)
tmp = tempfile.mkdtemp(prefix="cvshot-"); os.environ["CLIPVAULT_DATA"] = tmp
import server, vault
clk = [time.time() - 3 * 3600]
plat = FakePlat(); server.init(plat=plat, service_factory=FakeService, data_dir=tmp); server.V.clock = lambda: clk[0]; server.on_start(); svc = FakeService.last
def dib_from(im):
    im = im.convert("RGB"); w, h = im.size; stride = ((w * 24 + 31) // 32) * 4; px = im.tobytes(); rows = []
    for y in range(h - 1, -1, -1):
        r = bytearray(px[y * w * 3:(y + 1) * w * 3]); r[0::3], r[2::3] = px[y * w * 3 + 2:(y + 1) * w * 3:3], px[y * w * 3:(y + 1) * w * 3:3]; rows.append(bytes(r) + b"\0" * (stride - w * 3))
    return struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, stride * h, 0, 0, 0, 0) + b"".join(rows)
im = Image.new("RGB", (480, 300), (24, 32, 56)); g = ImageDraw.Draw(im)
for i in range(0, 300, 6): g.line((0, i, 480, 300 - i), fill=(40 + i // 2, 80 + i // 3, 200 - i // 2))
g.rounded_rectangle((120, 70, 360, 230), radius=18, fill=(245, 245, 250)); g.text((150, 135), "Q3 revenue  +12%", fill=(20, 30, 60)); g.rectangle((150, 170, 330, 190), fill=(62, 106, 225))
demo = [
 ("Dear team,\nThe quarterly numbers are in: revenue is up 12% and churn is down. Let's walk through the details on Monday.", "OUTLINE.EXE", 150),
 ("https://example.com/docs/getting-started?ref=clipvault", "msedge.exe", 140),
 (None, "SnippingTool.exe", 15),
 ("def total(items):\n    return sum(i.price * i.qty for i in items)", "Code.exe", 95),
 ("Flight LH 454 · Thu 26 Nov · 09:40 → 12:55\nConfirmation: 7K3P2X", "chrome.exe", 70),
 ("meeting-notes-2026-11-19.md", "explorer.exe", 40),
 ("SELECT name, email FROM customers WHERE signup_date > '2026-01-01' ORDER BY name;", "ssms.exe", 22),
 ("+1 (555) 014-2290", "Teams.exe", 9),
 ("Thanks! I'll send the updated invoice tomorrow morning.", "OUTLOOK.EXE", 3),
]
for text, src, mins_ago in demo:
    clk[0] = time.time() - mins_ago * 60
    if text is None: svc.push(vault.Snapshot(kind="image", dib=dib_from(im), source=src))
    else: svc.push(text_snap(text, src))
server.V.pin(server.V.list("getting-started")["items"][0]["id"], True)
clk[0] = time.time()
svc.push(vault.Snapshot(kind="text", text="hunter2-password-xyz", exclude="ExcludeClipboardContentFromMonitorProcessing"))
svc.push(text_snap("Tr0ub4dor&3"))
httpd = server.build_server(PORT); threading.Thread(target=httpd.serve_forever, daemon=True).start()
URL = "http://127.0.0.1:%d/" % PORT
with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    pg = b.new_context(viewport={"width": 1280, "height": 820}).new_page()
    pg.goto(URL); pg.wait_for_selector("#list li.clip"); pg.wait_for_timeout(600)
    pg.locator("#list li", has_text="Flight LH").click(); pg.wait_for_timeout(600); pg.evaluate("document.querySelector('.list-panel').scrollTop = 0"); pg.mouse.move(1270, 810); pg.wait_for_timeout(200)
    out = os.path.join(ROOT, "screenshot.png"); pg.screenshot(path=out); print("saved", out); b.close()
import shutil; shutil.rmtree(tmp, ignore_errors=True)
