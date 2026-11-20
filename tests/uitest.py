"""UI test on the box: headless Chrome against the real server with a fake clipboard service."""
import json, os, re, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *
from fixtures import *
from playwright.sync_api import sync_playwright
R = Results(); ok = R.ok
PORT = 18813; os.environ["CLIPVAULT_PORT"] = str(PORT)
tmp = tempfile.mkdtemp(prefix="cvu-"); os.environ["CLIPVAULT_DATA"] = tmp
import server
plat = FakePlat(); server.init(plat=plat, service_factory=FakeService, data_dir=tmp); server.on_start(); svc = FakeService.last
httpd = server.build_server(PORT); threading.Thread(target=httpd.serve_forever, daemon=True).start()
URL = "http://127.0.0.1:%d/" % PORT
HOST = "<img src=x onerror=window.__pwn=1><b>bold</b>"
svc.push(text_snap("Dear team,\nThe quarterly numbers are in. Revenue is up 12% and churn is down.\nLet's discuss on Monday.", "OUTLINE.EXE"))
svc.push(text_snap("https://example.com/docs/getting-started?ref=clipvault", "msedge.exe"))
svc.push(img_snap(160, 100, seed=40, source="SnippingTool.exe"))
svc.push(text_snap(HOST + " end", "notepad.exe"))
svc.push(text_snap("def total(items):\n    return sum(i.price * i.qty for i in items)", "Code.exe"))
LONG = "".join("line %d of a long document\n" % i for i in range(300))
svc.push(text_snap(LONG, "WINWORD.EXE"))
errors = []
def rows(pg): return pg.locator("#list li.clip")
with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    pg = b.new_context(viewport={"width": 1320, "height": 860}).new_page()
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None); pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(URL); pg.wait_for_selector("#list li.clip"); pg.wait_for_timeout(400)
    ok("title, 6 items, newest first", pg.title() == "ClipVault" and rows(pg).count() == 6 and "line 0 of a long" in rows(pg).first.inner_text(), rows(pg).count())
    ok("hostile text is shown as text; no injected elements", pg.locator("#list").inner_text().count("<img src=x") == 1 and pg.evaluate("document.querySelectorAll('#list img[src=x], #list b').length") == 0 and pg.evaluate("window.__pwn") is None)
    ok("image thumbnail loads (token in URL) with real pixels", pg.locator("#list img.thumb").count() == 1 and pg.evaluate("document.querySelector('#list img.thumb').naturalWidth") == 160)
    ok("cards: items, size, skipped", "6" in pg.inner_text("#cards") and "saved items" in pg.inner_text("#cards").lower() and "skipped for privacy" in pg.inner_text("#cards").lower(), pg.inner_text("#cards"))
    ok("meta shows source, chars/lines, image dimensions", "WINWORD.EXE" in rows(pg).first.inner_text() and "300 lines" in rows(pg).first.inner_text() and "160×100" in pg.locator("#list li", has=pg.locator("img.thumb")).inner_text(), rows(pg).first.inner_text()[-120:])
    ok("status: recording; side button says Pause", "Recording" in pg.inner_text("#status") and pg.inner_text("#btn-pause") == "Pause recording")
    # detail
    rows(pg).first.click(); pg.wait_for_timeout(500)
    ok("click shows the FULL long text in the detail pane", "line 299 of a long document" in pg.inner_text("#detail .fulltext") and "Copy to clipboard" in pg.inner_text("#detail"))
    pg.locator("#list li", has=pg.locator("img.thumb")).click(); pg.wait_for_timeout(400)
    ok("image detail shows the full image", pg.evaluate("document.querySelector('#detail img.full').naturalWidth") == 160 and "Image 160×100" in pg.inner_text("#detail h2"))
    # copy
    rows(pg).nth(1).hover(); rows(pg).nth(1).locator("button:has-text('Copy')").click(force=True); pg.wait_for_timeout(300)
    ok("Copy button writes to the clipboard through the platform and says so", plat.writes and plat.writes[-1][0] == "text" and "Copied" in pg.inner_text("#toast") and "def total" in plat.writes[-1][1], str(plat.writes[-1:])[:100])
    rows(pg).nth(4).focus(); pg.keyboard.press("Enter"); pg.wait_for_timeout(300)
    ok("Enter on a focused row copies it", "https://example.com" in plat.writes[-1][1])
    # search + chips
    pg.fill("#q", "quarterly"); pg.wait_for_timeout(700); ok("search filters the list", rows(pg).count() == 1 and "Revenue is up" in rows(pg).first.inner_text())
    pg.fill("#q", "zzzz"); pg.wait_for_timeout(700); ok("no match message", rows(pg).count() == 0 and "Nothing matches" in pg.inner_text("#empty")); pg.fill("#q", ""); pg.wait_for_timeout(700)
    pg.click('.chip[data-kind="image"]'); pg.wait_for_timeout(600); ok("Images chip", rows(pg).count() == 1 and pg.locator("#list img.thumb").count() == 1)
    pg.click('.chip[data-kind="text"]'); pg.wait_for_timeout(600); ok("Text chip", rows(pg).count() == 5)
    pg.click('.chip[data-kind=""]'); pg.wait_for_timeout(600)
    # pin
    rows(pg).nth(2).locator(".star").click(); pg.wait_for_timeout(700)
    ok("pinning moves the item to the top with a filled star", rows(pg).first.locator(".star.on").count() == 1 and rows(pg).count() == 6)
    pg.click('.chip[data-kind="pinned"]'); pg.wait_for_timeout(600); ok("Pinned chip shows only pinned", rows(pg).count() == 1); pg.click('.chip[data-kind=""]'); pg.wait_for_timeout(600)
    # live update: new copy appears without reload
    svc.push(text_snap("a brand new copy arrives while the page is open", "chrome.exe")); pg.wait_for_timeout(3600)
    ok("new clipboard items appear by themselves", "brand new copy" in pg.inner_text("#list") and rows(pg).count() == 7)
    # delete
    n = rows(pg).count(); rows(pg).nth(1).hover(); rows(pg).nth(1).locator("button:has-text('Delete')").click(force=True); pg.wait_for_timeout(700)
    ok("Delete removes one item (no confirm needed for a single item)", rows(pg).count() == n - 1)
    # pause
    pg.click("#btn-pause"); pg.wait_for_timeout(800)
    ok("pause: banner, button turns into Resume, status says Paused", "Recording is paused" in pg.inner_text("#banners") and pg.inner_text("#btn-pause") == "Resume recording" and "Paused" in pg.inner_text("#status"))
    svc.push(text_snap("should not be saved while paused", "x.exe")); pg.wait_for_timeout(3200); ok("nothing recorded while paused", "should not be saved" not in pg.inner_text("#list"))
    pg.click("#btn-pause"); pg.wait_for_timeout(800); ok("resume", pg.inner_text("#btn-pause") == "Pause recording" and pg.locator("#banners .notice").count() == 0)
    # privacy counters
    svc.push(text_snap("pw", exclude="ExcludeClipboardContentFromMonitorProcessing")); svc.push(text_snap("Tr0ub4dor&3")); pg.wait_for_timeout(3200)
    ok("skipped-for-privacy card counts private + secret-looking, shows no content", "2" in pg.locator("#cards .card").nth(2).inner_text() and "1 private, 1 secret-looking" in pg.inner_text("#cards") and "Tr0ub4dor" not in pg.inner_text("body"))
    # clear all with confirmation
    total = rows(pg).count()
    pg.click("#btn-clear"); pg.wait_for_selector(".modal")
    ok("Clear all asks first, mentions the count, offers keep-pinned (ticked)", "Delete the whole history?" in pg.inner_text(".modal h2") and "permanently" in pg.inner_text(".modal") and pg.locator(".modal input[type=checkbox]").is_checked())
    pg.click(".modal >> text=Cancel"); pg.wait_for_timeout(300); ok("cancel keeps everything", rows(pg).count() == total and server.V.stats()["items"] == total)
    pg.click("#btn-clear"); pg.wait_for_selector(".modal"); pg.click(".modal button.danger"); pg.wait_for_timeout(900)
    ok("confirm: everything but the pinned item is deleted", rows(pg).count() == 1 and rows(pg).first.locator(".star.on").count() == 1 and server.V.stats()["items"] == 1, rows(pg).count())
    pg.click("#btn-clear"); pg.wait_for_selector(".modal"); pg.uncheck(".modal input[type=checkbox]"); pg.click(".modal button.danger"); pg.wait_for_timeout(900)
    ok("unticking keep-pinned deletes the pinned item too; empty state text", rows(pg).count() == 0 and "Nothing recorded yet" in pg.inner_text("#empty") and pg.locator("#detail").inner_text().startswith("Select"))
    # settings
    pg.click('[data-view="settings"]'); pg.wait_for_timeout(400)
    ok("settings show current values", pg.input_value("#o-max_items") == "500" and pg.input_value("#o-max_age_days") == "30" and pg.is_checked("#o-skip_sensitive") and pg.is_checked("#o-capture_images"))
    pg.select_option("#o-max_items", "100"); pg.wait_for_timeout(500); ok("changing a limit saves it", server.V.s["max_items"] == 100 and "Saved" in pg.inner_text("#toast"))
    pg.select_option("#o-max_age_days", "0"); pg.wait_for_timeout(400); ok("never delete by age", server.V.s["max_age_days"] == 0)
    pg.uncheck("#o-skip_sensitive"); pg.wait_for_timeout(400); ok("secret skipping can be turned off", server.V.s["skip_sensitive"] is False); pg.check("#o-skip_sensitive"); pg.wait_for_timeout(300)
    pg.check("#o-autostart"); pg.wait_for_timeout(500); ok("start with Windows goes to the platform", plat.auto is True); pg.uncheck("#o-autostart"); pg.wait_for_timeout(400)
    plat.auto_error = "access denied"; pg.check("#o-autostart"); pg.wait_for_timeout(600); ok("startup-entry error is displayed", "access denied" in pg.inner_text("#auto-err")); plat.auto_error = None; pg.uncheck("#o-autostart"); pg.wait_for_timeout(300)
    ok("privacy text explains DPAPI and the private formats", "DPAPI" in pg.inner_text("#v-settings") and "ExcludeClipboardContentFromMonitorProcessing" in pg.inner_text("#v-settings") and "CanIncludeInClipboardHistory" in pg.inner_text("#v-settings"))
    pg.select_option("#theme", "light"); ok("theme", pg.evaluate("document.documentElement.dataset.theme") == "light"); pg.select_option("#theme", "dark")
    # quit button
    pg.click("#btn-quit"); pg.wait_for_selector(".modal"); pg.click(".modal >> text=Cancel"); pg.wait_for_timeout(300); ok("Quit asks first; cancel does nothing", not server.quit_event.is_set())
    pg.click('[data-view="history"]'); pg.set_viewport_size({"width": 720, "height": 800}); pg.wait_for_timeout(300)
    svc.push(text_snap("narrow window item with some words", "a.exe")); pg.wait_for_timeout(3200); ok("narrow window: list and detail stack, still usable", rows(pg).count() == 1 and pg.locator("#q").is_visible()); pg.set_viewport_size({"width": 1320, "height": 860})
    ok("no console/page errors", not errors, errors[:3])
    b.close()
import shutil; shutil.rmtree(tmp, ignore_errors=True)
R.done()
