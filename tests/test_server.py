"""Server tests (box): token on every call, endpoints, security rules, tray/pause hooks, launcher smoke test (should not exit by itself)."""
import json, os, re, subprocess, sys, tempfile, threading, time, urllib.request, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import *
from fixtures import *
R = Results(); ok = R.ok
PORT = 18811; os.environ["CLIPVAULT_PORT"] = str(PORT)
tmp = tempfile.mkdtemp(prefix="cvs-"); os.environ["CLIPVAULT_DATA"] = tmp
import server
plat = FakePlat()
server.init(plat=plat, service_factory=FakeService, data_dir=tmp); server.on_start()
svc = FakeService.last
httpd = server.build_server(PORT); threading.Thread(target=httpd.serve_forever, daemon=True).start()
URL = "http://127.0.0.1:%d" % PORT
def req(path, method="GET", body=None, headers=None):
    r = urllib.request.Request(URL + path, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=10) as resp: return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e: return e.code, e.read(), dict(e.headers)
s, page, hdr = req("/"); token = re.search(rb'name="app-token" content="([^"]+)"', page).group(1).decode()
J = {"Content-Type": "application/json", "X-App-Token": token}; G = {"X-App-Token": token}
def get(path): s, b, h = req(path, headers=G); return s, (json.loads(b) if b[:1] in b"{[" else b)
def post(path, obj, headers=None): s, b, h = req(path, "POST", json.dumps(obj).encode(), headers or J); return s, json.loads(b)

ok("index served; token injected; strict CSP; nosniff; no-store", s == 200 and len(token) > 20 and "unsafe-inline" not in hdr["Content-Security-Policy"] and hdr["Cache-Control"] == "no-store" and hdr["X-Content-Type-Options"] == "nosniff")
ok("no inline script/style/handlers in html", not re.search(rb"<script(?![^>]*src=)[^>]*>|style=|onclick=|onerror=|javascript:", page))
_js = re.sub(r"/\*.*?\*/", "", open(os.path.join(ROOT, "web", "app.js")).read() + open(os.path.join(ROOT, "web", "core.js")).read(), flags=re.S)
ok("no innerHTML/eval/document.write in JS", not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function", _js))
for f in ("app.js", "core.js", "styles.css", "app.css", "favicon.svg"): ok("static " + f, req("/" + f)[0] == 200)
ok("path traversal / bad Host blocked", req("/..%2f..%2fvault.py")[0] == 404 and req("/../vault.py")[0] == 404 and req("/api/status", headers={"Host": "evil.example", **G})[0] == 403)
# every API GET needs the token
for p in ("/api/status", "/api/items", "/api/item?id=1", "/api/image?id=1"):
    ok("GET %s without token -> 403" % p.split("?")[0], req(p)[0] == 403 and req(p, headers={"X-App-Token": "wrong"})[0] == 403)
ok("token also accepted as ?t= (for <img>)", req("/api/status?t=" + token)[0] == 200)
ok("history is not reachable from a web page: no CORS headers, preflight refused", "Access-Control-Allow-Origin" not in req("/api/status", headers=G)[2] and req("/api/items", "OPTIONS")[0] in (404, 501, 405))
s, st = get("/api/status")
ok("status: listening, tray, encrypted flag, defaults, empty", s == 200 and st["listening"] is True and st["tray"] is True and st["paused"] is False and st["encrypted"] is True and st["stats"]["items"] == 0 and st["settings"]["max_items"] == 500 and svc.started, st)
# capture through the service (as Windows would)
ok("snapshots pushed by the clipboard service appear in the list", svc.push(text_snap("first copied thing about apples")) == "added" and svc.push(img_snap(30, 20, seed=1)) == "added" and svc.push(text_snap("second thing about pears", source="code.exe")) == "added")
s, r = get("/api/items"); items = r["items"]
ok("list: newest first, kinds, preview, source, sizes", s == 200 and r["total"] == 3 and items[0]["preview"].startswith("second") and items[1]["kind"] == "image" and items[1]["w"] == 30 and items[0]["source"] == "code.exe" and items[2]["chars"] == 31, items[0])
ok("search + kind filter + pinned filter + paging", get("/api/items?q=apples")[1]["total"] == 1 and get("/api/items?kind=image")[1]["total"] == 1 and get("/api/items?kind=text")[1]["total"] == 2 and get("/api/items?pinned=1")[1]["total"] == 0 and len(get("/api/items?limit=1")[1]["items"]) == 1 and get("/api/items?q=%28.*%5B")[1]["total"] == 0)
ok("bad parameters -> 400", get("/api/items?kind=audio")[0] == 400 and get("/api/items?offset=x")[0] == 400)
long = "L" * 5000; svc.push(text_snap(long + " end")); big = get("/api/items")[1]["items"][0]
ok("long text: list gets a clipped preview, /api/item the full text", len(big["preview"]) == 400 and big["more"] and get("/api/item?id=%d" % big["id"])[1]["text"] == long + " end")
ok("item for image / missing / bad id", get("/api/item?id=%d" % items[1]["id"])[1]["kind"] == "image" and get("/api/item?id=99999")[0] == 404 and get("/api/item?id=abc")[0] == 400 and get("/api/item")[0] == 400)
s, png, h = req("/api/image?id=%d&thumb=1" % items[1]["id"], headers=G)
ok("image endpoint serves a PNG (thumb and full), 404 for text/missing", s == 200 and png[:4] == b"\x89PNG" and h["Content-Type"] == "image/png" and req("/api/image?id=%d" % items[1]["id"], headers=G)[1][:4] == b"\x89PNG" and req("/api/image?id=%d" % items[0]["id"], headers=G)[0] == 404 and req("/api/image?id=zzz", headers=G)[0] == 400)
# POST security
ok("POST without token -> 403, wrong content type -> 415, bad JSON -> 400, oversize -> 413", req("/api/pause", "POST", b"{}", {"Content-Type": "application/json"})[0] == 403 and req("/api/pause", "POST", b"{}", {"Content-Type": "text/plain", "X-App-Token": token})[0] == 415 and req("/api/pause", "POST", b"[1]", J)[0] == 400 and req("/api/pause", "POST", b"{" + b" " * 300000 + b"}", J)[0] == 413)
# actions
ok("copy text and image back to the clipboard", post("/api/copy", {"id": items[2]["id"]})[1]["ok"] and plat.writes[-1] == ("text", "first copied thing about apples") and post("/api/copy", {"id": items[1]["id"]})[1]["ok"] and plat.writes[-1][0] == "image")
plat.fail_write = "clipboard busy"; r = post("/api/copy", {"id": items[2]["id"]})[1]; ok("copy failure is reported, not hidden", r["ok"] is False and r["error"] == "clipboard busy"); plat.fail_write = None
ok("copy validation", post("/api/copy", {})[0] == 400 and post("/api/copy", {"id": "x"})[0] == 400 and post("/api/copy", {"id": True})[0] == 400 and post("/api/copy", {"id": -1})[0] == 400 and not post("/api/copy", {"id": 99999})[1]["ok"])
ok("pin / unpin with validation", post("/api/pin", {"id": items[2]["id"], "on": True})[1]["ok"] and get("/api/items")[1]["items"][0]["id"] == items[2]["id"] and get("/api/items?pinned=1")[1]["total"] == 1 and post("/api/pin", {"id": items[2]["id"]})[0] == 400 and post("/api/pin", {"id": 99999, "on": True})[0] == 404 and post("/api/pin", {"id": items[2]["id"], "on": False})[1]["ok"])
ok("delete", post("/api/delete", {"id": items[2]["id"]})[1]["ok"] and get("/api/items")[1]["total"] == 3 and not post("/api/delete", {"id": items[2]["id"]})[1]["ok"] and post("/api/delete", {})[0] == 400)
# pause
ok("pause via API: nothing recorded; tray refreshed", post("/api/pause", {"paused": True})[1]["paused"] and svc.push(text_snap("copied while paused")) == "paused" and get("/api/status")[1]["paused"] and svc.refreshed >= 1 and get("/api/items?q=while")[1]["total"] == 0)
ok("pause validation", post("/api/pause", {})[0] == 400 and post("/api/pause", {"paused": "yes"})[0] == 400)
svc.cb["on_toggle_pause"](); ok("tray menu 'resume' toggles pause", get("/api/status")[1]["paused"] is False and svc.push(text_snap("back again with more words")) == "added")
# privacy through the whole stack
ok("password-manager marker and secret-looking text never stored; counters visible", svc.push(text_snap("topsecret", exclude="ExcludeClipboardContentFromMonitorProcessing")).startswith("skipped") and svc.push(text_snap("xK9#mP2$vL8@")).startswith("skipped") and get("/api/items?q=topsecret")[1]["total"] == 0 and get("/api/status")[1]["stats"]["counters"]["skipped_private"] == 1 and get("/api/status")[1]["stats"]["counters"]["skipped_sensitive"] == 1)
# clear
ok("clear needs confirm=true", post("/api/clear", {})[0] == 400 and post("/api/clear", {"confirm": "true"})[0] == 400 and post("/api/clear", {"confirm": True, "keep_pinned": "x"})[0] == 400 and get("/api/status")[1]["stats"]["items"] > 0)
pid = get("/api/items")[1]["items"][0]["id"]; post("/api/pin", {"id": pid, "on": True})
r = post("/api/clear", {"confirm": True, "keep_pinned": True})[1]; ok("clear keeping pinned", r["ok"] and get("/api/status")[1]["stats"]["items"] == 1)
r = post("/api/clear", {"confirm": True, "keep_pinned": False})[1]; ok("clear everything", get("/api/status")[1]["stats"]["items"] == 0 and os.listdir(os.path.join(tmp, "images")) == [])
# settings
ok("settings: numbers validated and saved", post("/api/settings", {"max_items": 100, "max_age_days": 7})[1]["settings"]["max_items"] == 100 and post("/api/settings", {"max_items": 3})[0] == 400 and post("/api/settings", {"skip_sensitive": "no"})[0] == 400 and post("/api/settings", {"bogus": 1})[0] == 400 and get("/api/status")[1]["settings"]["max_age_days"] == 7)
ok("autostart toggle goes through the platform; failure becomes a message", post("/api/settings", {"autostart": True})[1]["autostart"] is True and plat.auto and post("/api/settings", {"autostart": False})[1]["autostart"] is False and post("/api/settings", {"autostart": 1})[0] == 400)
plat.auto_error = "access denied"; r = post("/api/settings", {"autostart": True})[1]; ok("autostart error shown", "access denied" in r["autostart_error"]); plat.auto_error = None; post("/api/settings", {"autostart": False})
# saver thread persists without explicit flush
svc.push(text_snap("persist me via the saver thread")); time.sleep(2.6)
ok("saver thread writes history.bin by itself", os.path.exists(os.path.join(tmp, "history.bin")) and b"persist me" not in open(os.path.join(tmp, "history.bin"), "rb").read())
# tray open: focuses the window if there is one, else asks the launcher
opened = []; server.open_window_cb = lambda: opened.append(1)
svc.cb["on_open"](); plat.focus_result = True; svc.cb["on_open"]()
ok("tray 'Open': existing window is focused, otherwise a new window is requested", plat.focus_called == ["ClipVault", "ClipVault"] and opened == [1])
ok("tray 'Quit' sets the quit event", (svc.cb["on_quit"]() or True) and server.quit_event.is_set()); server.quit_event.clear()
server.on_stop(); ok("on_stop stops the service and flushes", svc.stopped)

# ---- launcher smoke test: it must keep running without a window until told to quit
env = dict(os.environ, CLIPVAULT_DATA=tempfile.mkdtemp(prefix="cvl-"), CLIPVAULT_PORT="18812", CLIPVAULT_ALLOW_INSECURE="1")
p = subprocess.Popen([sys.executable, os.path.join(ROOT, "launcher.py"), "--background", "--port", "18812"], env=env, cwd=ROOT)
try:
    for _ in range(60):
        try: urllib.request.urlopen("http://127.0.0.1:18812/", timeout=2); break
        except Exception: time.sleep(0.25)
    time.sleep(14)
    ok("launcher --background: still running after 14 s with no window and no browser (tray app does not self-exit)", p.poll() is None)
    pg = urllib.request.urlopen("http://127.0.0.1:18812/", timeout=5).read(); tk = re.search(rb'name="app-token" content="([^"]+)"', pg).group(1).decode()
    st2 = json.loads(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18812/api/status", headers={"X-App-Token": tk}), timeout=5).read())
    ok("launcher: serves; non-Windows test mode says NOT encrypted; clipboard listener off here", st2["version"] == "1.0.0" and st2["encrypted"] is False and st2["listening"] is False and os.path.isfile(os.path.join(env["CLIPVAULT_DATA"], "clipvault.log")), st2)
    p2 = subprocess.run([sys.executable, os.path.join(ROOT, "launcher.py"), "--background", "--port", "18812"], env=env, cwd=ROOT, timeout=20)
    ok("launcher: second instance exits 0 and the first keeps running", p2.returncode == 0 and p.poll() is None)
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:18812/api/quit", data=b"{}", method="POST", headers={"Content-Type": "application/json", "X-App-Token": tk}), timeout=5)
    try: p.wait(15)
    except subprocess.TimeoutExpired: pass
finally:
    if p.poll() is None: p.terminate(); p.wait(10)
ok("launcher: /api/quit ends the process cleanly", p.returncode == 0, p.returncode)
shutil.rmtree(tmp, ignore_errors=True); shutil.rmtree(env["CLIPVAULT_DATA"], ignore_errors=True)
R.done()
