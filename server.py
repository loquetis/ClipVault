"""ClipVault routes. Clipboard history is sensitive, so every API call (reads too) needs the per-launch token, and the
history is only ever held decrypted in this process's memory."""
import logging
import os
import threading

import appserver
import storage
import vault as vault_mod
from appserver import BadRequest, NotFound

kit = appserver.Kit("ClipVault", "CLIPVAULT_PORT", 8774)
kit.protect_get = True
HOST, PORT = appserver.HOST, kit.port
last_seen = kit.last_seen
build_server = kit.build_server
VERSION = "1.0.0"
log = logging.getLogger("clipvault.server")
quit_event = threading.Event()
STOP = threading.Event()
V = None
SVC = None
PLAT = None
open_window_cb = None            # set by the launcher
state = {"autostart_error": ""}
_threads = []


class InsecurePlatform:
    """ONLY for tests/dev on non-Windows (CLIPVAULT_ALLOW_INSECURE=1): reversible scrambling, not encryption."""
    def protect(self, b):
        return bytes(x ^ 0x5A for x in b)
    unprotect = protect
    def write_text(self, t): return None
    def write_image(self, d, p): return None
    def autostart_get(self): return False
    def autostart_set(self, on): pass
    def focus_window(self, t="ClipVault"): return False


class NullService:
    listener_ok = False; tray_ok = False; error = "clipboard listener is Windows only"
    def __init__(self, *a, **k): pass
    def start(self): return False
    def stop(self): pass
    def refresh(self): pass


def init(plat=None, service_factory=None, data_dir=None):
    global V, PLAT, SVC
    if plat is None:
        if os.name == "nt":
            import clipwin
            plat = clipwin.WinPlatform()
        elif os.environ.get("CLIPVAULT_ALLOW_INSECURE") == "1":
            plat = InsecurePlatform()
        else:
            raise SystemExit("ClipVault needs Windows (DPAPI encryption).")
    PLAT = plat
    V = vault_mod.Vault(plat, data_dir)
    if service_factory is None:
        if os.name == "nt":
            import clipwin
            service_factory = clipwin.Service
        else:
            service_factory = NullService
    SVC = service_factory(on_snapshot=_on_snapshot, on_open=_open, on_toggle_pause=_toggle_pause, on_quit=quit_event.set, is_paused=lambda: V.paused)


def _on_snapshot(snap):
    res = V.add(snap)
    if res.startswith("skipped"):
        log.info("skipped a clipboard item: %s", res)       # reason only, never content
    return res


def _open():
    if PLAT.focus_window("ClipVault"):
        return
    if open_window_cb:
        open_window_cb()


def _toggle_pause():
    V.paused = not V.paused
    SVC.refresh()


def _saver():
    n = 0
    while not STOP.wait(2.0):
        try:
            V.flush()
            n += 1
            if n % 150 == 0:
                V.enforce()                      # ages out old items for a long-running session
        except Exception:  # noqa: BLE001
            log.exception("saving the history failed")


def on_start():
    if V is None:
        init()
    if os.name == "nt":
        try:
            import ctypes
            k = ctypes.windll.kernel32
            k.SetPriorityClass(k.GetCurrentProcess(), 0x4000)
        except Exception:  # noqa: BLE001
            pass
    STOP.clear()
    ok = SVC.start()
    log.info("clipboard listener %s, tray icon %s%s", "on" if ok else "OFF", "on" if getattr(SVC, "tray_ok", False) else "OFF", (" (" + SVC.error + ")") if getattr(SVC, "error", "") else "")
    t = threading.Thread(target=_saver, name="saver", daemon=True)
    t.start()
    _threads.append(t)


def on_stop():
    STOP.set()
    try:
        SVC.stop()
    finally:
        if V:
            V.flush()


def _id(body_or_q, key="id"):
    v = body_or_q.get(key)
    if isinstance(v, str) and v.isdigit():
        v = int(v)
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise BadRequest("id is required")
    return v


@kit.get("/api/status")
def status(_q):
    st = V.stats()
    return {"version": VERSION, "paused": V.paused, "listening": bool(getattr(SVC, "listener_ok", False)), "tray": bool(getattr(SVC, "tray_ok", False)),
            "monitor_error": getattr(SVC, "error", ""), "stats": st, "settings": V.s, "autostart": bool(PLAT.autostart_get()), "autostart_error": state["autostart_error"],
            "notice": V.notice, "data_dir": V.dir, "encrypted": not isinstance(PLAT, InsecurePlatform)}


@kit.get("/api/items")
def items(q):
    try:
        off = max(0, int(q.get("offset", "0")))
        lim = min(200, max(1, int(q.get("limit", "100"))))
    except ValueError:
        raise BadRequest("offset and limit must be numbers") from None
    kind = q.get("kind", "")
    if kind not in ("", "text", "image"):
        raise BadRequest("kind must be text or image")
    return V.list(q.get("q", "")[:300], kind, q.get("pinned") == "1", off, lim)


@kit.get("/api/item")
def item(q):
    i = _id(q)
    it = V.get(i)
    if not it:
        raise NotFound("That item no longer exists.")
    if it["kind"] == "text":
        return {"id": i, "kind": "text", "text": it["text"]}
    return {"id": i, "kind": "image", "w": it.get("w"), "h": it.get("h")}


@kit.raw("/api/image")
def image(q):
    i = _id(q)
    png = V.image(i, thumb=q.get("thumb") == "1")
    if png is None:
        return 404, b'{"error": "not found"}', "application/json", {}
    return 200, png, "image/png", {}


@kit.post("/api/copy")
def copy(body):
    err = V.copy_back(_id(body))
    return {"ok": err is None, "error": err}


@kit.post("/api/pin")
def pin(body):
    on = body.get("on")
    if not isinstance(on, bool):
        raise BadRequest("on must be true or false")
    if not V.pin(_id(body), on):
        raise NotFound("That item no longer exists.")
    return {"ok": True}


@kit.post("/api/delete")
def delete(body):
    return {"ok": V.delete(_id(body))}


@kit.post("/api/clear")
def clear(body):
    if body.get("confirm") is not True:
        raise BadRequest("confirm is required")
    keep = body.get("keep_pinned", True)
    if not isinstance(keep, bool):
        raise BadRequest("keep_pinned must be true or false")
    return {"ok": True, "removed": V.clear(keep)}


@kit.post("/api/pause")
def pause(body):
    p = body.get("paused")
    if not isinstance(p, bool):
        raise BadRequest("paused must be true or false")
    V.paused = p
    SVC.refresh()
    return {"ok": True, "paused": V.paused}


@kit.post("/api/settings")
def settings(body):
    body = dict(body)
    auto = body.pop("autostart", None)
    try:
        if auto is not None:
            if not isinstance(auto, bool):
                raise ValueError("autostart must be true or false")
            try:
                PLAT.autostart_set(auto)
                state["autostart_error"] = ""
            except OSError as e:
                state["autostart_error"] = "Could not change the Windows startup entry: %s" % e
        s = V.set_settings(body) if body else dict(V.s)
    except ValueError as e:
        raise BadRequest(str(e)) from None
    return {"ok": True, "settings": s, "autostart": bool(PLAT.autostart_get()), "autostart_error": state["autostart_error"]}


@kit.post("/api/quit")
def quit_app(_b):
    quit_event.set()
    return {"ok": True}
