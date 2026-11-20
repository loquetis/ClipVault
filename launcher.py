"""ClipVault desktop entry point (packaged as ClipVault.exe with PyInstaller --noconsole).

Same reviewed pattern as QuickFind / PulseScope 1.0.2: private Edge app-mode profile (no
extensions, sync or sign-in), port busy = already running, runs in the tray and keeps
recording after its window closes. Written by hand.
"""
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
import traceback
import webbrowser

APP = "ClipVault"
PORT_ENV = "CLIPVAULT_PORT"
WINDOW_SIZE = "1320,860"


def _arg_port(argv):
    if "--port" in argv:
        i = argv.index("--port")
        try:
            p = int(argv[i + 1])
            if 1024 <= p <= 65535:
                return p
        except (IndexError, ValueError):
            pass
        raise SystemExit("--port needs a number between 1024 and 65535")
    return None


ARGV = sys.argv[1:]
_port = _arg_port(ARGV)
if _port:
    os.environ[PORT_ENV] = str(_port)            # must happen before importing server
if sys.stdout is None:                            # --noconsole build: give print() somewhere to go
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")

import storage  # noqa: E402

os.makedirs(storage.DATA_DIR, exist_ok=True)
logging.basicConfig(filename=os.path.join(storage.DATA_DIR, APP.lower() + ".log"), level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger(APP.lower())


def find_edge():
    for env in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if base:
            c = os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe")
            if os.path.isfile(c):
                return c
    return shutil.which("msedge")


def open_window(url):
    edge = find_edge() if os.name == "nt" else None
    if edge:
        profile = os.path.join(storage.DATA_DIR, "window-profile")
        try:
            return subprocess.Popen([edge, "--app=" + url, "--user-data-dir=" + profile, "--no-first-run",
                                     "--no-default-browser-check", "--disable-extensions", "--disable-sync",
                                     "--disable-features=msImplicitSignin,msEdgeSyncConsent,msShowWelcomePage",
                                     "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
                                     "--disable-backgrounding-occluded-windows",
                                     "--window-size=" + WINDOW_SIZE])
        except OSError:
            log.exception("could not start Edge; falling back to the default browser")
    webbrowser.open(url)
    return None


_window = None
_window_lock = threading.Lock()
_mutex = None


def already_running(port):
    """Windows lets two processes listen on the same port (SO_REUSEADDR), so a failed bind cannot be relied on to detect a
    running copy. Ask the port instead, and also hold a named mutex so two copies starting at the same moment cannot both win."""
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0):
            return True
    except OSError:
        pass
    global _mutex
    if os.name == "nt":
        try:
            import ctypes
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            k.CreateMutexW.restype = ctypes.c_void_p
            k.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
            _mutex = k.CreateMutexW(None, False, "Local\\ClipVault-single-instance")
            if ctypes.get_last_error() == 183:           # ERROR_ALREADY_EXISTS
                return True
        except Exception:  # noqa: BLE001
            log.exception("could not create the single-instance mutex")
    return False


def show_window(url):
    """Open the UI (once): if our private Edge window is still open it is brought to the front instead of opening another."""
    global _window
    with _window_lock:
        if _window is not None and _window.poll() is None:
            try:
                import clipwin
                clipwin.focus_window("ClipVault")
            except Exception:  # noqa: BLE001
                pass
            return
        _window = open_window(url)


def main():
    """ClipVault lives in the tray: closing its window does NOT quit it (that would stop recording). It quits from the tray
    menu ("Quit ClipVault"), the Quit button in the app, or when the PC shuts down. --background starts it tray-only."""
    import server  # imported late so the port env var and logging are already set up
    url = f"http://{server.HOST}:{server.PORT}/"
    background = "--background" in ARGV
    no_window = "--no-window" in ARGV or background
    httpd = None
    if not already_running(server.PORT):
        try:
            httpd = server.build_server()
        except OSError:
            httpd = None
    if httpd is None:
        log.info("port %s busy: %s is already running, opening its window", server.PORT, APP)
        if not no_window:
            open_window(url)
        return 0
    server.open_window_cb = lambda: show_window(url)
    server.on_start()
    threading.Thread(target=httpd.serve_forever, name="http", daemon=True).start()
    log.info("serving %s (pid %s)%s", url, os.getpid(), " in the background" if background else "")
    if not no_window:
        show_window(url)
    try:
        while not server.quit_event.is_set():
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        with _window_lock:
            if _window is not None and _window.poll() is None:
                _window.terminate()   # only our own private-profile Edge process
        server.on_stop()
        httpd.shutdown()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception:
        log.error("fatal error\n%s", traceback.format_exc())
        sys.exit(1)
