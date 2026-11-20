"""Windows side of ClipVault: DPAPI, clipboard reading/writing, the clipboard-change listener and the tray icon.
Everything is plain ctypes (no pywin32, no Pillow). Only meaningful on Windows."""
import ctypes
import os
import queue
import sys
import threading
import time
from ctypes import wintypes

import vault

if os.name != "nt":                                      # importable on other systems for the tests; nothing here is used there
    raise ImportError("clipwin is Windows only")

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
LRESULT = ctypes.c_ssize_t
HANDLE = ctypes.c_void_p

CF_UNICODETEXT, CF_DIB, CF_DIBV5 = 13, 8, 17
WM_CLOSE, WM_DESTROY, WM_COMMAND, WM_NULL, WM_APP, WM_CLIPBOARDUPDATE = 0x10, 0x2, 0x111, 0x0, 0x8000, 0x031D
WM_LBUTTONUP, WM_RBUTTONUP, WM_LBUTTONDBLCLK = 0x202, 0x205, 0x203
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP = 1, 2, 4
TRAY_MSG, REFRESH_MSG = WM_APP + 1, WM_APP + 2
ID_OPEN, ID_PAUSE, ID_QUIT = 1001, 1002, 1003
MAX_DIB = 200 * 1024 * 1024

user32.OpenClipboard.argtypes = [HANDLE]; user32.OpenClipboard.restype = wintypes.BOOL
user32.CloseClipboard.restype = wintypes.BOOL
user32.EmptyClipboard.restype = wintypes.BOOL
user32.EnumClipboardFormats.argtypes = [wintypes.UINT]; user32.EnumClipboardFormats.restype = wintypes.UINT
user32.GetClipboardFormatNameW.argtypes = [wintypes.UINT, wintypes.LPWSTR, ctypes.c_int]; user32.GetClipboardFormatNameW.restype = ctypes.c_int
user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]; user32.RegisterClipboardFormatW.restype = wintypes.UINT
user32.GetClipboardData.argtypes = [wintypes.UINT]; user32.GetClipboardData.restype = HANDLE
user32.SetClipboardData.argtypes = [wintypes.UINT, HANDLE]; user32.SetClipboardData.restype = HANDLE
user32.GetClipboardOwner.restype = HANDLE
user32.GetClipboardSequenceNumber.restype = wintypes.DWORD
user32.GetWindowThreadProcessId.argtypes = [HANDLE, ctypes.POINTER(wintypes.DWORD)]; user32.GetWindowThreadProcessId.restype = wintypes.DWORD
user32.AddClipboardFormatListener.argtypes = [HANDLE]; user32.AddClipboardFormatListener.restype = wintypes.BOOL
user32.RemoveClipboardFormatListener.argtypes = [HANDLE]; user32.RemoveClipboardFormatListener.restype = wintypes.BOOL
user32.DefWindowProcW.argtypes = [HANDLE, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]; user32.DefWindowProcW.restype = LRESULT
user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]; user32.FindWindowW.restype = HANDLE
user32.ShowWindow.argtypes = [HANDLE, ctypes.c_int]
user32.IsIconic.argtypes = [HANDLE]
user32.SetForegroundWindow.argtypes = [HANDLE]
user32.PostMessageW.argtypes = [HANDLE, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.DestroyWindow.argtypes = [HANDLE]
user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
user32.CreatePopupMenu.restype = HANDLE
user32.AppendMenuW.argtypes = [HANDLE, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
user32.TrackPopupMenu.argtypes = [HANDLE, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, HANDLE, HANDLE]; user32.TrackPopupMenu.restype = wintypes.UINT
user32.DestroyMenu.argtypes = [HANDLE]
user32.LoadIconW.argtypes = [HANDLE, HANDLE]; user32.LoadIconW.restype = HANDLE
user32.DestroyIcon.argtypes = [HANDLE]
user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]; user32.RegisterWindowMessageW.restype = wintypes.UINT
user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), HANDLE, wintypes.UINT, wintypes.UINT]; user32.GetMessageW.restype = ctypes.c_int
user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]; user32.DispatchMessageW.restype = LRESULT
user32.PostQuitMessage.argtypes = [ctypes.c_int]
kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]; kernel32.GlobalAlloc.restype = HANDLE
kernel32.GlobalLock.argtypes = [HANDLE]; kernel32.GlobalLock.restype = HANDLE
kernel32.GlobalUnlock.argtypes = [HANDLE]; kernel32.GlobalUnlock.restype = wintypes.BOOL
kernel32.GlobalSize.argtypes = [HANDLE]; kernel32.GlobalSize.restype = ctypes.c_size_t
kernel32.GlobalFree.argtypes = [HANDLE]; kernel32.GlobalFree.restype = HANDLE
kernel32.LocalFree.argtypes = [HANDLE]; kernel32.LocalFree.restype = HANDLE
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]; kernel32.OpenProcess.restype = HANDLE
kernel32.CloseHandle.argtypes = [HANDLE]
kernel32.QueryFullProcessImageNameW.argtypes = [HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]; kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]; kernel32.GetModuleHandleW.restype = HANDLE
shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, HANDLE]; shell32.Shell_NotifyIconW.restype = wintypes.BOOL
shell32.ExtractIconExW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(HANDLE), ctypes.POINTER(HANDLE), wintypes.UINT]; shell32.ExtractIconExW.restype = wintypes.UINT


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


crypt32.CryptProtectData.argtypes = [ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB), HANDLE, HANDLE, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
crypt32.CryptProtectData.restype = wintypes.BOOL
crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(DATA_BLOB), HANDLE, HANDLE, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
crypt32.CryptUnprotectData.restype = wintypes.BOOL
ENTROPY = b"ClipVault-v1"
UI_FORBIDDEN = 0x1


def _blob(b):
    buf = (ctypes.c_ubyte * max(1, len(b))).from_buffer_copy(b or b"\0")
    return DATA_BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))), buf


def _take(out):
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, HANDLE))


def protect(data):
    """DPAPI, current Windows user. Only this user on this PC can decrypt."""
    src, keep1 = _blob(data)
    ent, keep2 = _blob(ENTROPY)
    out = DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(src), "ClipVault", ctypes.byref(ent), None, None, UI_FORBIDDEN, ctypes.byref(out)):
        raise OSError("CryptProtectData failed (%d)" % ctypes.get_last_error())
    return _take(out)


def unprotect(data):
    src, keep1 = _blob(data)
    ent, keep2 = _blob(ENTROPY)
    out = DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(src), None, ctypes.byref(ent), None, None, UI_FORBIDDEN, ctypes.byref(out)):
        raise OSError("CryptUnprotectData failed (%d)" % ctypes.get_last_error())
    return _take(out)


def _fmt_id(name):
    return user32.RegisterClipboardFormatW(name)


_EXCLUDE_MONITOR = _CAN_INCLUDE = _VIEWER_IGNORE = _PNG = None


def _ids():
    global _EXCLUDE_MONITOR, _CAN_INCLUDE, _VIEWER_IGNORE, _PNG
    if _EXCLUDE_MONITOR is None:
        _EXCLUDE_MONITOR = _fmt_id("ExcludeClipboardContentFromMonitorProcessing")
        _CAN_INCLUDE = _fmt_id("CanIncludeInClipboardHistory")
        _VIEWER_IGNORE = _fmt_id("Clipboard Viewer Ignore")
        _PNG = _fmt_id("PNG")


def open_clipboard(hwnd=None, tries=12):
    for n in range(tries):
        if user32.OpenClipboard(hwnd):
            return True
        time.sleep(0.02 * (n + 1))
    return False


def _global_bytes(fmt, limit):
    h = user32.GetClipboardData(fmt)
    if not h:
        return None
    size = kernel32.GlobalSize(h)
    if size > limit:
        raise OverflowError("clipboard data larger than %d bytes" % limit)
    p = kernel32.GlobalLock(h)
    if not p:
        return None
    try:
        return ctypes.string_at(p, size)
    finally:
        kernel32.GlobalUnlock(h)


def _source_app():
    try:
        owner = user32.GetClipboardOwner()
        if not owner:
            return ""
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(owner, ctypes.byref(pid))
        if pid.value == os.getpid():
            return "ClipVault"
        h = kernel32.OpenProcess(0x1000, False, pid.value)
        if not h:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(520)
            n = wintypes.DWORD(520)
            if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
                return os.path.basename(buf.value)
        finally:
            kernel32.CloseHandle(h)
    except Exception:  # noqa: BLE001
        pass
    return ""


def read_snapshot(max_text=vault.HARD_MAX_TEXT * 2, hwnd=None):
    """One read of the clipboard. Returns a vault.Snapshot, or None if the clipboard stayed locked by another program."""
    _ids()
    seq = user32.GetClipboardSequenceNumber()
    if not open_clipboard(hwnd):
        return None
    try:
        fmts, names = [], []
        f = 0
        while True:
            f = user32.EnumClipboardFormats(f)
            if not f:
                break
            fmts.append(f)
            if f >= 0xC000:
                b = ctypes.create_unicode_buffer(128)
                if user32.GetClipboardFormatNameW(f, b, 128):
                    names.append(b.value)
        exclude = None
        if _EXCLUDE_MONITOR in fmts:
            exclude = "ExcludeClipboardContentFromMonitorProcessing"
        elif _VIEWER_IGNORE in fmts:
            exclude = "Clipboard Viewer Ignore"
        elif _CAN_INCLUDE in fmts:
            d = _global_bytes(_CAN_INCLUDE, 64)
            if not d or int.from_bytes(d[:4].ljust(4, b"\0"), "little") == 0:
                exclude = "CanIncludeInClipboardHistory=0"
        snap = vault.Snapshot(seq=seq, formats=names, exclude=exclude, source=_source_app())
        if exclude:
            return snap                                   # never even read the content
        try:
            if CF_UNICODETEXT in fmts:
                raw = _global_bytes(CF_UNICODETEXT, max_text)
                if raw is not None:
                    snap.kind = "text"
                    snap.text = raw.decode("utf-16-le", "replace").split("\0", 1)[0]
            elif CF_DIB in fmts or CF_DIBV5 in fmts:
                raw = _global_bytes(CF_DIB if CF_DIB in fmts else CF_DIBV5, MAX_DIB)
                if raw is not None:
                    snap.kind = "image"
                    snap.dib = raw
        except OverflowError:
            snap.too_big = True
        return snap
    finally:
        user32.CloseClipboard()


def _put(fmt, data):
    h = kernel32.GlobalAlloc(0x42, max(len(data), 1))          # GHND: moveable + zero-filled; callers add their own terminator
    if not h:
        return False
    p = kernel32.GlobalLock(h)
    if not p:
        kernel32.GlobalFree(h)
        return False
    ctypes.memmove(p, data, len(data))
    kernel32.GlobalUnlock(h)
    if not user32.SetClipboardData(fmt, h):
        kernel32.GlobalFree(h)
        return False
    return True


def write_text(text, hwnd=None):
    if not open_clipboard(hwnd):
        return "Another program is using the clipboard right now. Try again."
    try:
        user32.EmptyClipboard()
        if not _put(CF_UNICODETEXT, text.encode("utf-16-le") + b"\0\0"):
            return "Windows refused to set the clipboard text."
        return None
    finally:
        user32.CloseClipboard()


def write_image(dib, png, hwnd=None):
    _ids()
    if not open_clipboard(hwnd):
        return "Another program is using the clipboard right now. Try again."
    try:
        user32.EmptyClipboard()
        if not _put(CF_DIB, dib):
            return "Windows refused to set the clipboard image."
        _put(_PNG, png)                                   # many apps prefer the PNG format; failure here is harmless
        return None
    finally:
        user32.CloseClipboard()


# ------------------------------------------------------------------ autostart + window focus
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = os.environ.get("CLIPVAULT_RUN_VALUE") or "ClipVault"      # tests use a different name so the real startup entry is never touched


def _autostart_command():
    if getattr(sys, "frozen", False):
        return '"%s" --background' % sys.executable
    py = sys.executable.replace("python.exe", "pythonw.exe")
    return '"%s" "%s" --background' % (py, os.path.abspath(os.path.join(os.path.dirname(__file__), "launcher.py")))


def autostart_get():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            v, _t = winreg.QueryValueEx(k, RUN_VALUE)
            return isinstance(v, str) and "--background" in v
    except OSError:
        return False


def autostart_set(on):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if on:
            winreg.SetValueEx(k, RUN_VALUE, 0, winreg.REG_SZ, _autostart_command())
        else:
            try:
                winreg.DeleteValue(k, RUN_VALUE)
            except FileNotFoundError:
                pass


def focus_window(title="ClipVault"):
    h = user32.FindWindowW(None, title)
    if not h:
        return False
    if user32.IsIconic(h):
        user32.ShowWindow(h, 9)
    user32.SetForegroundWindow(h)
    return True


# ------------------------------------------------------------------ tray + clipboard listener
class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("hWnd", HANDLE), ("uID", wintypes.UINT), ("uFlags", wintypes.UINT), ("uCallbackMessage", wintypes.UINT),
                ("hIcon", HANDLE), ("szTip", wintypes.WCHAR * 128), ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD), ("szInfo", wintypes.WCHAR * 256),
                ("uVersion", wintypes.UINT), ("szInfoTitle", wintypes.WCHAR * 64), ("dwInfoFlags", wintypes.DWORD), ("guidItem", ctypes.c_byte * 16), ("hBalloonIcon", HANDLE)]


WNDPROC = ctypes.WINFUNCTYPE(LRESULT, HANDLE, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int), ("hInstance", HANDLE),
                ("hIcon", HANDLE), ("hCursor", HANDLE), ("hbrBackground", HANDLE), ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]


user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]; user32.RegisterClassW.restype = wintypes.ATOM
user32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, HANDLE, HANDLE, HANDLE, HANDLE]
user32.CreateWindowExW.restype = HANDLE


class Service:
    """Hidden window on its own thread: receives clipboard-change messages and tray-icon clicks. The clipboard is read on a
    worker thread (never inside the window procedure) so the message loop always stays responsive."""

    def __init__(self, on_snapshot, on_open, on_toggle_pause, on_quit, is_paused):
        self.on_snapshot, self.on_open, self.on_toggle_pause, self.on_quit, self.is_paused = on_snapshot, on_open, on_toggle_pause, on_quit, is_paused
        self.hwnd = None
        self.ready = threading.Event()
        self.error = ""
        self.tray_ok = False
        self.listener_ok = False
        self._thread = None
        self._worker = None
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._proc = WNDPROC(self._wndproc)               # keep a reference: the GC must not free the callback
        self._icon = None
        self._taskbar_msg = 0

    def start(self):
        self._thread = threading.Thread(target=self._run, name="tray", daemon=True)
        self._thread.start()
        self._worker = threading.Thread(target=self._read_loop, name="clip-reader", daemon=True)
        self._worker.start()
        self.ready.wait(10)
        return self.listener_ok

    def stop(self):
        self._stop.set()
        self._wake.set()
        if self.hwnd:
            user32.PostMessageW(self.hwnd, WM_CLOSE, 0, 0)
        if self._thread:
            self._thread.join(5)

    def refresh(self):
        if self.hwnd:
            user32.PostMessageW(self.hwnd, REFRESH_MSG, 0, 0)

    # -- clipboard reader
    def _read_loop(self):
        while not self._stop.is_set():
            self._wake.wait()
            if self._stop.is_set():
                break
            self._wake.clear()
            time.sleep(0.15)                              # apps often set several formats in a row: let them finish
            if self._wake.is_set():
                continue
            try:
                snap = read_snapshot(hwnd=None)
                if snap is not None:
                    self.on_snapshot(snap)
            except Exception:  # noqa: BLE001
                import logging
                logging.getLogger("clipvault.win").exception("clipboard read failed")

    # -- window
    def _icon_handle(self):
        small = HANDLE()
        try:
            path = sys.executable if getattr(sys, "frozen", False) else os.path.join(os.path.dirname(os.path.abspath(__file__)), "clipvault.ico")
            if shell32.ExtractIconExW(path, 0, None, ctypes.byref(small), 1) and small.value:
                self._icon = small
                return small
        except Exception:  # noqa: BLE001
            pass
        return user32.LoadIconW(None, ctypes.c_void_p(32512))

    def _nid(self):
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self.hwnd
        nid.uID = 1
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid.uCallbackMessage = TRAY_MSG
        nid.hIcon = self._icon_handle() if self._icon is None else self._icon
        nid.szTip = ("ClipVault - paused (not recording)" if self.is_paused() else "ClipVault - recording clipboard history")[:127]
        return nid

    def _add_tray(self):
        self.tray_ok = bool(shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(self._nid())))

    def _menu(self):
        m = user32.CreatePopupMenu()
        user32.AppendMenuW(m, 0, ID_OPEN, "Open ClipVault")
        user32.AppendMenuW(m, 0, ID_PAUSE, "Resume recording" if self.is_paused() else "Pause recording")
        user32.AppendMenuW(m, 0x800, 0, None)
        user32.AppendMenuW(m, 0, ID_QUIT, "Quit ClipVault")
        pt = wintypes.POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        user32.SetForegroundWindow(self.hwnd)
        cmd = user32.TrackPopupMenu(m, 0x100 | 0x2, pt.x, pt.y, 0, self.hwnd, None)   # TPM_RETURNCMD | TPM_RIGHTBUTTON
        user32.PostMessageW(self.hwnd, WM_NULL, 0, 0)
        user32.DestroyMenu(m)
        return cmd

    def _wndproc(self, hwnd, msg, wp, lp):
        try:
            if msg == WM_CLIPBOARDUPDATE:
                self._wake.set()
                return 0
            if msg == TRAY_MSG:
                if lp in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    threading.Thread(target=self.on_open, daemon=True).start()
                elif lp == WM_RBUTTONUP:
                    cmd = self._menu()
                    if cmd == ID_OPEN:
                        threading.Thread(target=self.on_open, daemon=True).start()
                    elif cmd == ID_PAUSE:
                        self.on_toggle_pause()
                        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self._nid()))
                    elif cmd == ID_QUIT:
                        threading.Thread(target=self.on_quit, daemon=True).start()
                return 0
            if msg == REFRESH_MSG:
                shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self._nid()))
                return 0
            if self._taskbar_msg and msg == self._taskbar_msg:   # Explorer restarted: put the icon back
                self._add_tray()
                return 0
            if msg == WM_CLOSE:
                user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                try:
                    user32.RemoveClipboardFormatListener(hwnd)
                    shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid()))
                finally:
                    user32.PostQuitMessage(0)
                return 0
        except Exception:  # noqa: BLE001
            import logging
            logging.getLogger("clipvault.win").exception("window procedure failed")
        return user32.DefWindowProcW(hwnd, msg, wp, lp)

    def _run(self):
        try:
            wc = WNDCLASSW()
            wc.lpfnWndProc = self._proc
            wc.hInstance = kernel32.GetModuleHandleW(None)
            wc.lpszClassName = "ClipVaultTrayWindow"
            user32.RegisterClassW(ctypes.byref(wc))
            self.hwnd = user32.CreateWindowExW(0, "ClipVaultTrayWindow", "ClipVault Tray", 0x80000000, 0, 0, 0, 0, None, None, wc.hInstance, None)
            if not self.hwnd:
                self.error = "could not create the hidden window (%d)" % ctypes.get_last_error()
                return
            self._taskbar_msg = user32.RegisterWindowMessageW("TaskbarCreated")
            self.listener_ok = bool(user32.AddClipboardFormatListener(self.hwnd))
            if not self.listener_ok:
                self.error = "AddClipboardFormatListener failed (%d)" % ctypes.get_last_error()
            self._add_tray()
        except Exception as e:  # noqa: BLE001
            self.error = "startup failed: %s" % e
        finally:
            self.ready.set()
        if not self.hwnd:
            return
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        self.hwnd = None


class WinPlatform:
    protect = staticmethod(protect)
    unprotect = staticmethod(unprotect)

    def write_text(self, text):
        return write_text(text)

    def write_image(self, dib, png):
        return write_image(dib, png)

    autostart_get = staticmethod(autostart_get)
    autostart_set = staticmethod(autostart_set)
    focus_window = staticmethod(focus_window)
