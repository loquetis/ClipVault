# ClipVault 1.0.0

Private, searchable clipboard history for text and images. Lives in the tray, stores everything encrypted for your Windows account only.

- **How it works:** a Python localhost-only server (127.0.0.1:8774, env `CLIPVAULT_PORT`) plus a web UI in a private Edge app window. A random per-launch token is required on every request, including reads (clipboard history is sensitive), strict CSP, text-only DOM building.
- **Capture:** `AddClipboardFormatListener` on a hidden window (own thread) plus a tray icon (`Shell_NotifyIcon`: click opens, right-click menu Open / Pause-Resume / Quit; re-added after Explorer restarts). Text and images (CF_DIB converted to PNG with a small built-in encoder, no Pillow).
- **Privacy:** content is never read when the source sets `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` = 0 (or unreadable) or `Clipboard Viewer Ignore`. Secret-looking text (PEM keys, token prefixes, JWTs, key=value secrets, Luhn card numbers, password-shaped single tokens) is skipped and only the reason is counted. Best effort, not a guarantee.
- **Storage:** `%APPDATA%\ClipVault` (override `CLIPVAULT_DATA`): `history.bin` = DPAPI(zlib(json)) with user scope and entropy, `images\<id>.bin` = DPAPI(thumbnail + PNG). Nothing is sent anywhere.
- **Features:** search (AND terms over text and source app), pins (never removed by limits, shown first), limits (items, age, text KB, image MB, total MB), clear all with confirmation (optionally keeping pinned), pause, copy back (text, or image as DIB + PNG), start with Windows (HKCU Run, `--background`), settings page. Closing the window does not quit; quit from the tray or the app. A second launch opens the window of the running copy (port probe + named mutex).
- **Run:** `ClipVault.exe` (`--background` starts tray-only, `--no-window`, `--port N`). Build: `build.ps1` (PyInstaller one-file, windowed; edit the venv path at the top).
- **Tests:** `python tests/test_engine.py`, `tests/test_server.py`, `tests/uitest.py` (Playwright); `tests/test_windows.py` checks real DPAPI and the real clipboard on Windows (it backs up and restores your clipboard, and skips the clipboard part if it holds anything other than plain text).
- **Not code-signed.** SmartScreen may warn.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

MIT, see [LICENSE](LICENSE).
