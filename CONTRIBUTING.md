# Contributing to ClipVault

Thanks for helping improve ClipVault. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Report bugs or suggest features

Use [GitHub Issues](https://github.com/loquetis/ClipVault/issues):

- **Bugs:** open a bug report with the ClipVault version, Windows version, steps to reproduce, expected vs actual behavior, and logs or screenshots if you have them. Logs live in `%APPDATA%\ClipVault\clipvault.log` (or under `CLIPVAULT_DATA` if you overrode the data folder).
- **Features:** open a feature request describing the problem and the change you want.

Do **not** open a public issue for security problems. See [SECURITY.md](SECURITY.md).

## Development workflow

1. Fork [loquetis/ClipVault](https://github.com/loquetis/ClipVault) and clone your fork.
2. Create a branch from `main` for your change.
3. Make the change and run the tests below.
4. Push the branch to your fork and open a pull request against `main`.
5. Fill in the pull request template: summary, related issue, type of change, and testing done.

## Build, run, and test

ClipVault is a Windows tray app: a Python localhost server plus a web UI. The packaged app is `ClipVault.exe`.

**Run from source (Windows):**

```text
python launcher.py
```

Useful flags: `--background` (tray only), `--no-window`, `--port N`. The default port is `8774` (`CLIPVAULT_PORT`). Data is stored in `%APPDATA%\ClipVault` (`CLIPVAULT_DATA`).

**Build `ClipVault.exe` (Windows):**

```powershell
.\build.ps1
```

`build.ps1` uses PyInstaller (one-file, windowed). Edit the venv path at the top if needed. Equivalent:

```text
pyinstaller --noconfirm --clean ClipVault.spec
```

`requirements.txt` lists `pyinstaller` for builds. The app itself uses the Python standard library (no Pillow, no pywin32).

**Tests** (from the repository root):

```text
python tests/test_engine.py
python tests/test_server.py
python tests/uitest.py
python tests/test_windows.py
```

- `test_engine.py` and `test_server.py` run on any OS. Engine tests use Pillow (`PIL`) to check PNG output.
- `uitest.py` needs Playwright (`pip install playwright`) and Chrome.
- `test_windows.py` is Windows-only (real DPAPI and clipboard). It backs up and restores the clipboard, and skips the clipboard part if it holds anything other than plain text.

## Coding style

Match the existing code:

- Keep the app on the Python standard library and `ctypes` (no extra runtime dependencies).
- In the web UI, build the DOM as text (`Kit.el` / text nodes). Do not use `innerHTML`, `eval`, or inline scripts; tests check this.
- Every API request, including reads, must keep the per-launch token, localhost-only bind, and strict CSP.
- Do not record clipboard content that the source marked private, and keep secret-looking text out of history.

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md).
