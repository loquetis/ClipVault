"""ClipVault data folder (%APPDATA%\\ClipVault). history.bin and images\\*.bin are DPAPI-encrypted; settings.json holds
only numbers/switches (never clipboard content)."""
import json
import os

APP = "ClipVault"
DATA_DIR = os.environ.get("CLIPVAULT_DATA") or os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~/.local/share"), APP)


def atomic_write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    mode = "wb" if isinstance(data, (bytes, bytearray)) else "w"
    with open(tmp, mode, **({} if mode == "wb" else {"encoding": "utf-8"})) as f:
        f.write(data)
    os.replace(tmp, path)


def read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default
