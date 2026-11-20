"""ClipVault engine: encrypted clipboard history with pins, search, limits and privacy rules. No UI, no OS calls except
through the `plat` object (DPAPI + clipboard), so it is fully testable anywhere."""
import hashlib
import json
import os
import re
import struct
import threading
import time
import zlib

import pngutil
import sensitive
import storage

MAGIC = b"CVLT1"
IMG_MAGIC = b"CVI1"
MAX_PREVIEW = 400
HARD_MAX_TEXT = 4 * 1024 * 1024
DEFAULTS = {"max_items": 500, "max_age_days": 30, "max_text_kb": 128, "capture_images": True, "max_image_mb": 10, "skip_sensitive": True, "max_total_mb": 200}
LIMITS = {"max_items": (20, 5000), "max_age_days": (0, 3650), "max_text_kb": (1, 2048), "max_image_mb": (1, 64), "max_total_mb": (20, 2000)}


class Snapshot:
    """What the platform saw on the clipboard. kind: 'text' | 'image' | None. exclude: reason string when the source asked
    not to be recorded (password managers etc.)."""
    def __init__(self, seq=0, kind=None, text=None, dib=None, exclude=None, source="", formats=()):
        self.seq, self.kind, self.text, self.dib, self.exclude, self.source, self.formats = seq, kind, text, dib, exclude, source, tuple(formats)
        self.too_big = False


class Vault:
    def __init__(self, plat, data_dir=None, clock=time.time):
        self.plat = plat
        self.dir = data_dir or storage.DATA_DIR
        self.img_dir = os.path.join(self.dir, "images")
        self.hist_path = os.path.join(self.dir, "history.bin")
        self.settings_path = os.path.join(self.dir, "settings.json")
        self.clock = clock
        self.lock = threading.RLock()
        self.items = {}
        self.next_id = 1
        self.paused = False
        self.counters = {"captured": 0, "skipped_private": 0, "skipped_sensitive": 0, "skipped_other": 0}
        self.last_skip = ""
        self.notice = ""
        self.dirty = False
        self.s = self._load_settings()
        os.makedirs(self.img_dir, exist_ok=True)
        self._load()
        self.enforce()

    # ---------------------------------------------------------------- settings
    def _load_settings(self):
        raw = storage.read_json(self.settings_path, {})
        raw = raw if isinstance(raw, dict) else {}
        out = dict(DEFAULTS)
        for k, (lo, hi) in LIMITS.items():
            v = raw.get(k)
            if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi:
                out[k] = v
        for k in ("capture_images", "skip_sensitive"):
            if isinstance(raw.get(k), bool):
                out[k] = raw[k]
        return out

    def set_settings(self, d):
        new = dict(self.s)
        for k, v in d.items():
            if k in LIMITS:
                lo, hi = LIMITS[k]
                if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                    raise ValueError("%s must be a whole number from %d to %d" % (k, lo, hi))
                new[k] = v
            elif k in ("capture_images", "skip_sensitive"):
                if not isinstance(v, bool):
                    raise ValueError("%s must be true or false" % k)
                new[k] = v
            else:
                raise ValueError("unknown setting %s" % k)
        with self.lock:
            self.s = new
            storage.atomic_write(self.settings_path, json.dumps(new, indent=1))
            self.enforce()
        return dict(new)

    # ---------------------------------------------------------------- persistence
    def _pack(self):
        body = json.dumps({"v": 1, "next_id": self.next_id, "items": list(self.items.values())}, separators=(",", ":")).encode("utf-8")
        return MAGIC + self.plat.protect(zlib.compress(body, 6))

    def _load(self):
        try:
            with open(self.hist_path, "rb") as f:
                blob = f.read()
        except OSError:
            return self._sweep_images()
        try:
            if not blob.startswith(MAGIC):
                raise ValueError("bad header")
            data = json.loads(zlib.decompress(self.plat.unprotect(blob[len(MAGIC):])).decode("utf-8"))
            items = {}
            for it in data.get("items", []):
                ok = self._valid(it)
                if ok:
                    items[ok["id"]] = ok
            self.items = items
            self.next_id = max([data.get("next_id", 1) if isinstance(data.get("next_id"), int) else 1] + [i + 1 for i in items])
        except Exception:  # noqa: BLE001 - another Windows user/PC, damaged file...
            bad = self.hist_path + ".unreadable-" + time.strftime("%Y%m%d-%H%M%S", time.localtime(self.clock()))
            try:
                os.replace(self.hist_path, bad)
            except OSError:
                pass
            self.notice = "The saved history could not be decrypted (a different Windows account or a damaged file). It was moved aside as %s and a new history was started." % os.path.basename(bad)
            self.items = {}
        self._sweep_images()

    def _valid(self, it):
        if not isinstance(it, dict) or not isinstance(it.get("id"), int) or it.get("kind") not in ("text", "image"):
            return None
        out = {"id": it["id"], "kind": it["kind"], "time": float(it["time"]) if isinstance(it.get("time"), (int, float)) else self.clock(),
               "pinned": it.get("pinned") is True, "pin_time": float(it["pin_time"]) if isinstance(it.get("pin_time"), (int, float)) else 0.0,
               "source": str(it.get("source") or "")[:80], "hash": str(it.get("hash") or "")[:64], "count": int(it["count"]) if isinstance(it.get("count"), int) else 1}
        if it["kind"] == "text":
            if not isinstance(it.get("text"), str):
                return None
            out["text"] = it["text"][:HARD_MAX_TEXT]
            out["size"] = len(out["text"].encode("utf-8", "replace"))
        else:
            if not os.path.isfile(self._img_path(it["id"])):
                return None
            out.update(w=int(it.get("w") or 0), h=int(it.get("h") or 0), size=int(it.get("size") or 0))
        return out

    def _sweep_images(self):
        try:
            names = os.listdir(self.img_dir)
        except OSError:
            return
        keep = {os.path.basename(self._img_path(i)) for i, it in self.items.items() if it["kind"] == "image"}
        for n in names:
            if n not in keep and re.match(r"^\d+\.bin(\.tmp)?$", n):
                try:
                    os.remove(os.path.join(self.img_dir, n))
                except OSError:
                    pass

    def _img_path(self, i):
        return os.path.join(self.img_dir, "%d.bin" % i)

    def flush(self):
        with self.lock:
            if not self.dirty:
                return False
            storage.atomic_write(self.hist_path, self._pack())
            self.dirty = False
            return True

    def _touch(self):
        self.dirty = True

    # ---------------------------------------------------------------- capture
    def _skip(self, kind, why):
        with self.lock:
            self.counters[kind] += 1
            self.last_skip = why
        return "skipped:" + why

    def add(self, snap):
        """Process one clipboard snapshot. Returns 'added' | 'moved' | 'paused' | 'empty' | 'skipped:<why>'."""
        with self.lock:
            if self.paused:
                return "paused"
            if snap.exclude:
                return self._skip("skipped_private", "marked private by the app that copied it (%s)" % snap.exclude)
            if snap.too_big:
                return self._skip("skipped_other", "content too large")
            if snap.kind == "text":
                return self._add_text(snap)
            if snap.kind == "image":
                return self._add_image(snap)
            return "empty"

    def _add_text(self, snap):
        text = snap.text if isinstance(snap.text, str) else ""
        if not text.strip():
            return "empty"
        size = len(text.encode("utf-8", "replace"))
        if size > min(self.s["max_text_kb"] * 1024, HARD_MAX_TEXT):
            return self._skip("skipped_other", "text larger than %d KB" % self.s["max_text_kb"])
        if self.s["skip_sensitive"]:
            why = sensitive.reason(text)
            if why:
                return self._skip("skipped_sensitive", "looks like a secret (%s)" % why)
        h = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:32]
        return self._insert("text", h, snap, text=text, size=size)

    def _add_image(self, snap):
        if not self.s["capture_images"]:
            return "empty"
        try:
            full, thumb, w, h = pngutil.dib_to_png(snap.dib or b"")
        except pngutil.Unsupported as e:
            return self._skip("skipped_other", "image not stored: %s" % e)
        except Exception:  # noqa: BLE001
            return self._skip("skipped_other", "image could not be read")
        if len(full) > self.s["max_image_mb"] * 1024 * 1024:
            return self._skip("skipped_other", "image larger than %d MB" % self.s["max_image_mb"])
        hh = hashlib.sha256(full).hexdigest()[:32]
        return self._insert("image", hh, snap, image=(full, thumb), width=w, height=h, size=len(full))

    def _insert(self, kind, digest, snap, text=None, image=None, width=0, height=0, size=0):
        now = self.clock()
        for it in self.items.values():                      # same content again: move to the top instead of a duplicate
            if it["kind"] == kind and it["hash"] == digest:
                it["time"] = now
                it["count"] = it.get("count", 1) + 1
                if snap.source:
                    it["source"] = snap.source[:80]
                self._touch()
                return "moved"
        i = self.next_id
        self.next_id += 1
        rec = {"id": i, "kind": kind, "time": now, "pinned": False, "pin_time": 0.0, "source": (snap.source or "")[:80], "hash": digest, "count": 1, "size": size}
        if kind == "text":
            rec["text"] = text
        else:
            full, thumb = image
            blob = IMG_MAGIC + self.plat.protect(struct.pack("<I", len(thumb)) + thumb + full)
            storage.atomic_write(self._img_path(i), blob)
            rec.update(w=width, h=height)
        self.items[i] = rec
        self.counters["captured"] += 1
        self._touch()
        self.enforce()
        return "added"

    # ---------------------------------------------------------------- limits
    def total_bytes(self):
        return sum(it.get("size", 0) for it in self.items.values())

    def enforce(self):
        """Drop the oldest un-pinned items beyond the count, age and size limits. Pinned items are never dropped."""
        with self.lock:
            now = self.clock()
            unpinned = sorted((it for it in self.items.values() if not it["pinned"]), key=lambda it: it["time"])
            drop = []
            if self.s["max_age_days"]:
                cutoff = now - self.s["max_age_days"] * 86400
                drop += [it for it in unpinned if it["time"] < cutoff]
            dropped = {it["id"] for it in drop}
            rest = [it for it in unpinned if it["id"] not in dropped]
            while len(rest) > self.s["max_items"]:
                dropped.add(rest.pop(0)["id"])
            budget = self.s["max_total_mb"] * 1024 * 1024
            total = self.total_bytes() - sum(self.items[i].get("size", 0) for i in dropped)
            while total > budget and rest:
                it = rest.pop(0)
                dropped.add(it["id"])
                total -= it.get("size", 0)
            for i in dropped:
                self._remove(i)
            return len(dropped)

    def _remove(self, i):
        it = self.items.pop(i, None)
        if it and it["kind"] == "image":
            try:
                os.remove(self._img_path(i))
            except OSError:
                pass
        if it:
            self._touch()
        return it is not None

    # ---------------------------------------------------------------- queries and actions
    def _sorted(self):
        return sorted(self.items.values(), key=lambda it: (0 if it["pinned"] else 1, -(it["pin_time"] if it["pinned"] else it["time"])))

    def view(self, it):
        v = {"id": it["id"], "kind": it["kind"], "time": it["time"], "pinned": it["pinned"], "source": it["source"], "size": it["size"], "count": it.get("count", 1)}
        if it["kind"] == "text":
            t = it["text"]
            v.update(preview=t[:MAX_PREVIEW], more=len(t) > MAX_PREVIEW, chars=len(t), lines=max(1, len(t.splitlines())))
        else:
            v.update(w=it.get("w", 0), h=it.get("h", 0))
        return v

    def list(self, q="", kind="", pinned=False, offset=0, limit=100):
        terms = [t for t in re.split(r"\s+", (q or "").casefold().strip()) if t][:8]
        with self.lock:
            out = []
            for it in self._sorted():
                if pinned and not it["pinned"]:
                    continue
                if kind and it["kind"] != kind:
                    continue
                if terms:
                    hay = ((it.get("text") or "") + "\n" + it["source"]).casefold() if it["kind"] == "text" else it["source"].casefold()
                    if not all(t in hay for t in terms):
                        continue
                out.append(it)
            total = len(out)
            page = out[offset:offset + limit]
            return {"items": [self.view(i) for i in page], "total": total}

    def get(self, i):
        with self.lock:
            return self.items.get(i)

    def text(self, i):
        it = self.get(i)
        return it["text"] if it and it["kind"] == "text" else None

    def image(self, i, thumb=False):
        it = self.get(i)
        if not it or it["kind"] != "image":
            return None
        try:
            with open(self._img_path(i), "rb") as f:
                blob = f.read()
            raw = self.plat.unprotect(blob[len(IMG_MAGIC):])
            n = struct.unpack_from("<I", raw, 0)[0]
            return raw[4:4 + n] if thumb else raw[4 + n:]
        except Exception:  # noqa: BLE001
            return None

    def pin(self, i, on):
        with self.lock:
            it = self.items.get(i)
            if not it:
                return False
            it["pinned"] = bool(on)
            it["pin_time"] = self.clock() if on else 0.0
            self._touch()
            return True

    def delete(self, i):
        with self.lock:
            return self._remove(i)

    def clear(self, keep_pinned=True):
        with self.lock:
            ids = [i for i, it in self.items.items() if not (keep_pinned and it["pinned"])]
            for i in ids:
                self._remove(i)
            self._touch()
            return len(ids)

    def copy_back(self, i):
        """Put an item back on the clipboard. Returns None on success or an error message."""
        it = self.get(i)
        if not it:
            return "That item no longer exists."
        if it["kind"] == "text":
            return self.plat.write_text(it["text"])
        png = self.image(i)
        if png is None:
            return "The image could not be read."
        try:
            dib = pngutil.png_to_dib(png)
        except pngutil.Unsupported as e:
            return "The image could not be restored: %s" % e
        return self.plat.write_image(dib, png)

    def stats(self):
        with self.lock:
            return {"items": len(self.items), "pinned": sum(1 for i in self.items.values() if i["pinned"]), "bytes": self.total_bytes(), "paused": self.paused,
                    "counters": dict(self.counters), "last_skip": self.last_skip}
