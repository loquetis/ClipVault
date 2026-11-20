/* ClipVault UI. Text only (Kit.el), no innerHTML. Clipboard text is always inserted as text nodes. */
(() => {
  "use strict";
  const { $, el, clear, toast, api, post, num, ago, initTheme, confirmDialog, modal, token } = window.Kit;
  initTheme($("#theme"));
  const S = { status: null, items: [], total: 0, kind: "", q: "", sel: null, limit: 100, sig: "", timer: null, view: "history", detailId: null };
  const bytes = (n) => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(n < 10240 ? 1 : 0) + " KB" : (n / 1048576).toFixed(1) + " MB";

  function show(v) {
    S.view = v;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
    $("#view-title").textContent = v === "history" ? "History" : "Settings & privacy";
    $("#v-history").hidden = v !== "history"; $("#v-settings").hidden = v !== "settings";
    if (v === "settings") renderSettings();
  }
  document.querySelectorAll(".nav-btn").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));

  // ---------------------------------------------------------------- data
  function query() {
    const p = new URLSearchParams({ q: S.q, limit: String(S.limit) });
    if (S.kind === "pinned") p.set("pinned", "1"); else if (S.kind) p.set("kind", S.kind);
    return "/api/items?" + p.toString();
  }
  async function refresh(force) {
    try { S.status = await api("/api/status"); } catch (e) { $("#status").textContent = "Cannot reach ClipVault: " + e.message; schedule(); return; }
    let r; try { r = await api(query()); } catch { schedule(); return; }
    const sig = JSON.stringify([r.total, r.items.map((i) => [i.id, i.pinned, Math.floor(i.time), i.count])]);
    renderStatus();
    if (force || sig !== S.sig) { S.sig = sig; S.items = r.items; S.total = r.total; renderList(); }
    else renderTimes();
    schedule();
  }
  function schedule() { clearTimeout(S.timer); S.timer = setTimeout(refresh, document.hidden ? 15000 : 2500); }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });

  // ---------------------------------------------------------------- status
  function renderStatus() {
    const st = S.status, s = st.stats, box = clear($("#banners"));
    $("#status").textContent = st.paused ? "Paused" : st.listening ? "Recording" : "Not recording";
    $("#side-text").textContent = st.paused ? "Paused: nothing is being recorded" : st.listening ? "Recording clipboard changes" : "Clipboard listener is off";
    $("#n-items").textContent = s.items ? String(s.items) : "";
    const pb = $("#btn-pause"); pb.textContent = st.paused ? "Resume recording" : "Pause recording"; pb.className = "side-btn" + (st.paused ? " resume" : "");
    if (st.paused) box.appendChild(el("p", { className: "notice warn", text: "Recording is paused. Nothing you copy is saved until you resume (or restart ClipVault)." }));
    if (!st.listening) box.appendChild(el("p", { className: "notice danger", text: "ClipVault could not watch the clipboard" + (st.monitor_error ? " (" + st.monitor_error + ")" : "") + ". Nothing will be recorded." }));
    if (st.notice) box.appendChild(el("p", { className: "notice warn", text: st.notice }));
    if (!st.encrypted) box.appendChild(el("p", { className: "notice danger", text: "Test mode: history is NOT encrypted on this system." }));
    const c = clear($("#cards"));
    const card = (l, v, sub) => el("div", { className: "card" }, el("div", { className: "label", text: l }), el("div", { className: "value", text: v }), el("div", { className: "sub", text: sub || "" }));
    c.appendChild(card("Saved items", num(s.items), s.pinned ? num(s.pinned) + " pinned" : "none pinned"));
    c.appendChild(card("Stored size", bytes(s.bytes), "encrypted on disk"));
    const sk = s.counters.skipped_private + s.counters.skipped_sensitive;
    c.appendChild(card("Skipped for privacy", num(sk), sk ? num(s.counters.skipped_private) + " private, " + num(s.counters.skipped_sensitive) + " secret-looking" : "since ClipVault started"));
  }

  // ---------------------------------------------------------------- list
  function rowFor(it) {
    const star = el("button", { type: "button", className: "star" + (it.pinned ? " on" : ""), title: it.pinned ? "Unpin" : "Pin", "aria-label": (it.pinned ? "Unpin" : "Pin") + " this item" }, it.pinned ? "★" : "☆");
    star.addEventListener("click", (e) => { e.stopPropagation(); setPin(it, !it.pinned); });
    const body = it.kind === "text"
      ? el("div", { className: "txt", text: it.preview })
      : el("img", { className: "thumb", src: "/api/image?id=" + it.id + "&thumb=1&t=" + encodeURIComponent(token), alt: "Copied image " + it.w + " by " + it.h, loading: "lazy" });
    const meta = el("div", { className: "meta", "data-time": String(it.time) });
    const copy = el("button", { type: "button", className: "small", text: "Copy" });
    copy.addEventListener("click", (e) => { e.stopPropagation(); copyItem(it); });
    const del = el("button", { type: "button", className: "small", text: "Delete", "aria-label": "Delete this item" });
    del.addEventListener("click", (e) => { e.stopPropagation(); delItem(it); });
    const li = el("li", { className: "clip" + (S.sel === it.id ? " sel" : ""), tabindex: "0", "data-id": String(it.id) }, star, el("div", {}, body, meta), el("div", { className: "act" }, copy, del));
    li.addEventListener("click", () => select(it.id));
    li.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); copyItem(it); } else if (e.key === " ") { e.preventDefault(); select(it.id); } });
    fillMeta(meta, it);
    return li;
  }
  function fillMeta(meta, it) {
    const bits = [ago(it.time)];
    if (it.source) bits.push(it.source);
    bits.push(it.kind === "text" ? num(it.chars) + " chars" + (it.lines > 1 ? ", " + it.lines + " lines" : "") : it.w + "×" + it.h + ", " + bytes(it.size));
    if (it.count > 1) bits.push("copied " + it.count + "×");
    meta.textContent = bits.join("  ·  ");
  }
  function renderTimes() { document.querySelectorAll(".clip .meta").forEach((m, i) => { const it = S.items[i]; if (it) fillMeta(m, it); }); }
  function renderList() {
    const ul = clear($("#list"));
    for (const it of S.items) ul.appendChild(rowFor(it));
    const none = !S.items.length;
    $("#empty").hidden = !none;
    $("#empty").textContent = S.q || S.kind ? "Nothing matches." : "Nothing recorded yet. Copy some text or an image and it appears here.";
    $("#btn-more").hidden = S.items.length >= S.total;
    if (S.sel != null && !S.items.some((i) => i.id === S.sel)) { S.sel = null; renderDetail(); }
    else if (S.sel != null && S.detailId !== S.sel) renderDetail();
  }
  $("#btn-more").addEventListener("click", () => { S.limit += 100; refresh(true); });
  $("#q").addEventListener("input", () => { S.q = $("#q").value; S.limit = 100; refresh(true); });
  document.querySelectorAll(".chip").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".chip").forEach((x) => x.classList.toggle("on", x === b)); S.kind = b.dataset.kind; S.limit = 100; refresh(true);
  }));

  // ---------------------------------------------------------------- detail
  async function select(id) { S.sel = id; S.detailId = null; document.querySelectorAll(".clip").forEach((li) => li.classList.toggle("sel", li.dataset.id === String(id))); await renderDetail(); }
  async function renderDetail() {
    const box = clear($("#detail"));
    const it = S.items.find((i) => i.id === S.sel);
    if (!it) { S.detailId = null; box.appendChild(el("div", { className: "muted small center pad", text: "Select an item to see all of it." })); return; }
    S.detailId = it.id;
    const row = el("div", { className: "row" });
    const copy = el("button", { type: "button", className: "primary", text: "Copy to clipboard" }); copy.addEventListener("click", () => copyItem(it));
    const pin = el("button", { type: "button", text: it.pinned ? "Unpin" : "Pin" }); pin.addEventListener("click", () => setPin(it, !it.pinned));
    const del = el("button", { type: "button", className: "danger", text: "Delete" }); del.addEventListener("click", () => delItem(it));
    row.append(copy, pin, del);
    box.appendChild(el("h2", { text: it.kind === "text" ? "Text" : "Image " + it.w + "×" + it.h }));
    if (it.kind === "text") {
      let full = it.preview;
      if (it.more) { try { full = (await api("/api/item?id=" + it.id)).text; } catch (e) { full = it.preview + "\n…(could not load the rest: " + e.message + ")"; } }
      if (S.sel !== it.id) return;
      box.appendChild(el("pre", { className: "fulltext", text: full }));
    } else {
      box.appendChild(el("img", { className: "full", src: "/api/image?id=" + it.id + "&t=" + encodeURIComponent(token), alt: "Copied image" }));
    }
    box.appendChild(row);
    box.appendChild(el("p", { className: "small muted", text: ago(it.time) + (it.source ? " from " + it.source : "") }));
  }

  // ---------------------------------------------------------------- actions
  async function copyItem(it) {
    try { const r = await post("/api/copy", { id: it.id }); if (r.ok) toast("Copied. Paste it anywhere with Ctrl+V."); else toast(r.error || "Could not copy.", true); } catch (e) { toast(e.message, true); }
  }
  async function setPin(it, on) { try { await post("/api/pin", { id: it.id, on }); refresh(true); } catch (e) { toast(e.message, true); } }
  async function delItem(it) { try { await post("/api/delete", { id: it.id }); if (S.sel === it.id) S.sel = null; refresh(true); } catch (e) { toast(e.message, true); } }
  $("#btn-pause").addEventListener("click", async () => { try { await post("/api/pause", { paused: !S.status.paused }); refresh(); } catch (e) { toast(e.message, true); } });
  $("#btn-clear").addEventListener("click", () => {
    const keep = el("input", { type: "checkbox", id: "keep-pins" }); keep.checked = true;
    const ok = el("button", { type: "button", className: "danger", text: "Delete everything" });
    const no = el("button", { type: "button", text: "Cancel" });
    const n = S.status ? S.status.stats.items : 0;
    const m = modal([el("h2", { text: "Delete the whole history?" }), el("p", { text: "This permanently deletes " + num(n) + " saved item" + (n === 1 ? "" : "s") + " from this PC. It cannot be undone." }),
      el("label", { className: "check" }, keep, " Keep pinned items"), el("div", { className: "actions" }, no, ok)]);
    no.addEventListener("click", m.close);
    ok.addEventListener("click", async () => {
      const kp = keep.checked; m.close();
      try { const r = await post("/api/clear", { confirm: true, keep_pinned: kp }); toast("Deleted " + num(r.removed) + " item" + (r.removed === 1 ? "" : "s") + "."); S.sel = null; refresh(true); } catch (e) { toast(e.message, true); }
    });
    no.focus();
  });

  // ---------------------------------------------------------------- settings
  const NUM = ["max_items", "max_age_days", "max_text_kb", "max_image_mb", "max_total_mb"], BOOL = ["capture_images", "skip_sensitive"];
  function renderSettings() {
    const st = S.status; if (!st) return;
    NUM.forEach((k) => { $("#o-" + k).value = String(st.settings[k]); });
    BOOL.forEach((k) => { $("#o-" + k).checked = st.settings[k]; });
    $("#o-autostart").checked = st.autostart; $("#auto-err").textContent = st.autostart_error || ""; $("#data-dir").textContent = st.data_dir;
  }
  async function saveSetting(body) {
    try { const r = await post("/api/settings", body); toast("Saved"); if (r.autostart_error) $("#auto-err").textContent = r.autostart_error; await refresh(true); renderSettings(); } catch (e) { toast(e.message, true); }
  }
  NUM.forEach((k) => $("#o-" + k).addEventListener("change", () => saveSetting({ [k]: Number($("#o-" + k).value) })));
  BOOL.forEach((k) => $("#o-" + k).addEventListener("change", () => saveSetting({ [k]: $("#o-" + k).checked })));
  $("#o-autostart").addEventListener("change", () => saveSetting({ autostart: $("#o-autostart").checked }));
  $("#btn-quit").addEventListener("click", async () => {
    const ok = await confirmDialog("Quit ClipVault?", "ClipVault stops recording and its tray icon disappears. Your saved history stays on this PC.", "Quit", true);
    if (ok) { try { await post("/api/quit", {}); } catch { /* it is going away */ } document.body.textContent = "ClipVault has quit. You can close this window."; }
  });

  refresh(true);
})();
