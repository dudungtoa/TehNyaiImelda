window.TehNyaiUI = {
  async postJson(url, payload) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  },

  setBusy(btn, busy, label) {
    if (!btn) return;
    if (!btn.dataset.origText) {
      btn.dataset.origText = btn.textContent;
    }
    btn.disabled = Boolean(busy);
    btn.textContent = busy ? (label || "Memproses...") : btn.dataset.origText;
  },

  showNotice(el, message, isError = false) {
    if (!el) return;
    el.className = `alert ${isError ? "alert-error" : "alert-ok"}`;
    el.textContent = message;
    el.style.display = "block";
  },
};
