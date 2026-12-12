/**
 * SecureVault server inspector.
 * The operator's view: only ciphertext, wrapped keys and encrypted metadata.
 */
const KEY_STORE = "securevault.admin-key";
const state = { key: sessionStorage.getItem(KEY_STORE) || null, overview: null };

const $ = (selector, root = document) => root.querySelector(selector);

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[char]);
}

function humanBytes(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = Number(bytes);
  let index = 0;
  while (value >= 1024 && index < units.length - 1) { value /= 1024; index += 1; }
  return `${value.toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

function fmtDate(unixSeconds) {
  return new Date(unixSeconds * 1000).toLocaleString(undefined, {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

function hexdump(bytes) {
  const lines = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const row = bytes.slice(offset, offset + 16);
    const hex = Array.from(row, (b) => b.toString(16).padStart(2, "0")).join(" ");
    const ascii = Array.from(row, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${offset.toString(16).padStart(4, "0")}  ${hex.padEnd(47)}  ${ascii}`);
  }
  return lines.join("\n");
}

function b64ToBytes(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

let toastSeq = 0;
function toast(title, message = "", type = "info", timeout = 4200) {
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.innerHTML = `<span class="ticon">${type === "ok" ? "✓" : type === "err" ? "!" : "i"}</span><div><strong>${esc(title)}</strong>${message ? `<span>${esc(message)}</span>` : ""}</div>`;
  el.dataset.id = String(++toastSeq);
  $("#toasts").appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity .2s";
    setTimeout(() => el.remove(), 220);
  }, timeout);
}

async function api(path, { method = "GET" } = {}) {
  const response = await fetch(path, {
    method,
    headers: { "X-Admin-Key": state.key || "" },
  });
  if (!response.ok) {
    let detail = response.statusText || `HTTP ${response.status}`;
    try { detail = (await response.json()).detail || detail; } catch { /* ignore */ }
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return response.status === 204 ? null : response.json();
}

/* ------------------------------------------------------------------ */
/* Rendering                                                           */
/* ------------------------------------------------------------------ */
function renderStats() {
  const stats = state.overview.stats;
  const cards = [
    { label: "Accounts", value: stats.users, foot: "public keys + wrapped private keys" },
    { label: "Files", value: stats.files, foot: `${humanBytes(stats.ciphertext_bytes)} of ciphertext` },
    { label: "Shares", value: stats.shares, foot: "recipient wrapped DEKs" },
    { label: "Active links", value: stats.active_links, foot: "public, expiring" },
    { label: "Audit events", value: stats.audit_events, foot: "server-visible actions" },
  ];
  $("#admin-stats").innerHTML = cards.map((card) => `
    <div class="stat-card glass">
      <span class="stat-label">${esc(card.label)}</span>
      <strong class="stat-value">${esc(card.value)}</strong>
      <span class="stat-foot">${esc(card.foot)}</span>
    </div>`).join("");
}

function renderUsers() {
  const users = state.overview.users;
  $("#user-count").textContent = `${users.length} user${users.length === 1 ? "" : "s"}`;
  if (!users.length) {
    $("#user-table").innerHTML = '<tr><td class="muted">No accounts yet.</td></tr>';
    return;
  }
  $("#user-table").innerHTML = `
    <thead><tr><th>Username</th><th>KDF rounds</th><th>Public key fingerprint</th><th>Files</th><th>Bytes</th><th>Created</th></tr></thead>
    <tbody>${users.map((user) => `
      <tr>
        <td><strong>${esc(user.username)}</strong></td>
        <td><code>${Number(user.kdf_iterations).toLocaleString()}</code></td>
        <td><code>${esc(user.key_fingerprint)}…</code></td>
        <td>${user.files}</td>
        <td>${esc(humanBytes(user.bytes))}</td>
        <td class="muted">${esc(fmtDate(user.created_at))}</td>
      </tr>`).join("")}</tbody>`;
}

function renderFiles() {
  const files = state.overview.files;
  $("#file-count").textContent = `${files.length} file${files.length === 1 ? "" : "s"}`;
  if (!files.length) {
    $("#file-table").innerHTML = '<tr><td class="muted">No files yet — upload one in the app.</td></tr>';
    return;
  }
  $("#file-table").innerHTML = `
    <thead><tr><th>File ID</th><th>Owner</th><th>Ciphertext</th><th>Wrapped DEK</th><th>Encrypted metadata</th><th>Shares</th><th>Actions</th></tr></thead>
    <tbody>${files.map((file) => `
      <tr>
        <td><code>${esc(file.file_id.slice(0, 10))}…</code></td>
        <td>${esc(file.owner)}</td>
        <td>${esc(humanBytes(file.ciphertext_size))}<span class="muted small"> · ${Number(file.ciphertext_size).toLocaleString()} B</span></td>
        <td><code title="${esc(file.wrapped_dek)}">${esc(String(file.wrapped_dek).slice(0, 18))}…</code></td>
        <td><code title="${esc(file.encrypted_metadata)}">${esc(String(file.encrypted_metadata).slice(0, 18))}…</code></td>
        <td>${file.share_count}${file.link_count ? ` <span class="tag sm-tag">+${file.link_count} link</span>` : ""}</td>
        <td class="actions-cell">
          <button class="btn ghost sm" data-action="inspect" data-id="${file.file_id}" type="button">Inspect</button>
          <button class="btn warn sm" data-action="tamper" data-id="${file.file_id}" type="button">Tamper</button>
        </td>
      </tr>`).join("")}</tbody>`;
}

const ACTION_META = {
  register: "👤", login: "→", upload: "↑", download: "↓", share: "🤝",
  revoke: "⛔", delete: "🗑", link_create: "🔗", link_open: "👁",
  link_revoke: "🔗", tamper: "⚠",
};

function renderAudit() {
  const events = state.overview.audit;
  if (!events.length) {
    $("#admin-audit").innerHTML = '<div class="empty">No events yet.</div>';
    return;
  }
  $("#admin-audit").innerHTML = events.map((event) => `
    <div class="audit-item">
      <span class="audit-icon">${ACTION_META[event.action] || "•"}</span>
      <div>
        <strong>${esc(event.username)} · ${esc(event.action)}</strong>
        <span>${esc(fmtDate(event.ts))} · ${esc(event.detail || "")}${event.file_id ? ` · <code>${esc(event.file_id.slice(0, 10))}…</code>` : ""}</span>
      </div>
    </div>`).join("");
}

function renderOverview() {
  renderStats();
  renderUsers();
  renderFiles();
  renderAudit();
}

/* ------------------------------------------------------------------ */
/* Actions                                                             */
/* ------------------------------------------------------------------ */
async function loadOverview() {
  state.overview = await api("/api/admin/overview");
  renderOverview();
}

async function inspect(fileId) {
  $("#blob-title").textContent = `Blob ${fileId.slice(0, 12)}…`;
  $("#blob-body").innerHTML = '<div class="loading-row">Reading bytes from disk…</div>';
  $("#blob-modal").classList.remove("hidden");
  try {
    const info = await api(`/api/admin/files/${fileId}/ciphertext?limit=256`);
    const preview = b64ToBytes(info.preview_b64);
    const ascii = Array.from(preview, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
    const hasMagic = ascii.startsWith("SVLT1");
    $("#blob-body").innerHTML = `
      <div class="kv"><span>File ID</span><code>${esc(fileId)}</code></div>
      <div class="kv"><span>Total size</span><code>${esc(humanBytes(info.total_bytes))} · ${Number(info.total_bytes).toLocaleString()} bytes</code></div>
      <div class="kv"><span>SHA-256</span><code>${esc(info.sha256)}</code></div>
      <div class="kv"><span>Magic header</span><code>${hasMagic ? "SVLT1 (SecureVault envelope)" : "not a SecureVault blob"}</code></div>
      <pre class="hexdump">${esc(hexdump(preview))}</pre>
      <p class="details-note">This is the entire file from the server's point of view. No plaintext, no filename, no decrypt key.</p>
      <div class="details-actions">
        <button class="btn warn sm" id="blob-tamper" type="button">Flip a byte &amp; test integrity</button>
      </div>`;
    $("#blob-tamper").addEventListener("click", () => tamper(fileId));
  } catch (error) {
    $("#blob-body").innerHTML = `<p class="error">${esc(error.message)}</p>`;
  }
}

async function tamper(fileId) {
  if (!window.confirm("Flip one byte of the stored ciphertext? The next download should fail its AES-GCM integrity check.")) return;
  try {
    const result = await api(`/api/admin/files/${fileId}/tamper`, { method: "POST" });
    toast("Ciphertext corrupted", `Byte ${result.offset} flipped. Download this file in the app — decryption must fail.`, "ok", 7000);
    await loadOverview();
    $("#blob-body").innerHTML = `
      <p class="muted">Byte <code>${result.offset}</code> was flipped. New SHA-256:</p>
      <pre class="code-out">${esc(result.sha256)}</pre>
      <p class="details-note">Now open the app as the owner and press Download. AES-256-GCM authentication will reject the file, proving tamper detection.</p>`;
  } catch (error) {
    toast("Tamper failed", error.message, "err");
  }
}

async function search() {
  const term = $("#search-term").value.trim();
  const out = $("#search-result");
  if (term.length < 4) {
    out.innerHTML = '<span class="error">Enter at least 4 characters.</span>';
    return;
  }
  out.textContent = "Scanning every blob and metadata column…";
  try {
    const result = await api(`/api/admin/search?term=${encodeURIComponent(term)}`);
    if (result.matches === 0) {
      out.innerHTML = `<span class="ok-text">✓ 0 matches across ${result.blobs_scanned} blobs.</span> The server cannot find <strong>"${esc(result.term)}"</strong> because it only stores ciphertext.`;
    } else {
      out.innerHTML = `<span class="warn-text">⚠ ${result.matches} match(es)</span> — ${result.blob_hits.length} blob hit(s), ${result.metadata_hits.length} metadata hit(s). Something was stored unencrypted.`;
    }
  } catch (error) {
    out.innerHTML = `<span class="error">${esc(error.message)}</span>`;
  }
}

/* ------------------------------------------------------------------ */
/* Boot                                                                */
/* ------------------------------------------------------------------ */
async function showAdmin() {
  $("#admin-gate").classList.add("hidden");
  $("#admin-main").classList.remove("hidden");
  await loadOverview();
}

async function handleGate(event) {
  event.preventDefault();
  const key = $("#gate-key").value.trim();
  const errorEl = $("#gate-error");
  errorEl.classList.add("hidden");
  state.key = key;
  try {
    await loadOverview();
    sessionStorage.setItem(KEY_STORE, key);
    await showAdmin();
    toast("Inspector open", "You are seeing every byte the server holds.", "ok");
  } catch (error) {
    state.key = null;
    errorEl.textContent = error.message || "Invalid admin key.";
    errorEl.classList.remove("hidden");
  }
}

function wire() {
  $("#gate-form").addEventListener("submit", handleGate);
  $("#search-btn").addEventListener("click", search);
  $("#search-term").addEventListener("keydown", (event) => {
    if (event.key === "Enter") { event.preventDefault(); search(); }
  });
  $("#file-table").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    if (button.dataset.action === "inspect") inspect(button.dataset.id);
    else if (button.dataset.action === "tamper") tamper(button.dataset.id);
  });
  $("#admin-lock").addEventListener("click", () => {
    sessionStorage.removeItem(KEY_STORE);
    state.key = null;
    location.reload();
  });
  document.addEventListener("click", (event) => {
    const closer = event.target.closest("[data-close]");
    if (closer) $(`#${closer.dataset.close}`).classList.add("hidden");
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") document.querySelectorAll(".modal:not(.hidden)").forEach((m) => m.classList.add("hidden"));
  });
  document.querySelectorAll(".modal").forEach((modal) => {
    modal.addEventListener("click", (event) => { if (event.target === modal) modal.classList.add("hidden"); });
  });
}

async function boot() {
  wire();
  if (state.key) {
    try {
      await showAdmin();
      return;
    } catch {
      sessionStorage.removeItem(KEY_STORE);
      state.key = null;
    }
  }
  $("#gate-key").focus();
}

boot();
