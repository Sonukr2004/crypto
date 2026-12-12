/**
 * SecureVault web client.
 * Every cryptographic operation happens here, in the browser, via WebCrypto.
 */
import * as SV from "./crypto.mjs";

const SESSION_KEY = "securevault.session";
const MAX_UPLOAD = 64 * 1024 * 1024;

const state = {
  token: null,
  username: null,
  privateKey: null,
  publicKeyDer: null,
  salt: null,
  iterations: null,
  wrappedPrivateKey: null,
  files: [],
  deks: new Map(),
  audit: [],
  stats: null,
  authMode: "login",
  pendingShareId: null,
  links: [],
  query: "",
  sort: "newest",
  busy: false,
  idleTimer: null,
  idleDeadline: 0,
  tickTimer: null,
  linkView: null,
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/* ------------------------------------------------------------------ */
/* Formatting helpers                                                  */
/* ------------------------------------------------------------------ */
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
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  return `${value.toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

function fmtDate(unixSeconds) {
  return new Date(unixSeconds * 1000).toLocaleString(undefined, {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

function extension(name) {
  const parts = String(name).split(".");
  const ext = parts.length > 1 ? parts.pop() : "bin";
  return ext.slice(0, 4).toUpperCase();
}

function initials(name) {
  return String(name || "?").slice(0, 2);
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

/* ------------------------------------------------------------------ */
/* Toasts / modals                                                     */
/* ------------------------------------------------------------------ */
let toastSeq = 0;

function toast(title, message = "", type = "info", timeout = 4400) {
  const root = $("#toasts");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  const icon = type === "ok" ? "✓" : type === "err" ? "!" : "i";
  el.innerHTML = `<span class="ticon">${icon}</span><div><strong>${esc(title)}</strong>${message ? `<span>${esc(message)}</span>` : ""}</div>`;
  el.dataset.id = String(++toastSeq);
  root.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transform = "translateY(6px)";
    el.style.transition = "opacity .2s, transform .2s";
    setTimeout(() => el.remove(), 220);
  }, timeout);
}

function openModal(id) {
  $(`#${id}`).classList.remove("hidden");
}

function closeModal(id) {
  $(`#${id}`).classList.add("hidden");
}

function closeAllModals() {
  $$(".modal").forEach((modal) => modal.classList.add("hidden"));
}

/* ------------------------------------------------------------------ */
/* API                                                                 */
/* ------------------------------------------------------------------ */
async function api(path, { method = "GET", body, form } = {}) {
  const headers = {};
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  let payload;
  if (form) {
    payload = form;
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const response = await fetch(path, { method, headers, body: payload });
  if (!response.ok) {
    let detail = response.statusText || `HTTP ${response.status}`;
    try {
      const data = await response.json();
      if (data && data.detail) detail = data.detail;
    } catch { /* ignore */ }
    if (response.status === 401 && state.token && !path.startsWith("/api/login")) {
      expireSession();
    }
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  if (response.status === 204) return null;
  const type = response.headers.get("content-type") || "";
  return type.includes("application/json") ? response.json() : response;
}

/* ------------------------------------------------------------------ */
/* Session persistence (wrapped key only)                              */
/* ------------------------------------------------------------------ */
function saveSession(information) {
  sessionStorage.setItem(SESSION_KEY, JSON.stringify({
    token: information.token,
    username: information.username,
    salt: information.salt,
    iterations: information.iterations,
    wrappedPrivateKey: information.wrappedPrivateKey,
    publicKey: SV.toB64(information.publicKeyDer),
  }));
}

function loadSession() {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function clearSession() {
  sessionStorage.removeItem(SESSION_KEY);
}

function expireSession() {
  state.token = null;
  state.privateKey = null;
  state.username = null;
  state.deks.clear();
  clearSession();
  closeAllModals();
  showLanding();
  toast("Session expired", "Sign in again to continue.", "err");
}

/* ------------------------------------------------------------------ */
/* Views                                                               */
/* ------------------------------------------------------------------ */
function showLanding() {
  $("#app-view").classList.add("hidden");
  $("#landing-view").classList.remove("hidden");
  window.scrollTo({ top: 0 });
}

function showApp() {
  $("#landing-view").classList.add("hidden");
  $("#app-view").classList.remove("hidden");
  $("#user-name").textContent = state.username || "—";
  window.scrollTo({ top: 0 });
}

/* ------------------------------------------------------------------ */
/* Authentication                                                      */
/* ------------------------------------------------------------------ */
function setAuthTab(mode) {
  state.authMode = mode;
  $$(".tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.tab === mode));
  const registering = mode === "register";
  $("#auth-title").textContent = registering ? "Create your vault" : "Welcome back";
  $("#auth-sub").textContent = registering
    ? "Your keys are generated here, in this browser."
    : "Unlock your vault on this device.";
  $("#auth-confirm-wrap").classList.toggle("hidden", !registering);
  $("#auth-password").setAttribute("autocomplete", registering ? "new-password" : "current-password");
  $("#auth-submit").textContent = registering ? "Create account" : "Sign in";
  hideAuthError();
  hideAuthProgress();
  $("#pw-meter").classList.add("hidden");
}

function openAuth(mode) {
  setAuthTab(mode);
  $("#auth-username").value = "";
  $("#auth-password").value = "";
  $("#auth-confirm").value = "";
  openModal("auth-modal");
  setTimeout(() => $("#auth-username").focus(), 40);
}

function showAuthError(message) {
  const el = $("#auth-error");
  el.textContent = message;
  el.classList.remove("hidden");
}

function hideAuthError() {
  $("#auth-error").classList.add("hidden");
}

function showAuthProgress(message) {
  $("#auth-progress-text").textContent = message;
  $("#auth-progress").classList.remove("hidden");
}

function hideAuthProgress() {
  $("#auth-progress").classList.add("hidden");
}

function setAuthBusy(busy) {
  $("#auth-submit").disabled = busy;
  if (busy) $("#auth-submit").textContent = "Working…";
  else $("#auth-submit").textContent = state.authMode === "register" ? "Create account" : "Sign in";
}

async function authenticate(username, password, progress) {
  const challenge = await api(`/api/login/challenge/${encodeURIComponent(username)}`);
  progress("Deriving key — PBKDF2, 600,000 rounds…");
  const master = await SV.deriveMaster(
    password,
    SV.fromB64(challenge.salt),
    challenge.kdf_iterations
  );
  const verifier = await SV.deriveVerifier(master);
  progress("Proving password (challenge-response)…");
  const proof = await SV.makeProof(verifier, challenge.nonce);
  const result = await api("/api/login", {
    method: "POST",
    body: { challenge_id: challenge.nonce, proof },
  });
  progress("Unwrapping your P-256 identity key…");
  const kek = await SV.deriveKek(master);
  const { privateKey } = await SV.unwrapPrivateKey(SV.fromB64(result.wrapped_private_key), kek);
  return {
    token: result.token,
    username: result.username,
    publicKeyDer: SV.fromB64(result.public_key),
    wrappedPrivateKey: result.wrapped_private_key,
    salt: challenge.salt,
    iterations: challenge.kdf_iterations,
    privateKey,
  };
}

async function activateSession(session) {
  state.token = session.token;
  state.username = session.username;
  state.publicKeyDer = session.publicKeyDer;
  state.privateKey = session.privateKey;
  state.salt = session.salt;
  state.iterations = session.iterations;
  state.wrappedPrivateKey = session.wrappedPrivateKey;
  saveSession(session);
  showApp();
  renderKeychain();
  startAutoLock();
  await refreshAll();
}

async function doRegister(username, password) {
  showAuthProgress("Generating your P-256 identity key…");
  const identity = await SV.generateIdentity();
  const salt = SV.randomBytes(16);
  const iterations = SV.DEFAULT_ITERATIONS;
  showAuthProgress("Deriving key — PBKDF2, 600,000 rounds…");
  const master = await SV.deriveMaster(password, salt, iterations);
  const kek = await SV.deriveKek(master);
  const verifier = await SV.deriveVerifier(master);
  showAuthProgress("Wrapping private key with AES-256-GCM…");
  const wrapped = await SV.wrapPrivateKey(identity.privateDer, kek);
  showAuthProgress("Creating your account…");
  await api("/api/register", {
    method: "POST",
    body: {
      username,
      salt: SV.toB64(salt),
      kdf_iterations: iterations,
      verifier: SV.toB64(verifier),
      public_key: SV.toB64(identity.publicKeyDer),
      wrapped_private_key: SV.toB64(wrapped),
    },
  });
  showAuthProgress("Opening an encrypted session…");
  const session = await authenticate(username, password, showAuthProgress);
  await activateSession(session);
}

async function handleAuthSubmit(event) {
  event.preventDefault();
  if (state.busy) return;
  const username = $("#auth-username").value.trim();
  const password = $("#auth-password").value;
  hideAuthError();

  if (!/^[A-Za-z0-9_.-]{3,32}$/.test(username)) {
    showAuthError("Username must be 3–32 characters: letters, numbers, _ . -");
    return;
  }
  if (password.length < 8) {
    showAuthError("Password must be at least 8 characters.");
    return;
  }
  if (state.authMode === "register" && password !== $("#auth-confirm").value) {
    showAuthError("Passwords do not match.");
    return;
  }

  state.busy = true;
  setAuthBusy(true);
  try {
    if (state.authMode === "register") {
      await doRegister(username, password);
      toast("Vault created", `Welcome, ${username}. Your keys never left this tab.`, "ok");
    } else {
      showAuthProgress("Fetching challenge…");
      const session = await authenticate(username, password, showAuthProgress);
      await activateSession(session);
      toast("Vault unlocked", `Welcome back, ${username}.`, "ok");
    }
    hideAuthProgress();
    closeModal("auth-modal");
  } catch (error) {
    showAuthError(error.message || "Something went wrong.");
  } finally {
    state.busy = false;
    setAuthBusy(false);
  }
}

/* ------------------------------------------------------------------ */
/* Stats / audit / protocol                                            */
/* ------------------------------------------------------------------ */
function renderStats() {
  const stats = state.stats || {};
  const cards = [
    { label: "Files owned", value: stats.files_owned ?? 0, foot: "encrypted at rest" },
    { label: "Shared with me", value: stats.files_shared_with_me ?? 0, foot: "incoming wrapped DEKs" },
    { label: "Ciphertext stored", value: humanBytes(stats.ciphertext_bytes_owned ?? 0), foot: "server-side only" },
    { label: "Audit events", value: stats.audit_events ?? 0, foot: "server-visible actions" },
  ];
  $("#stat-grid").innerHTML = cards.map((card) => `
    <div class="stat-card glass">
      <span class="stat-label">${esc(card.label)}</span>
      <strong class="stat-value">${esc(card.value)}</strong>
      <span class="stat-foot">${esc(card.foot)}</span>
    </div>`).join("");
}

async function refreshStats() {
  state.stats = await api("/api/stats");
  renderStats();
  renderQuota();
}

function renderQuota() {
  const stats = state.stats || {};
  const used = Number(stats.ciphertext_bytes_owned || 0);
  const quota = Number(stats.quota_bytes || 0);
  const percent = quota ? Math.min(100, (used / quota) * 100) : 0;
  const fill = $("#quota-fill");
  if (fill) {
    fill.style.width = `${percent}%`;
    fill.classList.toggle("warn", percent >= 80);
    fill.classList.toggle("full", percent >= 99);
  }
  const label = $("#quota-label");
  if (label) label.textContent = `${humanBytes(used)} of ${humanBytes(quota)} used (${percent.toFixed(0)}%)`;
}

const ACTION_META = {
  register: ["👤", "account created"],
  login: ["→", "session opened"],
  upload: ["↑", "file uploaded"],
  download: ["↓", "file decrypted"],
  share: ["🤝", "key wrapped for recipient"],
  revoke: ["⛔", "access revoked"],
  delete: ["🗑", "file deleted"],
};

function renderAudit() {
  if (!state.audit.length) {
    $("#audit-list").innerHTML = '<div class="empty">No events yet. Upload or share a file to start the trail.</div>';
    return;
  }
  $("#audit-list").innerHTML = state.audit.map((event) => {
    const [icon, label] = ACTION_META[event.action] || ["•", event.action];
    return `<div class="audit-item">
      <span class="audit-icon">${icon}</span>
      <div><strong>${esc(event.action)}</strong>
        <span>${esc(fmtDate(event.ts))} · ${esc(event.detail || label)}</span></div>
    </div>`;
  }).join("");
}

async function refreshAudit() {
  const data = await api("/api/audit");
  state.audit = data.events || [];
  renderAudit();
}

async function refreshProtocol() {
  const info = await api("/api/security");
  const rows = [
    ["Password KDF", info.password_kdf],
    ["Identity", info.identity],
    ["Key wrapping", info.key_wrap],
    ["File cipher", info.file_cipher],
    ["Server knows", info.server_knows.join(", ")],
    ["Server never sees", info.server_never_sees.join(", ")],
  ];
  $("#protocol-list").innerHTML = rows.map(([label, value]) => `
    <div class="protocol-row"><span>${esc(label)}</span><code>${esc(value)}</code></div>
  `).join("");
}

/* ------------------------------------------------------------------ */
/* Keychain widget                                                     */
/* ------------------------------------------------------------------ */
function renderKeychain() {
  const rows = [
    { icon: "🔑", title: "Password → KEK", sub: `PBKDF2-SHA256 · ${Number(state.iterations || SV.DEFAULT_ITERATIONS).toLocaleString()} rounds`, on: Boolean(state.privateKey) },
    { icon: "🛡️", title: "Identity key", sub: "P-256 ECDH · private key AES-GCM wrapped", on: Boolean(state.privateKey) },
    { icon: "🔐", title: "File DEKs", sub: `AES-256 · ${state.deks.size} in memory · dropped on lock`, on: state.deks.size > 0 },
    { icon: "📦", title: "Server knowledge", sub: "ciphertext + wrapped keys only", on: false },
  ];
  $("#keychain").innerHTML = rows.map((row) => `
    <div class="key-row">
      <span class="key-ico">${row.icon}</span>
      <div><strong>${esc(row.title)}</strong><span>${esc(row.sub)}</span></div>
      <span class="dot ${row.on ? "ok" : ""}"></span>
    </div>`).join("");
}

/* ------------------------------------------------------------------ */
/* File list                                                           */
/* ------------------------------------------------------------------ */
function canPreview(file) {
  const mime = String(file.mime || "");
  return mime.startsWith("text/") || mime.startsWith("image/") || mime === "application/pdf";
}

function fileCard(file) {
  const ownerTag = file.is_owner
    ? '<span class="tag mine">you</span>'
    : `<span class="tag shared">from ${esc(file.owner)}</span>`;
  const shared = file.is_owner && file.shared_with && file.shared_with.length
    ? `<div class="share-row">Shared with:
        ${file.shared_with.map((name) => `<span class="person">${esc(name)}<button type="button" data-action="revoke" data-id="${file.file_id}" data-recipient="${esc(name)}" title="Revoke ${esc(name)}">×</button></span>`).join("")}
      </div>`
    : "";
  const actions = [];
  if (canPreview(file)) {
    actions.push(`<button class="btn ghost" data-action="preview" data-id="${file.file_id}">Preview</button>`);
  }
  actions.push(`<button class="btn ghost" data-action="download" data-id="${file.file_id}">Download</button>`);
  actions.push(`<button class="btn ghost" data-action="details" data-id="${file.file_id}">Details</button>`);
  if (file.is_owner) {
    actions.push(`<button class="btn ghost" data-action="share" data-id="${file.file_id}">Share</button>`);
    actions.push(`<button class="btn danger" data-action="delete" data-id="${file.file_id}">Delete</button>`);
  }
  return `<article class="file-card">
    <div class="file-badge">${esc(extension(file.name))}</div>
    <div class="file-info">
      <div class="file-line"><span class="file-name">${esc(file.name)}</span>${ownerTag}</div>
      <div class="file-meta">${esc(humanBytes(file.size || 0))} · ${esc(fmtDate(file.created_at))} · ${esc(humanBytes(file.ciphertext_size || 0))} ciphertext</div>
      ${shared}
    </div>
    <div class="file-actions">${actions.join("")}</div>
  </article>`;
}

function visibleFiles() {
  const query = state.query.trim().toLowerCase();
  let files = state.files.filter((file) => {
    if (!query) return true;
    return String(file.name || "").toLowerCase().includes(query)
      || String(file.owner || "").toLowerCase().includes(query);
  });
  const sorters = {
    newest: (a, b) => b.created_at - a.created_at,
    oldest: (a, b) => a.created_at - b.created_at,
    name: (a, b) => String(a.name).localeCompare(String(b.name)),
    size: (a, b) => (b.size || 0) - (a.size || 0),
  };
  return [...files].sort(sorters[state.sort] || sorters.newest);
}

function renderFiles() {
  const count = state.files.length;
  const shown = visibleFiles();
  $("#vault-count").textContent = `${count} file${count === 1 ? "" : "s"}`;
  $("#vault-sub").textContent = count
    ? `${shown.length} of ${count} item${count === 1 ? "" : "s"} shown · decrypted locally in this tab`
    : "Names and contents are decrypted locally after download.";
  if (!count) {
    $("#file-list").innerHTML = `<div class="empty"><div class="big">🗄️</div>
      <strong>No files yet</strong>
      <p class="muted small">Upload one above — it is encrypted before it leaves this tab.</p></div>`;
    return;
  }
  if (!shown.length) {
    $("#file-list").innerHTML = `<div class="empty"><div class="big">🔍</div>
      <strong>No matches</strong>
      <p class="muted small">Nothing in this vault matches “${esc(state.query)}”.</p></div>`;
    return;
  }
  $("#file-list").innerHTML = shown.map(fileCard).join("");
}

async function refreshFiles() {
  if (!state.privateKey) return;
  $("#file-list").innerHTML = '<div class="loading-row">Fetching ciphertext and unwrapping keys…</div>';
  const data = await api("/api/files");
  const files = [];
  for (const row of data.files) {
    try {
      const dek = await SV.unwrapDek(SV.fromB64(row.wrapped_dek), state.privateKey);
      state.deks.set(row.file_id, dek);
      const metadata = await SV.decryptMetadata(SV.fromB64(row.encrypted_metadata), dek);
      files.push({ ...row, ...metadata, dekOk: true });
    } catch (error) {
      files.push({
        ...row,
        name: "⚠ Unreadable for this identity",
        size: 0,
        dekOk: false,
        error: error.message,
      });
    }
  }
  state.files = files;
  renderFiles();
  renderKeychain();
}

async function refreshAll() {
  if (!state.privateKey) return;
  const results = await Promise.allSettled([
    refreshStats(),
    refreshFiles(),
    refreshAudit(),
    refreshProtocol(),
  ]);
  const failure = results.find((result) => result.status === "rejected");
  if (failure) toast("Sync problem", failure.reason?.message || "Could not refresh", "err");
}

/* ------------------------------------------------------------------ */
/* Upload                                                              */
/* ------------------------------------------------------------------ */
function setSteps(steps) {
  const root = $("#upload-steps");
  root.classList.remove("hidden");
  root.innerHTML = steps.map((step) => `
    <div class="step-line ${step.status}"><span class="dot"></span>${esc(step.label)}</div>
  `).join("");
}

async function handleUpload(file) {
  if (!file) return;
  if (file.size > MAX_UPLOAD) {
    toast("File too large", `The demo limit is ${humanBytes(MAX_UPLOAD)}.`, "err", 6000);
    return;
  }
  const steps = [{ label: "Reading file locally", status: "active" }];
  setSteps(steps);
  const mark = (index, status) => { steps[index].status = status; setSteps(steps); };
  const add = (label) => { steps.push({ label, status: "active" }); setSteps(steps); return steps.length - 1; };

  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    mark(0, "done");
    await pause(120);

    const fileId = SV.randomHex(16);
    const dek = SV.randomBytes(32);

    const encryptStep = add("Encrypting with AES-256-GCM (1 MiB chunks)…");
    await pause(90);
    const ciphertext = await SV.encryptFile(bytes, dek, fileId);
    mark(encryptStep, "done");

    const wrapStep = add("Wrapping the DEK with your P-256 identity…");
    await pause(90);
    const wrapped = await SV.wrapDek(dek, state.publicKeyDer);
    mark(wrapStep, "done");

    const metaStep = add("Encrypting filename & metadata…");
    const metadata = {
      name: file.name,
      size: file.size,
      mime: file.type || "application/octet-stream",
    };
    const encryptedMetadata = await SV.encryptMetadata(metadata, dek);
    mark(metaStep, "done");

    const uploadStep = add("Uploading ciphertext only…");
    const form = new FormData();
    form.append("file", new Blob([ciphertext], { type: "application/octet-stream" }), "ciphertext.bin");
    form.append("file_id", fileId);
    form.append("wrapped_dek", SV.toB64(wrapped));
    form.append("encrypted_metadata", SV.toB64(encryptedMetadata));
    await api("/api/files", { method: "POST", form });
    mark(uploadStep, "done");

    const doneStep = add(`Done — server stored ${humanBytes(ciphertext.length)} it cannot read`);
    mark(doneStep, "done");

    state.deks.set(fileId, dek);
    toast("Uploaded", `${file.name} · ${humanBytes(ciphertext.length)} of ciphertext stored`, "ok");
    await refreshAll();
    setTimeout(() => $("#upload-steps").classList.add("hidden"), 7000);
  } catch (error) {
    steps.forEach((step) => { if (step.status === "active") step.status = "fail"; });
    setSteps(steps);
    toast("Upload failed", error.message || "Unknown error", "err", 6000);
  }
}

/* ------------------------------------------------------------------ */
/* Download / delete / revoke                                          */
/* ------------------------------------------------------------------ */
async function decryptRemote(fileId) {
  const response = await fetch(`/api/files/${fileId}/download`, {
    headers: { Authorization: `Bearer ${state.token}` },
  });
  if (!response.ok) {
    let detail = response.statusText;
    try { detail = (await response.json()).detail || detail; } catch { /* ignore */ }
    throw new Error(detail);
  }
  const ciphertext = new Uint8Array(await response.arrayBuffer());
  const wrapped = SV.fromB64(response.headers.get("X-Wrapped-Dek"));
  const encryptedMetadata = SV.fromB64(response.headers.get("X-Encrypted-Metadata"));
  const dek = await SV.unwrapDek(wrapped, state.privateKey);
  const metadata = await SV.decryptMetadata(encryptedMetadata, dek);
  const plaintext = await SV.decryptFile(ciphertext, dek, fileId);
  return { plaintext, metadata, ciphertext };
}

async function downloadFile(fileId) {
  const file = state.files.find((item) => item.file_id === fileId);
  toast("Decrypting", "Downloading ciphertext and unsealing it locally…", "info", 2500);
  let result;
  try {
    result = await decryptRemote(fileId);
  } catch (error) {
    const message = String(error.message || "");
    if (/could not|integrity|tag|decrypt/i.test(message)) {
      toast("Integrity failure", "The ciphertext was altered. AES-256-GCM rejected it — the server could not forge a valid file.", "err", 9000);
    }
    throw error;
  }
  const { plaintext, metadata } = result;
  const blob = new Blob([plaintext], { type: metadata.mime || "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = metadata.name || file?.name || "securevault.bin";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  toast("Decrypted", `${metadata.name} · ${humanBytes(plaintext.length)} — saved by your browser`, "ok");
  refreshAudit().catch(() => {});
}

async function previewFile(fileId) {
  const file = state.files.find((item) => item.file_id === fileId);
  $("#preview-title").textContent = file?.name || "Preview";
  $("#preview-sub").textContent = "Decrypted in this tab with your in-memory key. Nothing was re-uploaded.";
  $("#preview-body").innerHTML = '<div class="loading-row">Fetching ciphertext and decrypting…</div>';
  openModal("preview-modal");
  try {
    const { plaintext, metadata } = await decryptRemote(fileId);
    const mime = metadata.mime || "application/octet-stream";
    if (mime.startsWith("image/")) {
      const url = URL.createObjectURL(new Blob([plaintext], { type: mime }));
      $("#preview-body").innerHTML = `<img class="preview-img" alt="${esc(metadata.name)}" src="${url}" />`;
    } else if (mime === "application/pdf") {
      const url = URL.createObjectURL(new Blob([plaintext], { type: mime }));
      $("#preview-body").innerHTML = `<iframe class="preview-frame" title="${esc(metadata.name)}" src="${url}"></iframe>`;
    } else {
      const text = new TextDecoder().decode(plaintext.slice(0, 200_000));
      $("#preview-body").innerHTML = `
        <div class="integrity-ok">✓ AES-256-GCM integrity verified · ${humanBytes(plaintext.length)} decrypted</div>
        <pre class="preview-text">${esc(text)}</pre>`;
    }
    $("#preview-sub").textContent = `${metadata.name} · ${humanBytes(plaintext.length)} · ${mime}`;
  } catch (error) {
    $("#preview-body").innerHTML = `<p class="error">${esc(error.message)}</p>`;
  }
}

async function deleteFile(fileId) {
  const file = state.files.find((item) => item.file_id === fileId);
  if (!window.confirm(`Delete "${file?.name || fileId}"? The ciphertext will be removed from the server.`)) return;
  await api(`/api/files/${fileId}`, { method: "DELETE" });
  state.deks.delete(fileId);
  toast("Deleted", "Ciphertext and wrapped keys were removed.", "ok");
  await refreshAll();
}

async function revokeShare(fileId, recipient) {
  await api(`/api/files/${fileId}/share/${encodeURIComponent(recipient)}`, { method: "DELETE" });
  toast("Access revoked", `${recipient} can no longer unwrap this file.`, "ok");
  await refreshFiles();
  if (!$("#share-modal").classList.contains("hidden")) renderPeople(fileId);
}

/* ------------------------------------------------------------------ */
/* Sharing                                                             */
/* ------------------------------------------------------------------ */
function renderPeople(fileId) {
  const file = state.files.find((item) => item.file_id === fileId);
  const people = file?.shared_with || [];
  const root = $("#share-people");
  if (!people.length) {
    root.innerHTML = '<div class="empty">No one else has access yet.</div>';
    return;
  }
  root.innerHTML = people.map((name) => `
    <div class="person-row">
      <span class="who"><span class="avatar">${esc(initials(name))}</span>${esc(name)}</span>
      <button class="btn danger sm" type="button" data-action="revoke" data-id="${fileId}" data-recipient="${esc(name)}">Revoke</button>
    </div>`).join("");
}

function openShare(fileId) {
  const file = state.files.find((item) => item.file_id === fileId);
  state.pendingShareId = fileId;
  $("#share-file-name").textContent = file ? `${file.name} · ${humanBytes(file.size || 0)}` : "";
  $("#share-recipient").value = "";
  $("#share-error").classList.add("hidden");
  renderPeople(fileId);
  state.links = [];
  renderLinks();
  loadLinks(fileId).catch(() => {});
  openModal("share-modal");
  setTimeout(() => $("#share-recipient").focus(), 40);
}

async function handleShareSubmit(event) {
  event.preventDefault();
  const fileId = state.pendingShareId;
  const recipient = $("#share-recipient").value.trim();
  const errorEl = $("#share-error");
  errorEl.classList.add("hidden");
  if (!fileId) return;
  try {
    if (!recipient) throw new Error("Enter a recipient username.");
    const peer = await api(`/api/users/${encodeURIComponent(recipient)}/public-key`);
    const dek = state.deks.get(fileId);
    if (!dek) throw new Error("File key is not unlocked in this tab.");
    const wrapped = await SV.wrapDek(dek, SV.fromB64(peer.public_key));
    await api(`/api/files/${fileId}/share`, {
      method: "POST",
      body: { recipient, wrapped_dek: SV.toB64(wrapped) },
    });
    $("#share-recipient").value = "";
    toast("Shared", `${recipient} can now decrypt this file with their own private key.`, "ok");
    await refreshFiles();
    renderPeople(fileId);
  } catch (error) {
    errorEl.textContent = error.message || "Could not share.";
    errorEl.classList.remove("hidden");
  }
}

/* ------------------------------------------------------------------ */
/* Public share links                                                  */
/* ------------------------------------------------------------------ */
function linkUrl(linkId, key) {
  return `${location.origin}/#/link/${linkId}/${key}`;
}

async function copyText(text, label = "Copied") {
  try {
    await navigator.clipboard.writeText(text);
    toast(label, "Copied to clipboard.", "ok", 2400);
  } catch {
    toast("Copy failed", "Clipboard is blocked — select the text manually.", "err");
  }
}

function renderLinks() {
  const root = $("#link-list");
  if (!state.links.length) {
    root.innerHTML = '<div class="empty small">No public links yet.</div>';
    return;
  }
  root.innerHTML = state.links.map((link) => `
    <div class="link-row">
      <div>
        <strong>${esc(link.link_id.slice(0, 8))}…</strong>
        <span>expires ${esc(fmtDate(link.expires_at))}${link.key ? "" : " · copy key only at creation"}</span>
      </div>
      <div class="link-row-actions">
        ${link.key ? `<button class="btn ghost sm" type="button" data-action="copy-link" data-id="${link.link_id}" data-key="${esc(link.key)}">Copy</button>` : ""}
        <button class="btn danger sm" type="button" data-action="delete-link" data-id="${link.link_id}">Revoke</button>
      </div>
    </div>`).join("");
}

async function loadLinks(fileId) {
  try {
    const data = await api(`/api/files/${fileId}/links`);
    state.links = data.links || [];
  } catch {
    state.links = [];
  }
  renderLinks();
}

async function createLink() {
  const fileId = state.pendingShareId;
  if (!fileId) return;
  const dek = state.deks.get(fileId);
  if (!dek) {
    toast("Key missing", "Unlock the file in this tab first.", "err");
    return;
  }
  const ttl = Number($("#link-ttl").value);
  const linkKey = SV.randomBytes(32);
  const sealed = await SV.sealWithKey(dek, linkKey, SV.linkAad(fileId));
  const result = await api(`/api/files/${fileId}/links`, {
    method: "POST",
    body: { wrapped_dek_link: SV.toB64(sealed), ttl_seconds: ttl },
  });
  const url = linkUrl(result.link_id, SV.toB64Url(linkKey));
  state.links = [{ link_id: result.link_id, expires_at: result.expires_at, key: SV.toB64Url(linkKey) }, ...state.links];
  renderLinks();
  await copyText(url, "Link created");
  toast("Public link ready", "The decryption key is in the URL fragment and never reached the server.", "ok", 6000);
}

async function deleteLink(linkId) {
  const fileId = state.pendingShareId;
  if (!fileId) return;
  await api(`/api/files/${fileId}/links/${linkId}`, { method: "DELETE" });
  state.links = state.links.filter((link) => link.link_id !== linkId);
  renderLinks();
  toast("Link revoked", "The wrapped key was deleted server-side.", "ok");
}

/* ------------------------------------------------------------------ */
/* Ciphertext inspector                                                */
/* ------------------------------------------------------------------ */
async function openDetails(fileId) {
  const file = state.files.find((item) => item.file_id === fileId);
  $("#details-title").textContent = file?.name || "Ciphertext inspector";
  $("#details-sub").textContent = "What the server actually stores for this file.";
  $("#details-body").innerHTML = '<div class="loading-row">Fetching ciphertext from the server…</div>';
  openModal("details-modal");
  try {
    const info = await api(`/api/files/${fileId}/ciphertext?limit=128`);
    const preview = SV.fromB64(info.preview_b64);
    $("#details-body").innerHTML = `
      <div class="kv"><span>File ID</span><code>${esc(fileId)}</code></div>
      <div class="kv"><span>Blob size</span><code>${esc(humanBytes(info.total_bytes))} · ${Number(info.total_bytes).toLocaleString()} bytes</code></div>
      <div class="kv"><span>Ciphertext SHA-256</span><code>${esc(info.sha256)}</code></div>
      <div class="kv"><span>File cipher</span><code>AES-256-GCM · 1 MiB chunks · AAD-bound</code></div>
      <div class="kv"><span>Wrapped DEK</span><code>${esc((file?.wrapped_dek || "").slice(0, 96))}…</code></div>
      <div class="kv"><span>Encrypted metadata</span><code>${esc((file?.encrypted_metadata || "").slice(0, 96))}…</code></div>
      <div class="kv"><span>Readable name</span><span class="value">${esc(file?.name || "?")} — decrypted locally</span></div>
      <div>
        <div class="demo-row"><span class="mono muted">first ${preview.length} bytes of the server blob</span><span class="tag">no key needed</span></div>
        <pre class="hexdump">${esc(hexdump(preview))}</pre>
        <p class="details-note">This preview came from the server with no key. It is an authenticated AES-GCM envelope, not your file. The readable name above was decrypted from the metadata blob using your in-memory DEK.</p>
      </div>
      <div class="details-actions">
        <button class="btn ghost sm" id="details-copy" type="button">Copy preview (base64)</button>
        <button class="btn primary sm" id="details-download" type="button">Download &amp; decrypt</button>
      </div>`;
    $("#details-copy").addEventListener("click", () => {
      navigator.clipboard.writeText(info.preview_b64)
        .then(() => toast("Copied", "Ciphertext preview copied to clipboard.", "ok"))
        .catch(() => toast("Copy failed", "Clipboard is unavailable.", "err"));
    });
    $("#details-download").addEventListener("click", () => {
      downloadFile(fileId).catch((error) => toast("Download failed", error.message, "err", 6000));
    });
  } catch (error) {
    $("#details-body").innerHTML = `<p class="error">${esc(error.message)}</p>`;
  }
}

/* ------------------------------------------------------------------ */
/* Unlock on reload                                                    */
/* ------------------------------------------------------------------ */
async function handleUnlock(event) {
  event.preventDefault();
  const errorEl = $("#unlock-error");
  errorEl.classList.add("hidden");
  const session = loadSession();
  if (!session) {
    closeModal("unlock-modal");
    showLanding();
    return;
  }
  const password = $("#unlock-password").value;
  const button = $("#unlock-form button[type=submit]");
  button.disabled = true;
  button.textContent = "Deriving key…";
  try {
    const master = await SV.deriveMaster(password, SV.fromB64(session.salt), session.iterations);
    const kek = await SV.deriveKek(master);
    const { privateKey } = await SV.unwrapPrivateKey(SV.fromB64(session.wrappedPrivateKey), kek);
    state.privateKey = privateKey;
    state.token = session.token;
    state.username = session.username;
    state.salt = session.salt;
    state.iterations = session.iterations;
    state.wrappedPrivateKey = session.wrappedPrivateKey;
    state.publicKeyDer = SV.fromB64(session.publicKey);
    $("#unlock-password").value = "";
    closeModal("unlock-modal");
    renderKeychain();
    startAutoLock();
    toast("Vault unlocked", "Keys re-derived locally. Nothing was sent to the server.", "ok");
    await refreshAll();
  } catch (error) {
    errorEl.textContent = "Wrong password or corrupted session.";
    errorEl.classList.remove("hidden");
  } finally {
    button.disabled = false;
    button.textContent = "Unlock vault";
  }
}

/* ------------------------------------------------------------------ */
/* Landing demo                                                        */
/* ------------------------------------------------------------------ */
let demoState = { key: null, cipher: null };

async function runDemoEncrypt() {
  const text = $("#demo-input").value;
  if (!text.trim()) {
    toast("Add some text", "Type something to encrypt first.", "info");
    return;
  }
  const key = SV.randomBytes(32);
  const cipher = await SV.aesGcmEncrypt(SV.encodeText(text), key, "securevault-demo");
  demoState = { key, cipher };
  $("#demo-cipher").textContent = SV.toB64(cipher);
  $("#demo-key").textContent = SV.toHex(key);
  $("#demo-size").textContent = `${cipher.length} bytes`;
  $("#demo-decrypt").disabled = false;
}

async function runDemoDecrypt() {
  if (!demoState.cipher) return;
  const plain = await SV.aesGcmDecrypt(demoState.cipher, demoState.key, "securevault-demo");
  const text = SV.decodeText(plain);
  $("#demo-cipher").textContent = `✓ decrypted locally →\n\n${text}`;
  $("#demo-decrypt").disabled = true;
}

/* ------------------------------------------------------------------ */
/* Public link viewer (no account required)                            */
/* ------------------------------------------------------------------ */
async function openLinkView(linkId, keyText) {
  state.linkView = { linkId, keyText, metadata: null, plaintext: null };
  $("#landing-view").classList.add("hidden");
  $("#app-view").classList.add("hidden");
  $("#link-view").classList.remove("hidden");
  const stateEl = $("#link-state");
  const button = $("#link-download");
  button.disabled = true;
  try {
    const linkKey = SV.fromB64Url(keyText);
    const meta = await api(`/api/links/${linkId}`);
    const dek = await SV.openWithKey(SV.fromB64(meta.wrapped_dek_link), linkKey, SV.linkAad(meta.file_id));
    const metadata = await SV.decryptMetadata(SV.fromB64(meta.encrypted_metadata), dek);
    state.linkView = { ...state.linkView, fileId: meta.file_id, dek, metadata, expiresAt: meta.expires_at };
    $("#link-file-name").textContent = metadata.name;
    $("#link-file-meta").textContent = `${humanBytes(metadata.size)} · expires ${fmtDate(meta.expires_at)} · ${humanBytes(meta.ciphertext_size)} ciphertext`;
    stateEl.innerHTML = `<div class="integrity-ok">✓ Link key unwrapped in your browser · file key recovered locally</div>`;
    button.disabled = false;
  } catch (error) {
    $("#link-file-name").textContent = "This link cannot be opened";
    stateEl.innerHTML = `<p class="error">${esc(error.message)}</p><p class="muted small">The link may have expired, been revoked, or the key fragment is incomplete.</p>`;
  }
}

async function downloadLinkFile() {
  const view = state.linkView;
  if (!view?.dek) return;
  const button = $("#link-download");
  button.disabled = true;
  button.textContent = "Decrypting…";
  try {
    const response = await fetch(`/api/links/${view.linkId}/download`);
    if (!response.ok) {
      let detail = response.statusText;
      try { detail = (await response.json()).detail || detail; } catch { /* ignore */ }
      throw new Error(detail);
    }
    const ciphertext = new Uint8Array(await response.arrayBuffer());
    const plaintext = await SV.decryptFile(ciphertext, view.dek, view.fileId);
    const blob = new Blob([plaintext], { type: view.metadata.mime || "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = view.metadata.name || "securevault.bin";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    $("#link-state").innerHTML = `<div class="integrity-ok">✓ AES-256-GCM integrity verified · ${humanBytes(plaintext.length)} decrypted and saved</div>`;
  } catch (error) {
    toast("Download failed", error.message, "err", 7000);
    $("#link-state").innerHTML = `<p class="error">${esc(error.message)}</p>`;
  } finally {
    button.disabled = false;
    button.textContent = "Download & decrypt";
  }
}

function handleLinkRoute() {
  const match = location.hash.match(/^#\/link\/([0-9a-f]{32})\/([A-Za-z0-9_-]+)$/);
  if (!match) return false;
  openLinkView(match[1], match[2]);
  return true;
}

/* ------------------------------------------------------------------ */
/* Password strength                                                   */
/* ------------------------------------------------------------------ */
function scorePassword(password) {
  let score = 0;
  if (password.length >= 8) score += 1;
  if (password.length >= 12) score += 1;
  if (password.length >= 16) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  if (/\d/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;
  return Math.min(4, Math.ceil(score * 4 / 6));
}

function renderPasswordMeter() {
  const password = $("#auth-password").value;
  const meter = $("#pw-meter");
  if (state.authMode !== "register" || !password) {
    meter.classList.add("hidden");
    return;
  }
  meter.classList.remove("hidden");
  const score = scorePassword(password);
  const labels = ["Very weak", "Weak", "Okay", "Strong", "Excellent"];
  const colors = ["#ff5d6c", "#ff9f43", "#ffd166", "#38e8d0", "#43e97b"];
  $("#pw-fill").style.width = `${(score / 4) * 100}%`;
  $("#pw-fill").style.background = colors[score];
  $("#pw-text").textContent = labels[score];
  $("#pw-text").style.color = colors[score];
}

/* ------------------------------------------------------------------ */
/* Auto-lock                                                           */
/* ------------------------------------------------------------------ */
const IDLE_LIMIT_MS = 10 * 60 * 1000;

function resetIdleTimer() {
  if (!state.privateKey) return;
  state.idleDeadline = Date.now() + IDLE_LIMIT_MS;
  if (state.idleTimer) clearTimeout(state.idleTimer);
  state.idleTimer = setTimeout(autoLock, IDLE_LIMIT_MS);
}

function autoLock() {
  if (!state.privateKey) return;
  state.token = null;
  state.privateKey = null;
  state.files = [];
  state.deks.clear();
  clearSession();
  closeAllModals();
  showLanding();
  if (state.tickTimer) clearInterval(state.tickTimer);
  toast("Vault auto-locked", "10 minutes idle. Keys were wiped from this tab.", "info", 6000);
}

function startAutoLock() {
  resetIdleTimer();
  if (state.tickTimer) clearInterval(state.tickTimer);
  state.tickTimer = setInterval(() => {
    const clock = $("#autolock-clock");
    if (!clock) return;
    if (!state.privateKey) { clock.textContent = "locked"; return; }
    const remaining = Math.max(0, state.idleDeadline - Date.now());
    const minutes = Math.floor(remaining / 60000);
    const seconds = Math.floor((remaining % 60000) / 1000);
    clock.textContent = `${minutes}:${String(seconds).padStart(2, "0")}`;
  }, 1000);
  ["pointerdown", "keydown", "mousemove", "touchstart"].forEach((event) => {
    document.addEventListener(event, resetIdleTimer, { passive: true });
  });
}

/* ------------------------------------------------------------------ */
/* Audit export                                                        */
/* ------------------------------------------------------------------ */
function exportAuditCsv() {
  if (!state.audit.length) {
    toast("Nothing to export", "No audit events yet.", "info");
    return;
  }
  const rows = [["timestamp", "action", "file_id", "detail"]];
  for (const event of state.audit) {
    rows.push([
      new Date(event.ts * 1000).toISOString(),
      event.action,
      event.file_id || "",
      event.detail || "",
    ]);
  }
  const csv = rows.map((row) => row.map((cell) => `"${String(cell).replace(/"/g, '""')}"`).join(",")).join("\n");
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `securevault-audit-${state.username}.csv`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
  toast("Audit exported", `${state.audit.length} events written to CSV.`, "ok");
}

/* ------------------------------------------------------------------ */
/* Event wiring                                                        */
/* ------------------------------------------------------------------ */
function wireEvents() {
  // auth entry points
  document.addEventListener("click", (event) => {
    const trigger = event.target.closest("[data-auth]");
    if (trigger) {
      event.preventDefault();
      openAuth(trigger.dataset.auth);
    }
    if (event.target.closest("[data-demo-tour]")) {
      event.preventDefault();
      openModal("tour-modal");
    }
    const closer = event.target.closest("[data-close]");
    if (closer) closeModal(closer.dataset.close);
  });

  // backdrop + escape
  $$(".modal").forEach((modal) => {
    modal.addEventListener("click", (event) => {
      if (event.target === modal) modal.classList.add("hidden");
    });
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      $$(".modal:not(.hidden)").forEach((modal) => {
        if (modal.id !== "unlock-modal") modal.classList.add("hidden");
      });
    }
  });

  // auth tabs + form
  $$(".tab").forEach((tab) => tab.addEventListener("click", () => setAuthTab(tab.dataset.tab)));
  $("#auth-form").addEventListener("submit", handleAuthSubmit);
  $("#auth-password").addEventListener("input", renderPasswordMeter);

  // unlock
  $("#unlock-form").addEventListener("submit", handleUnlock);
  $("#unlock-cancel").addEventListener("click", () => {
    clearSession();
    state.token = null;
    state.privateKey = null;
    closeModal("unlock-modal");
    showLanding();
  });

  // topbar
  $("#btn-logout").addEventListener("click", async () => {
    try { await api("/api/logout", { method: "POST" }); } catch { /* ignore */ }
    state.token = null;
    state.privateKey = null;
    state.username = null;
    state.files = [];
    state.deks.clear();
    clearSession();
    clearTimeout(state.idleTimer);
    clearInterval(state.tickTimer);
    closeAllModals();
    showLanding();
    toast("Vault locked", "Session keys wiped from this tab.", "info");
  });
  $("#btn-refresh").addEventListener("click", () => {
    refreshAll().then(() => toast("Synced", "Vault state refreshed.", "ok", 2000));
  });
  $("#btn-export-audit").addEventListener("click", exportAuditCsv);

  // vault search + sort
  $("#vault-search").addEventListener("input", (event) => {
    state.query = event.target.value;
    renderFiles();
  });
  $("#vault-sort").addEventListener("change", (event) => {
    state.sort = event.target.value;
    renderFiles();
  });

  // upload
  const dropzone = $("#dropzone");
  const fileInput = $("#file-input");
  $("#browse-btn").addEventListener("click", (event) => { event.stopPropagation(); fileInput.click(); });
  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      fileInput.click();
    }
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files[0]) handleUpload(fileInput.files[0]);
    fileInput.value = "";
  });
  ["dragenter", "dragover"].forEach((name) => dropzone.addEventListener(name, (event) => {
    event.preventDefault();
    dropzone.classList.add("drag");
  }));
  ["dragleave", "drop"].forEach((name) => dropzone.addEventListener(name, (event) => {
    event.preventDefault();
    dropzone.classList.remove("drag");
  }));
  dropzone.addEventListener("drop", (event) => {
    const file = event.dataTransfer?.files?.[0];
    if (file) handleUpload(file);
  });

  // file actions
  $("#file-list").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    const { action, id, recipient } = button.dataset;
    if (action === "download") {
      downloadFile(id).catch((error) => toast("Download failed", error.message, "err", 6000));
    } else if (action === "preview") {
      previewFile(id);
    } else if (action === "details") {
      openDetails(id);
    } else if (action === "share") {
      openShare(id);
    } else if (action === "delete") {
      deleteFile(id).catch((error) => toast("Delete failed", error.message, "err"));
    } else if (action === "revoke") {
      revokeShare(id, recipient).catch((error) => toast("Revoke failed", error.message, "err"));
    }
  });

  // share modal
  $("#share-form").addEventListener("submit", handleShareSubmit);
  $("#btn-create-link").addEventListener("click", () => {
    createLink().catch((error) => toast("Link failed", error.message, "err", 6000));
  });
  $("#link-list").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    if (button.dataset.action === "copy-link") {
      copyText(linkUrl(button.dataset.id, button.dataset.key), "Link copied");
    } else if (button.dataset.action === "delete-link") {
      deleteLink(button.dataset.id).catch((error) => toast("Revoke failed", error.message, "err"));
    }
  });
  $("#share-people").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-action=revoke]");
    if (!button) return;
    revokeShare(button.dataset.id, button.dataset.recipient)
      .catch((error) => toast("Revoke failed", error.message, "err"));
  });

  // landing demo
  $("#demo-encrypt").addEventListener("click", () => {
    runDemoEncrypt().catch((error) => toast("Demo failed", error.message, "err"));
  });
  $("#demo-decrypt").addEventListener("click", () => {
    runDemoDecrypt().catch((error) => toast("Demo failed", error.message, "err"));
  });

  // public link viewer
  $("#link-download").addEventListener("click", downloadLinkFile);
  window.addEventListener("hashchange", () => {
    if (!handleLinkRoute()) {
      $("#link-view").classList.add("hidden");
      if (state.privateKey) showApp();
      else showLanding();
    }
  });
}

/* ------------------------------------------------------------------ */
/* Boot                                                                */
/* ------------------------------------------------------------------ */
async function boot() {
  wireEvents();
  if (handleLinkRoute()) return;
  const session = loadSession();
  if (!session) {
    showLanding();
    return;
  }
  state.token = session.token;
  state.username = session.username;
  state.salt = session.salt;
  state.iterations = session.iterations;
  state.wrappedPrivateKey = session.wrappedPrivateKey;
  state.publicKeyDer = SV.fromB64(session.publicKey);
  try {
    await api("/api/me");
  } catch {
    clearSession();
    showLanding();
    return;
  }
  showApp();
  $("#file-list").innerHTML = '<div class="loading-row">Vault locked — unlock to decrypt filenames.</div>';
  $("#unlock-user").textContent = session.username;
  renderKeychain();
  openModal("unlock-modal");
  setTimeout(() => $("#unlock-password").focus(), 60);
}

boot();
