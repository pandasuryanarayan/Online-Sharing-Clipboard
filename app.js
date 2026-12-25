/* SecureShare Pro — client-side crypto, server-side lifecycle.
 * The browser does the encryption; the database enforces expiry, one-time reads,
 * and rate limits. The server only ever holds ciphertext. */
'use strict';

const API_URL = window.__SS_API_URL__ || 'https://drapuwslrdtinaobqrlp.supabase.co';
// Publishable key: safe to ship in client code. Every table is RLS-locked and
// every operation goes through a SECURITY DEFINER function. The service_role key
// is never used here and must never be committed.
const API_KEY = 'sb_publishable_It-jr_tDiFe6Ah64fokrrA_9NZtVre4';

// Argon2id at the OWASP floor: 19 MiB, two passes, one lane. Used to turn a
// password into a key-encryption key. Parameters travel with each clip in the
// `kdf` column, so these can be raised later without breaking old clips.
const ARGON2 = { m: 19456, t: 2, p: 1 };
// Still used for clips created before the Argon2id switch, and for wrapping a
// content key under a PIN, where the server already rate-limits guessing.
const PBKDF2_ITERATIONS = 600000;
// Anything shorter is not worth 19 MiB of someone else's GPU time.
const MIN_PASSWORD = 12;
const MAX_PASSWORD = 1024;
const QR_SAFE_LIMIT = 2000;
// The server refuses a ciphertext longer than this (clips_payload_size and the
// matching check in create_clip). Base64 adds about a third, so 50,000
// characters of ciphertext is roughly 37,000 characters of text.
const MAX_CIPHERTEXT = 50000;

const te = new TextEncoder();
const td = new TextDecoder();
const subtle = window.crypto && window.crypto.subtle;

const state = {
  clipId: null,
  cipher: null,       // {ciphertext, iv, salt, mode} kept in memory so a wrong password does not re-fetch
  rawText: '',
  busy: false
};

/* ---------- small helpers ---------- */

function toB64u(bytes) {
  const b = new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64u(str) {
  let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function el(id) { return document.getElementById(id); }

// Length of the ciphertext the server will receive, computed before encrypting:
// base64url of (JSON payload + 16-byte GCM tag), without padding.
function ciphertextLength(text) {
  const bytes = te.encode(JSON.stringify({ v: 3, t: text })).length + 16;
  return Math.ceil(bytes * 4 / 3);
}

// Primary buttons carry an icon plus a .btn-label span. Update the label only,
// so busy-state text swaps do not wipe the icon.
function setBtnLabel(btn, text) {
  if (!btn) return;
  const label = btn.querySelector('.btn-label');
  if (label) label.textContent = text;
  else btn.textContent = text;
}

function toast(msg, kind) {
  const host = el('toast');
  if (!host) return;
  const node = document.createElement('div');
  node.className = 'toast-item' + (kind ? ' toast-' + kind : '');
  node.textContent = msg;
  host.appendChild(node);
  setTimeout(() => node.classList.add('toast-out'), 2600);
  setTimeout(() => node.remove(), 3200);
}

/* ---------- api ---------- */

class ApiError extends Error {
  constructor(code) { super(code); this.code = code; }
}

const FRIENDLY = {
  rate_limited: 'Too many attempts from this connection in the last hour. Try again later.',
  at_capacity: 'The service is at capacity right now. Try again in a little while.',
  weak_pin: 'That PIN is too easy to guess. Try again.',
  invalid_pin: 'That PIN did not match anything. It may be wrong, expired, or already used.',
  pin_taken: 'That PIN is already in use. Try again.',
  pin_wrap_not_allowed: 'Could not set up the PIN. Please try again.',
  invalid_pin_wrapped: 'Could not set up the PIN. Please try again.',
  invalid_pin_salt: 'Could not set up the PIN. Please try again.',
  invalid_kdf: 'This link uses a key-derivation setting this page does not understand. Reload and try again.',
  invalid_key_wrapped: 'This link is incomplete.',
  invalid_key_wrap: 'This link is incomplete.',
  kdf_unavailable: 'The key-derivation library could not load. Check your connection and reload the page.',
  bad_password: 'Use a password of at least 12 characters.',
  clip_not_found: 'This clip is gone. It has been opened the allowed number of times, expired, or was deleted by its sender.',
  clip_gone: 'This clip has expired.',
  invalid_expiry: 'That expiry time is not allowed.',
  invalid_max_views: 'That view limit is not allowed.',
  missing_salt: 'This link is incomplete.',
  invalid_payload: 'This link is incomplete.',
  payload_too_large: 'That clip is over the 50 KB limit \u2014 shorten it, or split it in two.',
  invalid_iv: 'This link is incomplete.',
  missing_key: 'This link is missing its key. Copy the whole link, including everything after the #.',
  webcrypto_missing: 'This browser has no Web Crypto API, so it cannot decrypt clips. Try a current browser over HTTPS.',
  decrypt_failed: 'This clip could not be decrypted. The link may be incomplete.',
  network: 'Could not reach the server. Check your connection and try again.',
  offline: 'You appear to be offline.'
};

function friendly(code) {
  return FRIENDLY[code] || 'Something went wrong (' + code + '). Please try again.';
}

async function rpc(name, params) {
  let res;
  try {
    res = await fetch(API_URL + '/rest/v1/rpc/' + name, {
      method: 'POST',
      headers: {
        'apikey': API_KEY,
        'Authorization': 'Bearer ' + API_KEY,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(params || {})
    });
  } catch (e) {
    throw new ApiError('network');
  }
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (e) { /* non-json error body */ }
  if (!res.ok) {
    const code = (data && (data.message || data.hint || data.code)) || ('http_' + res.status);
    throw new ApiError(String(code).trim());
  }
  return data;
}

/* ---------- crypto ---------- */

async function deriveKey(password, salt) {
  const base = await subtle.importKey('raw', te.encode(password), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', salt: salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/* ---------- pin ---------- */

// Uniform 5-digit code. Rejection sampling avoids the modulo bias that would
// make some PINs slightly likelier than others.
function randomPin() {
  const buf = new Uint32Array(1);
  const limit = 131072 - (131072 % 100000);
  for (;;) {
    crypto.getRandomValues(buf);
    const v = buf[0] % 131072;
    if (v < limit) return String(v % 100000).padStart(5, '0');
  }
}

// Wrap the content key under a key derived from the PIN. The server stores the
// blob but never sees the key, and cannot unwrap it without the PIN. `aad` binds
// the blob to the clip id on current clips; legacy blobs pass null.
async function wrapKeyForPin(rawKey, pin, aad) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(pin, salt);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const params = { name: 'AES-GCM', iv: iv };
  if (aad) params.additionalData = aad;
  const ct = await subtle.encrypt(params, key, rawKey);
  return { wrapped: toB64u(concatBytes(iv, ct)), salt: toB64u(salt) };
}

async function unwrapKeyFromPin(wrapped, salt, pin, aad) {
  const packed = fromB64u(wrapped);
  const iv = packed.slice(0, 12);
  const ct = packed.slice(12);
  const key = await deriveKey(pin, fromB64u(salt));
  const params = { name: 'AES-GCM', iv: iv };
  if (aad) params.additionalData = aad;
  const raw = await subtle.decrypt(params, key, ct);
  return new Uint8Array(raw);
}

async function encryptPayload(payload, password, clipId) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = te.encode(JSON.stringify(payload));

  // The payload is always encrypted under a random content key, never directly
  // under the password. That keeps the KDF off the payload and lets the key be
  // re-wrapped later without re-encrypting anything.
  const ckRaw = crypto.getRandomValues(new Uint8Array(32));
  const ck = await subtle.importKey('raw', ckRaw, 'AES-GCM', false, ['encrypt']);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv: iv, additionalData: aadBytes('payload', clipId) },
    ck,
    plaintext
  );

  const out = {
    ciphertext: toB64u(ct),
    iv: toB64u(iv),
    salt: null,
    mode: password ? 'p' : 'k',
    kdf: { alg: password ? 'argon2id' : 'none' },
    key_wrapped: null,
    key_salt: null,
    rawKey: password ? null : ckRaw
  };

  if (password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    out.kdf = { alg: 'argon2id', m: ARGON2.m, t: ARGON2.t, p: ARGON2.p };
    out.key_salt = toB64u(salt);
    const kek = await argon2Kek(password, salt, out.kdf);
    out.key_wrapped = await sealKey(kek, ckRaw, aadBytes('kek', clipId));
  }

  return out;
}

// `how` is 'password', 'pin' or 'key'. The `kdf.alg` column decides the format:
// pbkdf2-sha256 means a clip made before the Argon2id switch, so it is read the
// old way; argon2id and none are current, and carry AAD everywhere.
async function decryptPayload(cipher, secret, how, clipId) {
  const iv = fromB64u(cipher.iv);
  const ct = fromB64u(cipher.ciphertext);
  const alg = (cipher.kdf && cipher.kdf.alg) || 'pbkdf2-sha256';
  const modern = alg === 'argon2id' || alg === 'none';

  let ck;
  if (how === 'password') {
    if (modern) {
      if (!cipher.key_wrapped) throw new ApiError('invalid_payload');
      const kek = await argon2Kek(secret, fromB64u(cipher.key_salt), cipher.kdf);
      ck = await openKey(kek, cipher.key_wrapped, aadBytes('kek', clipId));
    } else {
      // Legacy: the payload itself was encrypted under the PBKDF2 key.
      const key = await deriveKey(secret, fromB64u(cipher.salt));
      const buf = await subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, ct);
      return JSON.parse(td.decode(buf));
    }
  } else if (how === 'pin') {
    const kek = await deriveKey(secret, fromB64u(cipher.pin_salt));
    ck = await openKey(kek, cipher.pin_wrapped, modern ? aadBytes('pin', clipId) : null);
  } else {
    ck = secret;
  }

  const key = await subtle.importKey('raw', ck, 'AES-GCM', false, ['decrypt']);
  const params = { name: 'AES-GCM', iv: iv };
  if (modern) params.additionalData = aadBytes('payload', clipId);
  const buf = await subtle.decrypt(params, key, ct);
  return JSON.parse(td.decode(buf));
}

/* ---------- crypto helpers ---------- */

function concatBytes(a, b) {
  // subtle.encrypt resolves to an ArrayBuffer, so normalise before copying.
  const av = a instanceof Uint8Array ? a : new Uint8Array(a);
  const bv = b instanceof Uint8Array ? b : new Uint8Array(b);
  const out = new Uint8Array(av.length + bv.length);
  out.set(av, 0);
  out.set(bv, av.length);
  return out;
}

// Additional authenticated data. Binding a blob to its clip id and its role
// means a ciphertext lifted from another row, or a wrapped key moved between
// the payload and the PIN slots, fails authentication instead of decrypting.
function aadBytes(kind, clipId) {
  return te.encode('ssp3:' + kind + ':' + clipId);
}

async function argon2Kek(password, salt, params) {
  if (typeof argon2 === 'undefined' || !argon2.hash || !argon2.ArgonType) {
    throw new ApiError('kdf_unavailable');
  }
  const out = await argon2.hash({
    pass: te.encode(password),
    salt: salt,
    time: params.t || ARGON2.t,
    mem: params.m || ARGON2.m,
    parallelism: params.p || ARGON2.p,
    hashLen: 32,
    type: argon2.ArgonType.Argon2id
  });
  return subtle.importKey('raw', out.hash, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function sealKey(kek, ckRaw, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: aad }, kek, ckRaw);
  return toB64u(concatBytes(iv, ct));
}

async function openKey(kek, blob, aad) {
  const packed = fromB64u(blob);
  const iv = packed.slice(0, 12);
  const ct = packed.slice(12);
  const params = { name: 'AES-GCM', iv: iv };
  if (aad) params.additionalData = aad;
  const raw = await subtle.decrypt(params, kek, ct);
  return new Uint8Array(raw);
}

/* ---------- password policy ---------- */

// The password never reaches the server, so nothing server-side can police it.
// This is the only gate there is, and it has to be worth more than the cost of
// one Argon2id guess.
function passwordProblem(pw) {
  if (typeof pw !== 'string' || pw.length < MIN_PASSWORD) return 'Use at least ' + MIN_PASSWORD + ' characters.';
  if (pw.length > MAX_PASSWORD) return 'Use a password under ' + MAX_PASSWORD + ' characters.';
  if (/^(.)\1*$/.test(pw)) return 'That password is too predictable.';
  if (/^(password|passwd|123456|qwerty|letmein|admin|welcome|iloveyou|dragon)/i.test(pw)) {
    return 'That password is too predictable.';
  }
  return null;
}

// Rough Shannon estimate over the character classes actually used. Good enough
// to tell "aaaa" from a passphrase, not a substitute for real entropy.
function passwordBits(pw) {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  if (!pool) return 0;
  return Math.round(pw.length * Math.log2(pool));
}

/* ---------- markdown sanitiser ---------- */

const ALLOWED_TAGS = new Set([
  'P', 'BR', 'HR', 'STRONG', 'B', 'EM', 'I', 'DEL', 'S', 'CODE', 'PRE',
  'BLOCKQUOTE', 'UL', 'OL', 'LI', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6',
  'A', 'TABLE', 'THEAD', 'TBODY', 'TR', 'TH', 'TD', 'SPAN', 'DIV'
]);
const DROP_TAGS = 'script,style,iframe,object,embed,link,meta,img,svg,math,form,input,button,textarea,select,base,video,audio,source,track,canvas';

function sanitizeHtml(html) {
  const doc = new DOMParser().parseFromString(String(html), 'text/html');
  const body = doc.body;

  body.querySelectorAll(DROP_TAGS).forEach(function (n) { n.remove(); });

  let guard = 0;
  for (;;) {
    const bad = Array.prototype.filter.call(body.querySelectorAll('*'), function (node) {
      return !ALLOWED_TAGS.has(node.tagName);
    });
    if (!bad.length || guard++ > 60) break;
    bad.forEach(function (node) {
      const parent = node.parentNode;
      if (!parent) return;
      while (node.firstChild) parent.insertBefore(node.firstChild, node);
      node.remove();
    });
  }

  body.querySelectorAll('*').forEach(function (node) {
    Array.prototype.slice.call(node.attributes).forEach(function (attr) {
      const name = attr.name.toLowerCase();
      const value = String(attr.value || '').trim();
      let keep = false;

      if (node.tagName === 'A' && name === 'href') {
        keep = /^https?:\/\//i.test(value) || /^mailto:/i.test(value) || /^#/.test(value);
      } else if (node.tagName === 'CODE' && name === 'class') {
        keep = /^language-[A-Za-z0-9_+-]+$/.test(value);
      } else if ((node.tagName === 'TH' || node.tagName === 'TD') && name === 'align') {
        keep = /^(left|right|center)$/i.test(value);
      }

      if (!keep) node.removeAttribute(attr.name);
    });

    if (node.tagName === 'A' && node.hasAttribute('href')) {
      node.setAttribute('rel', 'noopener noreferrer nofollow');
      node.setAttribute('target', '_blank');
    }
  });

  return body.innerHTML;
}

/* ---------- markdown rendering ---------- */

const TAG_TOKEN = /<\/?([a-zA-Z][a-zA-Z0-9-]*)[^>]*>/g;

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}

// Markdown lets tag-like text through as raw HTML, and the sanitiser then unwraps an
// element it does not allow. That keeps the element's text but deletes a tag that had
// none — so a clip whose body was "<your-api-key>" rendered as an empty panel while
// Copy still held the original. Render the markdown, then check that nothing was lost,
// and fall back to the escaped original when something was.
function renderClipMarkdown(text) {
  const raw = String(text == null ? '' : text);
  if (!raw.trim()) return '';

  let html = '';
  try {
    if (typeof marked !== 'undefined' && marked.parse) {
      html = sanitizeHtml(marked.parse(raw));
    }
  } catch (e) {
    html = '';
  }

  if (html.trim() && !droppedTagTokens(html, raw)) return html;
  return '<pre class="plain-text">' + escapeHtml(raw) + '</pre>';
}

// True when the rendered output lost a tag-like token the sender typed. Tags the
// sanitiser allows are ignored: <b>bold</b> is supposed to render as bold.
function droppedTagTokens(html, raw) {
  const probe = document.createElement('div');
  probe.innerHTML = html;
  const visible = (probe.textContent || '').replace(/\s+/g, ' ');

  TAG_TOKEN.lastIndex = 0;
  let match;
  while ((match = TAG_TOKEN.exec(raw))) {
    if (ALLOWED_TAGS.has(match[1].toUpperCase())) continue;
    if (visible.indexOf(match[0]) === -1) return true;
  }
  return false;
}

/* ---------- views ---------- */

const VIEWS = ['create-view', 'open-view', 'unlock-view', 'read-view', 'error-view'];

function showView(id) {
  VIEWS.forEach(function (v) {
    const node = el(v);
    if (node) node.classList.toggle('hidden', v !== id);
  });
  const focusTarget = el(id) && el(id).querySelector('h2, button, input');
  if (focusTarget && focusTarget.focus) {
    try { focusTarget.focus({ preventScroll: true }); } catch (e) {}
  }
}

function showError(code) {
  const msg = el('error-message');
  if (msg) msg.textContent = friendly(code);
  showView('error-view');
}

/* ---------- theme ---------- */

function applyTheme(mode) {
  // Always set the attribute explicitly: removing it for light would let the
  // prefers-color-scheme dark block win on dark-system devices.
  document.documentElement.setAttribute('data-theme', mode === 'dark' ? 'dark' : 'light');
}

function toggleTheme() {
  const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
  const next = isDark ? 'light' : 'dark';
  applyTheme(next);
  try { localStorage.setItem('theme', next); } catch (e) {}
}

/* ---------- create ---------- */

function updateLengthHint() {
  const ta = el('clip-text');
  const hint = el('length-hint');
  if (!ta || !hint) return;
  const n = ta.value.length;
  if (!n) { hint.textContent = ''; hint.className = 'length-hint'; return; }
  const over = ciphertextLength(ta.value) > MAX_CIPHERTEXT;
  hint.textContent = n.toLocaleString() + ' characters' +
    (over
      ? ' \u00b7 over the 50 KB limit \u2014 shorten it to send'
      : ' \u00b7 links stay short now, the text lives on the server as ciphertext');
  hint.className = 'length-hint' + (over ? ' is-over' : '');
}

// Live feedback on the password field. The server can never check this, so the
// only chance to warn someone is here, before the clip is created.
function updatePasswordHint() {
  const input = el('password-input');
  const hint = el('password-hint');
  if (!input || !hint) return;
  const pw = input.value;
  if (!pw) { hint.textContent = ''; hint.className = 'field-help field-help-flush'; return; }

  const problem = passwordProblem(pw);
  const bits = passwordBits(pw);
  const grade = bits >= 80 ? 'strong' : bits >= 60 ? 'reasonable' : 'weak';
  hint.textContent = pw.length + ' characters \u00b7 about ' + bits + ' bits of entropy \u00b7 ' + grade +
    (problem ? ' \u2014 ' + problem : '');
  hint.className = 'field-help field-help-flush password-hint is-' + (problem ? 'bad' : grade);
}

function setCreating(on) {
  state.busy = on;
  const btn = el('generate-btn');
  if (!btn) return;
  btn.disabled = on;
  setBtnLabel(btn, on ? 'Encrypting and uploading\u2026' : 'Create secure link');
}

async function generateLink() {
  if (state.busy) return;
  const text = el('clip-text').value;
  const password = el('password-input').value;
  const expiryMinutes = parseInt(el('expiry-select').value, 10);
  const views = parseInt(el('views-select').value, 10);

  if (!text.trim()) { toast('Type something to share first', 'bad'); return; }
  if (ciphertextLength(text) > MAX_CIPHERTEXT) {
    toast('That clip is over the 50 KB limit \u2014 shorten it, or split it in two.', 'bad');
    if (el('clip-text')) el('clip-text').focus();
    return;
  }
  if (!subtle) { showError('webcrypto_missing'); return; }

  if (password) {
    const problem = passwordProblem(password);
    if (problem) {
      toast(problem, 'bad');
      if (el('password-input')) el('password-input').focus();
      return;
    }
    if (typeof argon2 === 'undefined') { showError('kdf_unavailable'); return; }
  }

  setCreating(true);
  try {
    const expiresAt = expiryMinutes > 0 ? new Date(Date.now() + expiryMinutes * 60000).toISOString() : null;

    // The clip id is chosen here rather than by the server, because it is part of
    // the additional authenticated data and must exist before the ciphertext
    // does. Every clip gets a PIN: with no password the PIN is also the
    // credential, so the content key is wrapped under it; with a password the
    // PIN only locates the clip and the password-derived key unwraps the key.
    let created = null;
    let pin = null;
    let cipher = null;
    let clipId = null;
    for (let idTry = 0; idTry < 2 && !created; idTry++) {
      clipId = crypto.randomUUID();
      cipher = await encryptPayload({ v: 3, t: text }, password, clipId);
      for (let attempt = 0; attempt < 3 && !created; attempt++) {
        pin = randomPin();
        let wrapped = null;
        if (cipher.rawKey) wrapped = await wrapKeyForPin(cipher.rawKey, pin, aadBytes('pin', clipId));
        try {
          created = await rpc('create_clip', {
            p_id: clipId,
            p_ciphertext: cipher.ciphertext,
            p_iv: cipher.iv,
            p_salt: cipher.salt,
            p_mode: cipher.mode,
            p_kdf: cipher.kdf,
            p_key_wrapped: cipher.key_wrapped,
            p_key_salt: cipher.key_salt,
            p_expires_at: expiresAt,
            p_max_views: views > 0 ? views : null,
            p_pin: pin,
            p_pin_wrapped: wrapped ? wrapped.wrapped : null,
            p_pin_salt: wrapped ? wrapped.salt : null
          });
        } catch (err) {
          if (err instanceof ApiError && err.code === 'pin_taken' && attempt < 2) continue;
          // An id collision is astronomically unlikely; start over rather than fail.
          if (err instanceof ApiError && /duplicate key/i.test(err.code) && idTry < 1) break;
          throw err;
        }
      }
    }
    if (!created) throw new ApiError('invalid_payload');

    const base = window.location.href.split('?')[0].split('#')[0];
    const clipUrl = base + '?c=' + created.id + (cipher.rawKey ? '#k=' + toB64u(cipher.rawKey) : '');

    el('share-link').innerText = clipUrl;

    el('pin-value').textContent = pin;
    const pinNote = el('pin-note');
    if (pinNote) {
      pinNote.textContent = cipher.rawKey
        ? 'Read this out over a call, or send it by another channel. Anyone with the PIN can open this clip without the link, and it dies when the clip does.'
        : 'This PIN finds the clip. Your password is still required to read it, so the PIN alone reveals nothing.';
    }
    el('pin-block').classList.remove('hidden');
    el('result-area').classList.remove('hidden');
    el('result-meta').textContent = describePolicy(views, expiryMinutes);
    renderQr(clipUrl);
    saveToHistory(created.id, clipUrl, text.length);
    toast('Link created');
    // Only once the panel is visible and populated, so the scroll has a real target.
    revealResult();
  } catch (err) {
    toast(err instanceof ApiError ? friendly(err.code) : 'Could not create the link.', 'bad');
  } finally {
    setCreating(false);
  }
}

// The form is tall on a phone, so a newly created link can land below the fold.
// Bring the result into view, clear of the sticky header, and move focus there so a
// screen reader announces it as well.
function revealResult() {
  const area = el('result-area');
  if (!area) return;
  try { area.scrollIntoView({ behavior: 'smooth', block: 'start' }); } catch (e) { area.scrollIntoView(); }
  area.setAttribute('tabindex', '-1');
  try { area.focus({ preventScroll: true }); } catch (e) {}
}

function describePolicy(views, expiryMinutes) {
  const viewText = views === 1 ? 'deleted after the first open' : (views > 0 ? 'deleted after ' + views + ' opens' : 'no view limit');
  // Non-breaking spaces keep "1 d" together when the meta line wraps on a phone.
  const expiryText = expiryMinutes > 0 ? 'expires in ' + (expiryMinutes < 60 ? expiryMinutes + '\u00a0min' : expiryMinutes < 1440 ? Math.round(expiryMinutes / 60) + '\u00a0h' : Math.round(expiryMinutes / 1440) + '\u00a0d') : 'never expires';
  return viewText + ' \u00b7 ' + expiryText + ' \u00b7 enforced by the server';
}

function renderQr(url) {
  const host = el('qrcode');
  const err = el('qr-error');
  host.innerHTML = '';
  err.classList.add('hidden');
  if (typeof QRCode === 'undefined') {
    err.textContent = 'The QR library could not be loaded. Use Copy Link instead.';
    err.classList.remove('hidden');
    return;
  }
  if (url.length > QR_SAFE_LIMIT) {
    err.textContent = 'This link is too long for a QR code. Use Copy Link instead.';
    err.classList.remove('hidden');
    return;
  }
  try {
    new QRCode(host, { text: url, width: 148, height: 148, correctLevel: QRCode.CorrectLevel.L });
  } catch (e) {
    err.textContent = 'This link is too long for a QR code. Use Copy Link instead.';
    err.classList.remove('hidden');
  }
}

/* ---------- open / read ---------- */

async function openClip() {
  if (state.busy) return;
  const btn = el('open-btn');
  btn.disabled = true;
  setBtnLabel(btn, 'Fetching\u2026');
  try {
    const data = await rpc('read_clip', { p_id: state.clipId });
    state.cipher = {
      ciphertext: data.ciphertext,
      iv: data.iv,
      salt: data.salt,
      mode: data.mode,
      kdf: data.kdf,
      key_wrapped: data.key_wrapped,
      key_salt: data.key_salt
    };
    state.viewsLeft = data.views_left;
    state.expiresAt = data.expires_at;

    if (data.mode === 'p') {
      el('unlock-note').textContent = data.views_left === 0
        ? 'This clip has now been fetched. Enter the password to read it.'
        : 'This clip can be opened ' + data.views_left + ' more time(s) after this one.';
      showView('unlock-view');
      el('unlock-password').focus();
      return;
    }

    const key = readKeyFromFragment();
    if (!key) { showError('missing_key'); return; }
    const payload = await decryptPayload(state.cipher, key, 'key', state.clipId);
    renderClip(payload, data);
  } catch (err) {
    showError(err instanceof ApiError ? err.code : 'decrypt_failed');
  } finally {
    btn.disabled = false;
    setBtnLabel(btn, 'Open clip');
  }
}

function readKeyFromFragment() {
  const hash = window.location.hash || '';
  const m = hash.match(/[#&]k=([A-Za-z0-9_-]+)/);
  if (!m) return null;
  try {
    const raw = fromB64u(m[1]);
    return raw.length === 32 ? raw : null;
  } catch (e) {
    return null;
  }
}

async function attemptUnlock() {
  if (state.busy) return;
  const password = el('unlock-password').value;
  const errBox = el('unlock-error');
  errBox.classList.add('hidden');
  if (!password) { errBox.textContent = 'Enter the password first.'; errBox.classList.remove('hidden'); return; }

  const btn = el('unlock-btn');
  btn.disabled = true;
  setBtnLabel(btn, 'Unlocking\u2026');
  try {
    const payload = await decryptPayload(state.cipher, password, 'password', state.clipId);
    renderClip(payload, { views_left: state.viewsLeft, expires_at: state.expiresAt || null });
  } catch (e) {
    errBox.textContent = 'Wrong password. The clip is still in this tab \u2014 try again.';
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    setBtnLabel(btn, 'Unlock');
  }
}

function renderClip(payload, meta) {
  el('content-display').innerHTML = renderClipMarkdown(payload.t);
  state.rawText = payload.t || '';

  const bits = [];
  if (meta && meta.expires_at) bits.push('expires ' + new Date(meta.expires_at).toLocaleString());
  if (meta && meta.views_left !== null && meta.views_left !== undefined) {
    bits.push(meta.views_left === 0 ? 'this was the last allowed open' : meta.views_left + ' more open(s) allowed');
  }
  el('read-meta').textContent = bits.join(' \u00b7 ');

  // Remove the key from the address bar so this device does not keep it.
  try { history.replaceState({}, document.title, window.location.pathname); } catch (e) {}

  showView('read-view');
}

/* ---------- redeem by PIN ---------- */

async function redeemPin() {
  if (state.busy) return;
  const input = el('pin-input');
  const pin = input.value.trim();
  const errBox = el('pin-error');
  errBox.classList.add('hidden');
  errBox.textContent = '';

  if (!/^[0-9]{4,5}$/.test(pin)) {
    errBox.textContent = 'Enter the 5-digit PIN.';
    errBox.classList.remove('hidden');
    return;
  }

  const btn = el('pin-btn');
  btn.disabled = true;
  setBtnLabel(btn, 'Checking\u2026');
  try {
    const res = await rpc('redeem_pin', { p_pin: pin });

    if (!res || !res.ok) {
      errBox.textContent = FRIENDLY[res && res.error ? res.error : 'invalid_pin'];
      errBox.classList.remove('hidden');
      return;
    }

    // A password clip is only located by its PIN. Keep the ciphertext in memory
    // and ask for the password, which is what actually unlocks it.
    if (res.mode === 'p') {
      state.clipId = res.id;
      state.cipher = {
        ciphertext: res.ciphertext,
        iv: res.iv,
        salt: res.salt,
        mode: 'p',
        kdf: res.kdf,
        key_wrapped: res.key_wrapped,
        key_salt: res.key_salt
      };
      state.viewsLeft = res.views_left;
      state.expiresAt = res.expires_at;
      el('unlock-note').textContent = 'The PIN found your clip. It also has a password \u2014 enter it to read the contents.';
      showView('unlock-view');
      el('unlock-password').focus();
      return;
    }

    // No password: the server verified the PIN and handed back the wrapped key,
    // which is unwrapped here, in the browser, using the PIN the user typed.
    state.clipId = res.id;
    const modern = !res.kdf || res.kdf.alg !== 'pbkdf2-sha256';
    const rawKey = await unwrapKeyFromPin(
      res.pin_wrapped,
      res.pin_salt,
      pin,
      modern ? aadBytes('pin', res.id) : null
    );
    const payload = await decryptPayload(
      { ciphertext: res.ciphertext, iv: res.iv, salt: null, mode: 'k', kdf: res.kdf },
      rawKey,
      'key',
      res.id
    );
    input.value = '';
    renderClip(payload, res);
  } catch (err) {
    if (err instanceof ApiError) {
      errBox.textContent = friendly(err.code);
    } else {
      errBox.textContent = 'That PIN opened a clip, but its contents could not be decrypted.';
    }
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    setBtnLabel(btn, 'Open');
  }
}

/* ---------- history ---------- */

function readHistory() {
  try { return JSON.parse(localStorage.getItem('clipHistory') || '[]'); } catch (e) { return []; }
}

function saveToHistory(id, url, len) {
  try {
    const hist = readHistory();
    hist.unshift({ id: id, url: url, len: len, date: new Date().toLocaleString() });
    localStorage.setItem('clipHistory', JSON.stringify(hist.slice(0, 10)));
  } catch (e) {}
}

function toggleHistory() {
  const panel = el('history-panel');
  const overlay = el('history-overlay');
  const open = panel.classList.toggle('open');
  overlay.style.display = open ? 'block' : 'none';
  el('history-toggle-btn').setAttribute('aria-expanded', open ? 'true' : 'false');
  if (open) renderHistory();
}

function renderHistory() {
  const list = el('history-list');
  const hist = readHistory();
  list.innerHTML = '';

  if (!hist.length) {
    const p = document.createElement('p');
    p.className = 'empty-note';
    p.textContent = 'No clips yet.';
    list.appendChild(p);
    return;
  }

  hist.forEach(function (item) {
    const row = document.createElement('div');
    row.className = 'history-item';

    const label = document.createElement('div');
    label.className = 'history-label';
    label.textContent = 'Clip \u00b7 ' + (item.len || 0) + ' chars';

    const date = document.createElement('div');
    date.className = 'history-date';
    date.textContent = item.date || '';

    const actions = document.createElement('div');
    actions.className = 'history-actions';

    const openBtn = document.createElement('button');
    openBtn.type = 'button';
    openBtn.className = 'mini';
    openBtn.textContent = 'Open';
    openBtn.addEventListener('click', function () { window.location.href = item.url; });

    actions.appendChild(openBtn);

    row.appendChild(label);
    row.appendChild(date);
    row.appendChild(actions);
    list.appendChild(row);
  });
}

function clearHistory() {
  try { localStorage.removeItem('clipHistory'); } catch (e) {}
  renderHistory();
  toast('Recents cleared');
}

/* ---------- misc ---------- */

async function copyText(text, okMessage) {
  if (!text) { toast('Nothing to copy yet', 'bad'); return; }
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      toast(okMessage || 'Copied');
      return;
    }
  } catch (e) {}
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '-1000px';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
  ta.remove();
  toast(ok ? (okMessage || 'Copied') : 'Copy failed \u2014 select and copy manually', ok ? '' : 'bad');
}

/* ---------- freshness ---------- */

// A phone browser caches static files and has no hard refresh, so a deploy could
// sit unseen. The service worker fetches every same-origin file with
// cache: 'no-store'; register it once and the next load is always the latest
// build. When a new worker takes over an already-open page, reload once so the
// reader is not left on the previous build.
if ('serviceWorker' in navigator) {
  const hadController = !!navigator.serviceWorker.controller;

  navigator.serviceWorker.addEventListener('controllerchange', function () {
    if (!hadController || window.__ssReloading) return;
    window.__ssReloading = true;
    window.location.reload();
  });

  window.addEventListener('load', function () {
    navigator.serviceWorker.register('sw.js', { updateViaCache: 'none' })
      .then(function (reg) { return reg.update(); })
      .catch(function () { /* registration is an enhancement, never a requirement */ });
  });
}

/* ---------- boot ---------- */

function bindUI() {
  const on = function (id, ev, fn) {
    const node = el(id);
    if (node) node.addEventListener(ev, fn);
  };

  // The mobile menu is a CSS checkbox, so following a link inside it would leave the
  // panel open over the page it just jumped to.
  document.querySelectorAll('.site-nav a').forEach(function (link) {
    link.addEventListener('click', function () {
      const toggle = el('nav-toggle');
      if (toggle) toggle.checked = false;
    });
  });

  on('theme-toggle-btn', 'click', toggleTheme);
  on('history-toggle-btn', 'click', toggleHistory);
  on('history-overlay', 'click', toggleHistory);
  on('clear-history-btn', 'click', clearHistory);
  on('generate-btn', 'click', generateLink);
  on('clip-text', 'input', updateLengthHint);
  on('password-input', 'input', updatePasswordHint);
  on('open-btn', 'click', openClip);
  on('unlock-btn', 'click', attemptUnlock);
  on('unlock-password', 'keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); attemptUnlock(); }
  });
  on('copy-link-btn', 'click', function () { copyText(el('share-link').innerText, 'Link copied'); });
  on('copy-pin-btn', 'click', function () { copyText(el('pin-value').textContent.trim(), 'PIN copied'); });
  on('close-history-btn', 'click', function () {
    if (el('history-panel').classList.contains('open')) toggleHistory();
  });
  on('clip-text', 'keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); generateLink(); }
  });

  // Show/hide toggles for the create and unlock password fields.
  document.querySelectorAll('[data-toggle-password]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const input = el(btn.getAttribute('data-target'));
      if (!input) return;
      const showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      btn.classList.toggle('is-visible', !showing);
      btn.setAttribute('aria-pressed', String(!showing));
      btn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
      input.focus();
    });
  });
  on('copy-content-btn', 'click', function () { copyText(state.rawText, 'Content copied'); });
  on('new-clip-btn', 'click', function () { window.location.href = window.location.pathname; });
  on('new-clip-btn-2', 'click', function () { window.location.href = window.location.pathname; });
  on('pin-btn', 'click', redeemPin);
  on('pin-input', 'keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); redeemPin(); }
  });
  on('pin-input', 'input', function () {
    el('pin-input').value = el('pin-input').value.replace(/[^0-9]/g, '').slice(0, 5);
  });

  updateLengthHint();
  updatePasswordHint();
}

// The nav's active state follows the fragment: the "Create" link was hard-coded as
// active, so jumping to a section left the highlight on the wrong item.
const NAV_SECTIONS = ['#pin-redeem', '#how-it-works', '#security'];

function markNav() {
  const hash = window.location.hash || '';
  const links = document.querySelectorAll('.site-nav a');
  Array.prototype.forEach.call(links, function (link) {
    const href = link.getAttribute('href') || '';
    const cut = href.indexOf('#');
    const target = cut === -1 ? '' : href.slice(cut);
    const active = target ? target === hash : NAV_SECTIONS.indexOf(hash) === -1;
    link.classList.toggle('on', active);
    if (active) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  });
}

function route() {
  const params = new URLSearchParams(window.location.search);
  const clip = params.get('c');

  if (clip) {
    // The id is client-generated and part of the authenticated data, so a link
    // that is not a plain UUID is not a link this page can decrypt.
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(clip)) {
      showError('clip_not_found');
      return;
    }
    state.clipId = clip;
    el('open-target').textContent = clip;
    showView('open-view');
    return;
  }

  showView('create-view');
}

document.addEventListener('DOMContentLoaded', function () {
  // Restore the saved theme, falling back to the system preference. Setting
  // the attribute explicitly also makes the toggle direction predictable.
  let savedTheme = null;
  try { savedTheme = localStorage.getItem('theme'); } catch (e) {}
  if (savedTheme !== 'dark' && savedTheme !== 'light') {
    savedTheme = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  applyTheme(savedTheme);

  bindUI();
  route();
  markNav();
  window.addEventListener('hashchange', markNav);
});
