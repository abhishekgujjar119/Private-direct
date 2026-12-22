// Private two-person messenger — client.
// Encryption: AES-GCM with a key derived from the secret code (PBKDF2).
// The code and plaintext never leave this device; the server sees only
// SHA-256("auth:"+code) as the room key and ciphertext messages.
'use strict';

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();

let clientId = localStorage.getItem('pm-client-id');
if (!clientId) {
  clientId = crypto.randomUUID();
  localStorage.setItem('pm-client-id', clientId);
}

let myName = '';
let roomId = '';
let aesKey = null;
let partner = null;              // {clientId,name,online,typing}
let messages = [];               // server message objects
const plainCache = new Map();    // id -> decrypted text
let deleteAfterSeenMs = 300000;
let deleteMode = 'timed'; // 'timed' = 5 min after seen, 'immediate' = right after seen
let serverOffset = 0;            // serverTime - Date.now()
let pollTimer = null;
let lastTypingSent = 0;

const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function sha256Hex(text) {
  const h = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function deriveKey(code) {
  const base = await crypto.subtle.importKey('raw', enc.encode(code), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: enc.encode('private-messenger-v1'), iterations: 150000, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function encryptText(text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, enc.encode(text));
  return { iv: b64(iv), ct: b64(ct) };
}

async function decryptText(m) {
  if (plainCache.has(m.id)) return plainCache.get(m.id);
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(m.iv) }, aesKey, unb64(m.ct));
    const text = dec.decode(pt);
    plainCache.set(m.id, text);
    return text;
  } catch {
    return '🔒 (cannot decrypt — wrong code?)';
  }
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.message || data.error || res.status), { data });
  return data;
}

async function join(name, code) {
  myName = name;
  roomId = await sha256Hex('auth:' + code);
  aesKey = await deriveKey(code);
  const data = await api('/api/join', {
    method: 'POST',
    body: JSON.stringify({ room: roomId, clientId, name }),
  });
  deleteAfterSeenMs = data.deleteAfterSeenMs || deleteAfterSeenMs;
  deleteMode = data.deleteMode || deleteMode;
  // Keep name+code only for this tab session so refresh works;
  // closing the tab forgets the code.
  sessionStorage.setItem('pm-name', name);
  sessionStorage.setItem('pm-code', code);
  $('loginView').hidden = true;
  $('appView').hidden = false;
  $('myNameLabel').textContent = name.toLowerCase().replace(/\s+/g, '_');
  if (window.innerWidth < 768) document.body.classList.remove('show-chat');
  await poll();
  pollTimer = setInterval(poll, 1000);
  setInterval(renderMeta, 1000); // countdown ticking
}

async function poll() {
  try {
    const data = await api(`/api/state?room=${roomId}&client=${clientId}`);
    serverOffset = data.serverTime - Date.now();
    deleteAfterSeenMs = data.deleteAfterSeenMs;
    deleteMode = data.deleteMode || deleteMode;
    partner = data.members.find((m) => m.clientId !== clientId) || null;
    const deleted = new Set(data.deletedIds);
    for (const id of deleted) plainCache.delete(id);
    messages = data.messages;
    await render();
    markSeen();
  } catch (e) {
    $('partnerStatus').textContent = 'Connection lost — retrying…';
  }
}

function markSeen() {
  if (document.visibilityState !== 'visible') return;
  if (window.innerWidth < 768 && !document.body.classList.contains('show-chat')) return;
  const unseen = messages.filter((m) => m.sender !== clientId && !m.seenAt).map((m) => m.id);
  if (unseen.length) {
    api('/api/seen', { method: 'POST', body: JSON.stringify({ room: roomId, clientId, ids: unseen }) })
      .then(() => poll()).catch(() => {});
  }
}

function fmtTime(ts) {
  return new Date(ts).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
}
function fmtCountdown(ms) {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}
const initials = (name) => (name || '?').trim().charAt(0) || '?';

async function render() {
  const now = Date.now() + serverOffset;
  // Header + list
  const pName = partner ? partner.name : 'Waiting for the other person…';
  $('partnerName').textContent = pName;
  $('listPartnerName').textContent = pName;
  $('chatAvatar').textContent = initials(partner && partner.name);
  $('listAvatar').textContent = initials(partner && partner.name);
  $('typingAvatar').textContent = initials(partner && partner.name);
  $('partnerStatus').textContent = !partner ? 'Share your secret code'
    : partner.typing ? 'typing…'
    : partner.online ? 'Active now' : 'Active recently';
  $('listDot').hidden = !(partner && partner.online);
  $('typingRow').hidden = !(partner && partner.typing);
  $('modeTimed').classList.toggle('active', deleteMode === 'timed');
  $('modeImmediate').classList.toggle('active', deleteMode === 'immediate');
  $('listModeNote').textContent = deleteMode === 'immediate'
    ? 'Auto-delete: immediately after seen' : 'Auto-delete: 5 minutes after seen';

  // Drop locally-expired messages even before the next poll confirms.
  const visible = messages.filter((m) => !(m.deleteAt && now >= m.deleteAt));

  const box = $('messages');
  const wasNearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
  box.innerHTML = '';

  if (!visible.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.innerHTML = `<span class="avatar-ring"><span class="avatar">${initials(partner && partner.name)}</span></span>
      <b></b><br>${deleteMode === 'immediate'
        ? 'Messages delete immediately after they are seen.'
        : `Messages delete ${Math.round(deleteAfterSeenMs / 60000)} minutes after they are seen.`}`;
    empty.querySelector('b').textContent = partner ? partner.name : 'Your private chat';
    box.appendChild(empty);
  } else {
    const sep = document.createElement('div');
    sep.className = 'day-sep';
    sep.textContent = new Date(visible[0].ts).toLocaleDateString([], { weekday: 'short', hour: 'numeric', minute: '2-digit' });
    box.appendChild(sep);
  }

  let lastOwn = null;
  for (let i = 0; i < visible.length; i++) {
    const m = visible[i];
    const own = m.sender === clientId;
    if (own) lastOwn = m;
    const prev = visible[i - 1];
    const groupStart = !prev || prev.sender !== m.sender || m.ts - prev.ts > 5 * 60000;
    const row = document.createElement('div');
    row.className = `msg-row ${own ? 'own' : 'other'}${groupStart ? ' group-start' : ''}`;
    row.dataset.id = m.id;
    if (!own) {
      const av = document.createElement('span');
      av.className = 'avatar small-avatar';
      av.textContent = initials(partner && partner.name);
      av.style.visibility = (i === visible.length - 1 || visible[i + 1].sender !== m.sender) ? 'visible' : 'hidden';
      row.appendChild(av);
    }
    const bubble = document.createElement('div');
    bubble.className = 'bubble';
    bubble.textContent = await decryptText(m);
    row.appendChild(bubble);
    box.appendChild(row);
  }

  // Seen / countdown meta under the last own message
  if (lastOwn) {
    const meta = document.createElement('div');
    meta.className = 'msg-meta own';
    meta.id = 'seenMeta';
    meta.dataset.deleteAt = lastOwn.deleteAt || '';
    meta.dataset.seenAt = lastOwn.seenAt || '';
    box.appendChild(meta);
  }
  renderMeta();

  // List preview
  const last = visible[visible.length - 1];
  $('listPreview').textContent = last
    ? `${last.sender === clientId ? 'You: ' : ''}${await decryptText(last)} · ${fmtTime(last.ts)}`
    : (partner ? 'Say hello 👋' : 'Share your secret code to start');

  if (wasNearBottom) box.scrollTop = box.scrollHeight;
}

function renderMeta() {
  const meta = $('seenMeta');
  if (!meta) return;
  const now = Date.now() + serverOffset;
  const deleteAt = Number(meta.dataset.deleteAt);
  const seenAt = Number(meta.dataset.seenAt);
  if (seenAt && deleteAt) {
    meta.textContent = `Seen · deletes in ${fmtCountdown(deleteAt - now)}`;
  } else if (seenAt) {
    meta.textContent = 'Seen';
  } else {
    meta.textContent = 'Sent';
  }
}

// ---- Events ----
$('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const name = $('nameInput').value.trim();
  const code = $('codeInput').value;
  const err = $('loginError');
  err.hidden = true;
  $('joinBtn').disabled = true;
  $('joinBtn').textContent = 'Entering…';
  try {
    if (!window.crypto || !crypto.subtle) {
      throw new Error('Encryption needs a secure page (HTTPS or localhost). Open this site over HTTPS.');
    }
    await join(name, code);
  } catch (ex) {
    err.textContent = ex.data && ex.data.error === 'room_full'
      ? 'This chat already has two people. If this is your chat, open it on the device you used before, or restart the server to reset.'
      : `Could not enter: ${ex.message}`;
    err.hidden = false;
  } finally {
    $('joinBtn').disabled = false;
    $('joinBtn').textContent = 'Enter chat';
  }
});

$('composer').addEventListener('submit', async (e) => {
  e.preventDefault();
  const input = $('msgInput');
  const text = input.value.trim();
  if (!text) return;
  input.value = '';
  toggleSend();
  const { iv, ct } = await encryptText(text);
  await api('/api/messages', { method: 'POST', body: JSON.stringify({ room: roomId, clientId, iv, ct }) });
  await poll();
  $('messages').scrollTop = $('messages').scrollHeight;
});

function toggleSend() {
  const has = $('msgInput').value.trim().length > 0;
  $('sendBtn').hidden = !has;
  $('composerIcons').hidden = has;
}
$('msgInput').addEventListener('input', () => {
  toggleSend();
  const now = Date.now();
  if (now - lastTypingSent > 1500) {
    lastTypingSent = now;
    api('/api/typing', { method: 'POST', body: JSON.stringify({ room: roomId, clientId }) }).catch(() => {});
  }
});

async function setDeleteMode(mode) {
  deleteMode = mode;
  $('modeTimed').classList.toggle('active', mode === 'timed');
  $('modeImmediate').classList.toggle('active', mode === 'immediate');
  await api('/api/settings', { method: 'POST', body: JSON.stringify({ room: roomId, clientId, deleteMode: mode }) });
  await poll();
}
$('modeTimed').addEventListener('click', () => setDeleteMode('timed'));
$('modeImmediate').addEventListener('click', () => setDeleteMode('immediate'));

$('chatRow').addEventListener('click', () => {
  document.body.classList.add('show-chat');
  markSeen();
});
$('backBtn').addEventListener('click', () => document.body.classList.remove('show-chat'));
$('themeBtn').addEventListener('click', () => document.body.classList.toggle('light'));
document.addEventListener('visibilitychange', markSeen);

// Auto-rejoin on refresh (same tab session only)
(async () => {
  const name = sessionStorage.getItem('pm-name');
  const code = sessionStorage.getItem('pm-code');
  if (name && code) {
    $('nameInput').value = name;
    try { await join(name, code); } catch { /* stay on login */ }
  }
})();
