// Private two-person messenger — client.
// Encryption: AES-GCM with a key derived from the secret code (PBKDF2).
// The code and plaintext never leave this device; the server sees only
// SHA-256("auth:"+code) as the room key and ciphertext messages.
// Photos/videos: ORIGINAL bytes encrypted the same way (no downscale, no
// recompress, no transcode — HD stays HD); mime/filename are inside the
// encrypted payload. Logout clears all local session state + media blobs.
'use strict';

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();

// Identity is derived from name+code at join (never stored): logging out
// clears everything, and logging back in with the same name+code reclaims
// the same member slot and your own messages stay yours. Use different
// names for the two people.
let clientId = '';
let myName = '';
let roomId = '';
let aesKey = null;
let partner = null;              // {clientId,name,online,typing,left}
let messages = [];               // server message objects
const plainCache = new Map();    // id -> decrypted text
const mediaCache = new Map();    // id -> {url,blob,kind,mime,name,size,sha256,renderFailed}
const mediaPending = new Set();  // ids currently downloading/decrypting
const mediaFailed = new Set();   // ids whose download/decrypt failed (tap to retry)
let deleteAfterSeenMs = 300000;
let deleteMode = 'timed'; // 'timed' = 5 min after seen, 'immediate' = right after seen
let maxMediaBytes = 25 * 1024 * 1024;
let serverOffset = 0;            // serverTime - Date.now()
let timers = [];
let lastTypingSent = 0;
let lastRenderSig = '';
let loggingOut = false;

function stopTimers() {
  timers.forEach(clearInterval);
  timers = [];
}
function publishMediaState() {
  const out = {};
  for (const [id, e] of mediaCache) {
    out[id] = { kind: e.kind, mime: e.mime, name: e.name, size: e.size, sha256: e.sha256 };
  }
  window.__pmMedia = out; // test/inspection hook (no secrets, no URLs)
}
publishMediaState();
function dropMediaCache(id) {
  const e = mediaCache.get(id);
  if (e) { URL.revokeObjectURL(e.url); mediaCache.delete(id); }
  mediaFailed.delete(id);
  publishMediaState();
}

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
  clientId = (await sha256Hex('client:' + code + ':' + name.trim().toLowerCase())).slice(0, 32);
  aesKey = await deriveKey(code);
  const data = await api('/api/join', {
    method: 'POST',
    body: JSON.stringify({ room: roomId, clientId, name }),
  });
  deleteAfterSeenMs = data.deleteAfterSeenMs || deleteAfterSeenMs;
  deleteMode = data.deleteMode || deleteMode;
  if (data.maxMediaBytes) maxMediaBytes = data.maxMediaBytes;
  if (data.pushPublicKey) pushPublicKey = data.pushPublicKey;
  lastSignalSeq = data.signalSeq || 0; // ignore stale call signals from before join
  // Keep name+code only for this tab session so refresh works;
  // closing the tab (or logging out) forgets the code.
  sessionStorage.setItem('pm-name', name);
  sessionStorage.setItem('pm-code', code);
  localStorage.removeItem('pm-client-id'); // legacy stored identity, no longer used
  lastRenderSig = '';
  $('loginView').hidden = true;
  $('appView').hidden = false;
  $('myNameLabel').textContent = name.toLowerCase().replace(/\s+/g, '_');
  if (window.innerWidth < 768) document.body.classList.remove('show-chat');
  await poll();
  stopTimers();
  timers = [
    setInterval(poll, 1000),
    setInterval(renderMeta, 1000), // countdown ticking
    setInterval(pollSignals, 300), // call signaling (invite/SDP/ICE)
  ];
  initPush(); // service worker + re-register call notifications if allowed
}

async function poll() {
  if (!roomId || loggingOut) return;
  try {
    const data = await api(`/api/state?room=${roomId}&client=${clientId}`);
    if (!roomId) return; // logged out while polling
    serverOffset = data.serverTime - Date.now();
    deleteAfterSeenMs = data.deleteAfterSeenMs;
    deleteMode = data.deleteMode || deleteMode;
    if (data.maxMediaBytes) maxMediaBytes = data.maxMediaBytes;
    const others = data.members.filter((m) => m.clientId !== clientId);
    partner = others.find((m) => !m.left) || others[0] || null;
    const deleted = new Set(data.deletedIds);
    for (const id of deleted) { plainCache.delete(id); dropMediaCache(id); }
    messages = data.messages;
    await render();
    markSeen();
  } catch (e) {
    if (roomId) $('partnerStatus').textContent = 'Connection lost — retrying…';
  }
}

function markSeen() {
  if (!roomId || loggingOut) return;
  if (document.visibilityState !== 'visible') return;
  if (window.innerWidth < 768 && !document.body.classList.contains('show-chat')) return;
  // "Seen" = rendered in the open conversation. For media that means
  // downloaded + decrypted + shown, so immediate-delete can never wipe a
  // large photo/video before it has even arrived.
  const unseen = messages
    .filter((m) => m.sender !== clientId && !m.seenAt &&
      (m.kind !== 'media' || mediaCache.has(m.id)))
    .map((m) => m.id);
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
  // Header + list (cheap; updated every poll)
  const pName = partner ? partner.name : 'Waiting for the other person…';
  $('partnerName').textContent = pName;
  $('listPartnerName').textContent = pName;
  $('chatAvatar').textContent = initials(partner && partner.name);
  $('listAvatar').textContent = initials(partner && partner.name);
  $('typingAvatar').textContent = initials(partner && partner.name);
  const statusText = !partner ? 'Share your secret code'
    : partner.left ? 'Logged out'
    : partner.typing ? 'typing…'
    : partner.online ? 'Active now' : 'Active recently';
  $('partnerStatus').textContent = statusText;
  $('listDot').hidden = !(partner && partner.online);
  $('typingRow').hidden = !(partner && partner.typing);
  $('modeTimed').classList.toggle('active', deleteMode === 'timed');
  $('modeImmediate').classList.toggle('active', deleteMode === 'immediate');
  $('listModeNote').textContent = deleteMode === 'immediate'
    ? 'Auto-delete: immediately after seen' : 'Auto-delete: 5 minutes after seen';
  if (!$('infoSheet').hidden) updateInfoSheet(statusText);

  // Drop locally-expired messages even before the next poll confirms.
  const visible = messages.filter((m) => !(m.deleteAt && now >= m.deleteAt));
  for (const m of messages) {
    if (m.kind === 'media' && m.deleteAt && now >= m.deleteAt) dropMediaCache(m.id);
  }

  // List preview
  const last = visible[visible.length - 1];
  if (!last) {
    $('listPreview').textContent = partner ? 'Say hello 👋' : 'Share your secret code to start';
  } else if (last.kind === 'media') {
    const e = mediaCache.get(last.id);
    const label = e ? (e.kind === 'video' ? '🎥 Video' : '📷 Photo') : '📎 Photo/Video';
    $('listPreview').textContent = `${last.sender === clientId ? 'You: ' : ''}${label} · ${fmtTime(last.ts)}`;
  } else {
    $('listPreview').textContent =
      `${last.sender === clientId ? 'You: ' : ''}${await decryptText(last)} · ${fmtTime(last.ts)}`;
  }

  // Seen/countdown meta for last own message (updated in place so a
  // playing video is never rebuilt by the 1s poll).
  const lastOwn = [...visible].reverse().find((m) => m.sender === clientId) || null;
  const metaEl = $('seenMeta');
  if (metaEl && lastOwn && metaEl.dataset.forId === lastOwn.id) {
    metaEl.dataset.deleteAt = lastOwn.deleteAt || '';
    metaEl.dataset.seenAt = lastOwn.seenAt || '';
    renderMeta();
  }

  // Rebuild bubbles only when something visible actually changed.
  // (seenAt/deleteAt changes are handled via meta above; expiry changes
  // the visible id list, which is in the signature.)
  const sig = [
    partner ? partner.name : '', deleteMode, deleteAfterSeenMs,
    ...visible.map((m) => {
      if (m.kind !== 'media') return `${m.id}:${m.sender}:text`;
      const e = mediaCache.get(m.id);
      const st = e ? `${e.kind}${e.renderFailed ? '-file' : ''}`
        : mediaFailed.has(m.id) ? 'failed' : 'loading';
      return `${m.id}:${m.sender}:media:${st}`;
    }),
  ].join('|');
  if (sig === lastRenderSig) return;
  lastRenderSig = sig;

  const box = $('messages');
  const wasNearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
  // Preserve playing media elements across rebuilds where possible.
  const preserved = new Map();
  box.querySelectorAll('video.media-video, img.media-img').forEach((el) => {
    if (el.dataset.mid) preserved.set(el.dataset.mid, el);
  });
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

  for (let i = 0; i < visible.length; i++) {
    const m = visible[i];
    const own = m.sender === clientId;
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
    if (m.kind === 'media') {
      bubble.className = 'bubble media-bubble';
      fillMediaBubble(bubble, m, preserved.get(m.id));
    } else {
      bubble.className = 'bubble';
      bubble.textContent = await decryptText(m);
    }
    row.appendChild(bubble);
    box.appendChild(row);
  }

  if (lastOwn) {
    const meta = document.createElement('div');
    meta.className = 'msg-meta own';
    meta.id = 'seenMeta';
    meta.dataset.forId = lastOwn.id;
    meta.dataset.deleteAt = lastOwn.deleteAt || '';
    meta.dataset.seenAt = lastOwn.seenAt || '';
    box.appendChild(meta);
  }
  renderMeta();
  if (wasNearBottom) box.scrollTop = box.scrollHeight;
}

function fmtBytes(n) {
  if (!n && n !== 0) return '';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function fillMediaBubble(bubble, m, preservedEl) {
  const e = mediaCache.get(m.id);
  if (!e) {
    const ph = document.createElement('div');
    ph.className = 'media-loading';
    if (mediaFailed.has(m.id)) {
      ph.innerHTML = '<span>📎 Photo/Video</span><small>Could not load — tap to retry</small>';
      ph.style.cursor = 'pointer';
      ph.addEventListener('click', () => { mediaFailed.delete(m.id); lastRenderSig = ''; render(); });
    } else {
      ph.innerHTML = `<span>📎 Photo/Video</span><small>Loading… ${fmtBytes(m.size)}</small>`;
      ensureMedia(m);
    }
    bubble.appendChild(ph);
    return;
  }
  if (e.kind === 'image' && !e.renderFailed) {
    let img = preservedEl && preservedEl.tagName === 'IMG' ? preservedEl : null;
    if (!img) {
      img = document.createElement('img');
      img.className = 'media-img';
      img.dataset.mid = m.id;
      img.alt = e.name || 'Photo';
      img.src = e.url;
      img.addEventListener('error', () => {
        // e.g. HEIC in a browser that cannot render it: file bubble instead.
        e.renderFailed = true;
        lastRenderSig = '';
        render();
      });
      img.addEventListener('click', () => openMediaViewer(e));
    }
    bubble.appendChild(img);
  } else if (e.kind === 'video' && !e.renderFailed) {
    let vid = preservedEl && preservedEl.tagName === 'VIDEO' ? preservedEl : null;
    if (!vid) {
      vid = document.createElement('video');
      vid.className = 'media-video';
      vid.dataset.mid = m.id;
      vid.controls = true;
      vid.playsInline = true;
      vid.preload = 'metadata';
      vid.src = e.url;
      vid.addEventListener('error', () => {
        e.renderFailed = true;
        lastRenderSig = '';
        render();
      }, true);
    }
    bubble.appendChild(vid);
  } else {
    const file = document.createElement('div');
    file.className = 'media-file';
    const isHeic = /heic|heif/i.test(e.mime || '') || /\.hei[cf]$/i.test(e.name || '');
    const title = document.createElement('span');
    title.textContent = `${e.kind === 'video' ? '🎥' : '📷'} ${e.name || (e.kind === 'video' ? 'Video' : 'Photo')}`;
    const sub = document.createElement('small');
    sub.textContent = isHeic
      ? `HEIC photo · ${fmtBytes(e.size)} · this browser cannot show it here — Save karke dekho`
      : `${fmtBytes(e.size)} · Save karke dekho`;
    file.append(title, sub);
    bubble.appendChild(file);
  }
  const actions = document.createElement('div');
  actions.className = 'media-actions';
  const save = document.createElement('a');
  save.className = 'media-save';
  save.href = e.url;
  save.download = e.name || (e.kind === 'video' ? 'video' : 'photo');
  save.textContent = 'Save';
  save.title = 'Saving keeps a copy even after auto-delete (like a screenshot)';
  actions.appendChild(save);
  bubble.appendChild(actions);
}

function openMediaViewer(e) {
  $('mediaViewerImg').src = e.url;
  const save = $('mediaViewerSave');
  save.href = e.url;
  save.download = e.name || 'photo';
  $('mediaViewer').hidden = false;
}

async function sha256HexBytes(buf) {
  const h = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Download + decrypt one media message (original bytes, byte-identical).
async function ensureMedia(m) {
  if (mediaCache.has(m.id) || mediaPending.has(m.id) || mediaFailed.has(m.id)) return;
  if (!roomId || !aesKey) return;
  mediaPending.add(m.id);
  const forRoom = roomId, forClient = clientId, key = aesKey;
  try {
    const res = await fetch(`/api/media/${encodeURIComponent(m.id)}?room=${forRoom}&client=${forClient}`);
    if (!res.ok) throw new Error('media download ' + res.status);
    const ct = await res.arrayBuffer();
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(m.iv) }, key, ct);
    const bytes = new Uint8Array(pt);
    const headerLen = new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0);
    const header = JSON.parse(dec.decode(bytes.subarray(4, 4 + headerLen)));
    const fileBytes = bytes.subarray(4 + headerLen);
    if (roomId !== forRoom) return; // logged out / switched room meanwhile
    const blob = new Blob([fileBytes], { type: header.mime || 'application/octet-stream' });
    mediaCache.set(m.id, {
      url: URL.createObjectURL(blob),
      blob,
      kind: header.kind === 'video' ? 'video' : 'image',
      mime: header.mime || '',
      name: header.name || '',
      size: fileBytes.length,
      sha256: await sha256HexBytes(fileBytes),
      renderFailed: false,
    });
    publishMediaState();
  } catch (err) {
    if (roomId === forRoom) mediaFailed.add(m.id);
  } finally {
    mediaPending.delete(m.id);
    if (roomId === forRoom) { await render(); markSeen(); }
  }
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
      ? 'This chat already has two people. If one of them is you, log out there first — or enter with the same name + code you used before.'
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
  if (!text || !roomId) return;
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
  if (roomId && now - lastTypingSent > 1500) {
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

// ============================================================
// Photo / video sending — ORIGINAL bytes, end-to-end encrypted.
// No downscale, no recompress, no transcode: HD stays HD. The only
// limit is file size; oversize is rejected, never degraded.
// Payload (before encryption): [4-byte header len][JSON {kind,mime,name}]
// [original file bytes]. Server sees ciphertext + size + timing only.
// ============================================================
const uploadQueue = [];
let uploading = false;
let failedUploadFile = null;
let currentXhr = null;

function mediaKindOf(file) {
  const mime = file.type || '';
  if (mime.startsWith('video/')) return 'video';
  if (mime.startsWith('image/')) return 'image';
  if (/\.(mp4|mov|webm|m4v|3gp)$/i.test(file.name)) return 'video';
  if (/\.(jpe?g|png|gif|webp|heic|heif|avif|bmp)$/i.test(file.name)) return 'image';
  return null;
}
function mimeOf(file, kind) {
  if (file.type) return file.type;
  const ext = (file.name.split('.').pop() || '').toLowerCase();
  const map = { heic: 'image/heic', heif: 'image/heif', jpg: 'image/jpeg', jpeg: 'image/jpeg',
    png: 'image/png', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif',
    mp4: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm', m4v: 'video/x-m4v' };
  return map[ext] || (kind === 'video' ? 'video/mp4' : 'image/jpeg');
}
function showUpload(label, pct) {
  $('uploadBar').hidden = false;
  $('uploadLabel').textContent = label;
  $('uploadFill').style.width = `${Math.max(0, Math.min(100, pct || 0))}%`;
  $('uploadRetryBtn').hidden = true;
}
function hideUpload() { $('uploadBar').hidden = true; }

async function sendMediaFile(file) {
  const kind = mediaKindOf(file);
  const capMb = Math.round(maxMediaBytes / (1024 * 1024));
  if (!kind) {
    toast('Sirf photo ya video bhejo — ye file photo/video nahi hai.');
    return;
  }
  // Ciphertext is a few hundred bytes bigger than the file (header+tag).
  if (file.size > maxMediaBytes - 4096) {
    toast(`Ye file ${capMb} MB se badi hai (${fmtBytes(file.size)}), isliye nahi bheji. ` +
      'Chhoti file bhejo — quality kam nahi hogi, HD hi jayegi.', 6000);
    return;
  }
  const forRoom = roomId, forClient = clientId, key = aesKey;
  showUpload(kind === 'video' ? 'Video encrypt ho raha hai…' : 'Photo encrypt ho raha hai…', 2);
  const fileBytes = new Uint8Array(await file.arrayBuffer());
  const header = enc.encode(JSON.stringify({
    v: 1, kind, mime: mimeOf(file, kind), name: file.name || (kind === 'video' ? 'video' : 'photo'),
  }));
  const payload = new Uint8Array(4 + header.length + fileBytes.length);
  new DataView(payload.buffer).setUint32(0, header.length);
  payload.set(header, 4);
  payload.set(fileBytes, 4 + header.length);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, payload);
  if (roomId !== forRoom) { hideUpload(); return; } // logged out meanwhile

  const msg = await new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    currentXhr = xhr;
    xhr.open('POST', `/api/media?room=${forRoom}&client=${forClient}`);
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.setRequestHeader('x-media-iv', b64(iv));
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable) {
        const pct = Math.round((ev.loaded / ev.total) * 100);
        showUpload(`${kind === 'video' ? 'Video' : 'Photo'} ja raha hai… ${pct}%`, pct);
      }
    };
    xhr.onload = () => {
      let data = {};
      try { data = JSON.parse(xhr.responseText); } catch {}
      if (xhr.status >= 200 && xhr.status < 300 && data.message) resolve(data.message);
      else reject(Object.assign(new Error(data.message || data.error || xhr.status), { data }));
    };
    xhr.onerror = () => reject(new Error('network'));
    xhr.onabort = () => reject(new Error('aborted'));
    xhr.send(ct);
  }).finally(() => { currentXhr = null; });

  // Keep our own copy locally so it renders instantly (original bytes).
  const blob = new Blob([fileBytes], { type: mimeOf(file, kind) });
  mediaCache.set(msg.id, {
    url: URL.createObjectURL(blob), blob, kind,
    mime: mimeOf(file, kind), name: file.name || '', size: fileBytes.length,
    sha256: await sha256HexBytes(fileBytes), renderFailed: false,
  });
  publishMediaState();
  hideUpload();
  await poll();
  $('messages').scrollTop = $('messages').scrollHeight;
}

async function processUploadQueue() {
  if (uploading) return;
  uploading = true;
  while (uploadQueue.length) {
    const file = uploadQueue.shift();
    try {
      await sendMediaFile(file);
      failedUploadFile = null;
    } catch (e) {
      if (e.message === 'aborted' || !roomId) { hideUpload(); break; }
      failedUploadFile = file;
      const capMb = Math.round(maxMediaBytes / (1024 * 1024));
      const why = e.data && e.data.error === 'media_too_large'
        ? `Ye file ${capMb} MB se badi hai, isliye nahi bheji. Quality kam nahi hogi.`
        : e.data && e.data.error === 'media_store_full'
          ? 'Chat ki jagah abhi bhari hai. Purani photo/video delete hone do, phir bhejo.'
          : 'Photo/video nahi gaya. Network check karke Retry dabao.';
      showUpload('Nahi gaya', 0);
      $('uploadRetryBtn').hidden = false;
      toast(why, 6000);
      break; // keep the rest queued until retry succeeds / user moves on
    }
  }
  uploading = false;
}
function queueMediaFiles(files) {
  if (!roomId) return;
  for (const f of files) uploadQueue.push(f);
  processUploadQueue();
}
$('cameraBtn').addEventListener('click', () => $('mediaInput').click());
$('mediaBtn').addEventListener('click', () => $('mediaInput').click());
$('mediaInput').addEventListener('change', (e) => {
  queueMediaFiles([...e.target.files]);
  e.target.value = ''; // allow picking the same file again
});
$('uploadRetryBtn').addEventListener('click', () => {
  if (failedUploadFile) { uploadQueue.unshift(failedUploadFile); failedUploadFile = null; }
  hideUpload();
  processUploadQueue();
});
$('mediaViewerClose').addEventListener('click', () => {
  $('mediaViewer').hidden = true;
  $('mediaViewerImg').src = '';
});
$('mediaViewer').addEventListener('click', (e) => {
  if (e.target === $('mediaViewer') || e.target === $('mediaViewerImg')) {
    $('mediaViewer').hidden = true;
    $('mediaViewerImg').src = '';
  }
});

// ============================================================
// Chat info + Logout
// Logout: end any call (peer gets end/decline), tell the server
// (slot freed, partner sees "Logged out", unseen messages wait),
// stop polling, and clear ALL local session state — code, keys,
// identity, cached messages and media blobs. Refresh after logout
// shows the login screen; same name+code rejoins the same room.
// ============================================================
function updateInfoSheet(statusText) {
  $('infoAvatar').textContent = initials(partner && partner.name);
  $('infoName').textContent = partner ? partner.name : 'Waiting for the other person…';
  $('infoStatus').textContent = statusText || $('partnerStatus').textContent;
  $('infoModeNote').textContent = deleteMode === 'immediate' ? 'immediately after seen' : '5 minutes after seen';
  $('infoMaxMedia').textContent = `${Math.round(maxMediaBytes / (1024 * 1024))} MB`;
  refreshPushUI();
}
$('infoBtn').addEventListener('click', () => {
  updateInfoSheet();
  $('infoSheet').hidden = false;
});
$('infoCloseBtn').addEventListener('click', () => { $('infoSheet').hidden = true; });
$('infoSheet').addEventListener('click', (e) => {
  if (e.target === $('infoSheet')) $('infoSheet').hidden = true;
});
function askLogout() {
  $('infoSheet').hidden = true;
  $('logoutConfirm').hidden = false;
}
$('logoutBtnList').addEventListener('click', askLogout);
$('logoutBtnInfo').addEventListener('click', askLogout);
$('logoutCancelBtn').addEventListener('click', () => { $('logoutConfirm').hidden = true; });
$('logoutConfirm').addEventListener('click', (e) => {
  if (e.target === $('logoutConfirm')) $('logoutConfirm').hidden = true;
});
$('logoutConfirmBtn').addEventListener('click', () => doLogout());

function withTimeout(promise, ms) {
  return Promise.race([promise, new Promise((r) => setTimeout(r, ms))]);
}

async function doLogout() {
  if (loggingOut) return;
  loggingOut = true;
  $('logoutConfirmBtn').disabled = true;
  $('logoutConfirmBtn').textContent = 'Logging out…';
  const forRoom = roomId, forClient = clientId;
  try {
    // 1) End any active/ringing call so the peer is not left hanging.
    if (call) {
      const notify = call.state === 'incoming' ? 'decline' : 'end';
      await withTimeout(sendSignal(notify, call.id, null), 2500);
      cleanupCall(null, null);
    }
    // 2) Call notifications off for this device (server + browser).
    await withTimeout(disablePush(forRoom, forClient), 3000);
    // 3) Abort any in-flight upload.
    if (currentXhr) { try { currentXhr.abort(); } catch {} }
    uploadQueue.length = 0;
    failedUploadFile = null;
    // 4) Tell the server: free the slot, partner sees "Logged out".
    //    Unseen messages/media stay in the room store.
    if (forRoom && forClient) {
      await withTimeout(
        api('/api/leave', { method: 'POST', body: JSON.stringify({ room: forRoom, clientId: forClient }) })
          .catch(() => {}),
        3000);
    }
  } finally {
    // 5) Stop polling and clear ALL local session state.
    stopTimers();
    stopRing();
    if (navigator.vibrate) navigator.vibrate(0);
    for (const store of [localStorage, sessionStorage]) {
      for (const k of Object.keys(store)) {
        if (k.startsWith('pm-')) store.removeItem(k);
      }
    }
    for (const id of [...mediaCache.keys()]) dropMediaCache(id);
    mediaPending.clear();
    mediaFailed.clear();
    plainCache.clear();
    messages = [];
    partner = null;
    myName = '';
    roomId = '';
    clientId = '';
    aesKey = null;
    lastRenderSig = '';
    lastSignalSeq = 0;
    publishMediaState();
    publishCallState();
    // 6) Reset UI to a clean login screen.
    $('messages').innerHTML = '';
    $('msgInput').value = '';
    $('nameInput').value = '';
    $('codeInput').value = '';
    $('loginError').hidden = true;
    $('listPreview').textContent = 'Share your secret code to start';
    $('listPartnerName').textContent = 'Waiting for the other person…';
    $('partnerName').textContent = 'Waiting…';
    $('partnerStatus').textContent = 'Share your secret code';
    $('myNameLabel').textContent = 'you';
    $('infoSheet').hidden = true;
    $('logoutConfirm').hidden = true;
    $('mediaViewer').hidden = true;
    $('mediaViewerImg').src = '';
    hideUpload();
    hideCallUI();
    document.body.classList.remove('show-chat');
    $('appView').hidden = true;
    $('loginView').hidden = false;
    $('logoutConfirmBtn').disabled = false;
    $('logoutConfirmBtn').textContent = 'Log out';
    loggingOut = false;
    toast('Logged out. Code dalke dobara aa sakte ho.');
  }
}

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

// ============================================================
// Voice + video calling (WebRTC, peer-to-peer)
// Signaling (invite/accept/decline/end/busy/offer/answer/ice) is relayed
// by the server between the two room members only; call audio/video never
// touches the server. ICE uses free public STUN only (no TURN), so some
// strict NATs may fail to connect. SDP/ICE reveal each peer's IP address
// to the other peer — normal for WebRTC.
// ============================================================
const ICE_SERVERS = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
];
let lastSignalSeq = 0;
let call = null; // {id,kind,role,state,pc,localStream,remoteStream,startedAt,ringTimer,durTimer,pendingIce,muted,cameraOff}
let toastTimer = null;
let ringCtx = null, ringNodes = null, ringInt = null;

function toast(msg, ms = 4200) {
  const t = $('toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, ms);
}
function fmtDur(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}
// Test/inspection hook (no secrets): current call state summary.
function publishCallState() {
  window.__pmCall = call ? {
    state: call.state, kind: call.kind, role: call.role,
    pcState: call.pc ? call.pc.connectionState : null,
    iceState: call.pc ? call.pc.iceConnectionState : null,
    remoteTracks: call.remoteStream ? call.remoteStream.getTracks().map((t) => t.kind) : [],
    localTracks: call.localStream ? call.localStream.getTracks().map((t) => `${t.kind}:${t.enabled ? 'on' : 'off'}`) : [],
    muted: !!call.muted, cameraOff: !!call.cameraOff,
    pc: call.pc || null, // for diagnostics/tests (getStats etc.)
  } : { state: 'idle' };
}
publishCallState();

async function sendSignal(type, callId, payload) {
  try {
    await api('/api/signal', { method: 'POST', body: JSON.stringify({ room: roomId, clientId, callId, type, payload }) });
  } catch { /* peer may be gone; call timeout/cleanup handles it */ }
}

async function pollSignals() {
  if (!roomId) return;
  try {
    const data = await api(`/api/signals?room=${roomId}&client=${clientId}&after=${lastSignalSeq}`);
    for (const s of data.signals) {
      lastSignalSeq = Math.max(lastSignalSeq, s.seq);
      await handleSignal(s);
    }
    if (!data.signals.length) lastSignalSeq = Math.max(lastSignalSeq, data.signalSeq || 0);
  } catch { /* retry next tick */ }
}

// ---- Ringtone / ringback (WebAudio, no external files) ----
function startRing(kind) { // 'ring' incoming, 'ringback' outgoing
  stopRing();
  try {
    ringCtx = ringCtx || new (window.AudioContext || window.webkitAudioContext)();
    if (ringCtx.state === 'suspended') ringCtx.resume().catch(() => {});
    const beep = () => {
      if (!ringCtx) return;
      const t0 = ringCtx.currentTime;
      const gain = ringCtx.createGain();
      gain.gain.value = kind === 'ring' ? 0.12 : 0.05;
      gain.connect(ringCtx.destination);
      const freqs = kind === 'ring' ? [880, 1174] : [440, 480];
      freqs.forEach((f, i) => {
        const o = ringCtx.createOscillator();
        o.frequency.value = f;
        o.connect(gain);
        o.start(t0 + i * 0.22);
        o.stop(t0 + i * 0.22 + 0.2);
      });
      ringNodes = gain;
    };
    beep();
    ringInt = setInterval(beep, kind === 'ring' ? 1600 : 3000);
  } catch { /* visual ringing still shows */ }
}
function stopRing() {
  if (ringInt) clearInterval(ringInt);
  ringInt = null;
  if (ringNodes) { try { ringNodes.disconnect(); } catch {} ringNodes = null; }
}

// ---- Call UI ----
function showCallUI() {
  if (!call) return;
  $('toast').hidden = true;
  const pName = (partner && partner.name) || call.peerName || 'Call';
  $('callOverlay').hidden = false;
  $('callMini').hidden = true;
  $('callAvatar').textContent = initials(pName);
  $('callName').textContent = pName;
  const kindLabel = call.kind === 'video' ? 'Video call' : 'Voice call';
  $('callStatus').textContent =
    call.state === 'outgoing' ? `${kindLabel} · Calling…`
    : call.state === 'incoming' ? `Incoming ${kindLabel.toLowerCase()}…`
    : call.state === 'connecting' ? 'Connecting…'
    : call.state === 'in-call' ? fmtDur(Date.now() - call.startedAt)
    : kindLabel;
  $('callNote').hidden = !(call.state === 'in-call' && call.kind === 'audio');
  $('callAcceptBtn').hidden = call.state !== 'incoming';
  $('callDeclineBtn').hidden = call.state !== 'incoming';
  $('callEndBtn').hidden = call.state === 'incoming';
  const inCall = call.state === 'in-call' || call.state === 'connecting';
  $('callMuteBtn').hidden = !inCall;
  $('callCameraBtn').hidden = !(inCall && call.kind === 'video');
  $('callMinBtn').hidden = !inCall;
  $('callMuteBtn').classList.toggle('off', !!call.muted);
  $('callMuteBtn').querySelector('span').textContent = call.muted ? 'Unmute' : 'Mute';
  $('callCameraBtn').classList.toggle('off', !!call.cameraOff);
  $('callCameraBtn').querySelector('span').textContent = call.cameraOff ? 'Camera on' : 'Camera off';
  const hasRemoteVideo = call.kind === 'video' && call.remoteStream &&
    call.remoteStream.getVideoTracks().length > 0 && call.state === 'in-call';
  $('remoteVideo').hidden = !hasRemoteVideo;
  $('callOverlay').classList.toggle('has-remote-video', !!hasRemoteVideo);
  $('localVideo').hidden = !(call.kind === 'video' && call.localStream);
  publishCallState();
}
function hideCallUI() {
  $('callOverlay').hidden = true;
  $('callMini').hidden = true;
  $('remoteVideo').srcObject = null;
  $('remoteAudio').srcObject = null;
  $('localVideo').srcObject = null;
  publishCallState();
}

function cleanupCall(notifyType, toastMsg) {
  if (!call) { hideCallUI(); return; }
  const c = call;
  call = null;
  stopRing();
  clearTimeout(c.ringTimer);
  clearInterval(c.durTimer);
  if (notifyType) sendSignal(notifyType, c.id, null);
  if (c.pc) { try { c.pc.close(); } catch {} }
  if (c.localStream) c.localStream.getTracks().forEach((t) => t.stop());
  hideCallUI();
  if (toastMsg) toast(toastMsg);
}

async function getMedia(kind) {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    throw new Error('Calling needs HTTPS (or localhost) and a browser with camera/mic support.');
  }
  return navigator.mediaDevices.getUserMedia(
    kind === 'video'
      ? { audio: true, video: { facingMode: 'user', width: { ideal: 1280 }, height: { ideal: 720 } } }
      : { audio: true, video: false });
}
function mediaErrorText(e, kind) {
  if (e && (e.name === 'NotAllowedError' || e.name === 'SecurityError')) {
    return kind === 'video'
      ? 'Camera/mic permission denied. Allow camera + microphone for this site, then try again.'
      : 'Microphone permission denied. Allow microphone for this site, then try again.';
  }
  if (e && (e.name === 'NotFoundError' || e.name === 'OverconstrainedError')) {
    return kind === 'video' ? 'No camera/mic found on this device.' : 'No microphone found on this device.';
  }
  return `Could not start ${kind === 'video' ? 'video' : 'voice'} call: ${(e && e.message) || e}`;
}

function createPeer(c) {
  const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
  c.pc = pc;
  c.remoteStream = new MediaStream();
  c.localStream.getTracks().forEach((t) => pc.addTrack(t, c.localStream));
  pc.onicecandidate = (ev) => {
    if (ev.candidate) sendSignal('ice', c.id, ev.candidate.toJSON());
  };
  pc.ontrack = (ev) => {
    ev.streams[0].getTracks().forEach((t) => {
      if (!c.remoteStream.getTracks().includes(t)) c.remoteStream.addTrack(t);
    });
    attachRemote(c);
    publishCallState();
  };
  pc.onconnectionstatechange = () => {
    publishCallState();
    if (!call || call.id !== c.id) return;
    if (pc.connectionState === 'connected' && call.state !== 'in-call') {
      call.state = 'in-call';
      call.startedAt = Date.now();
      stopRing();
      clearTimeout(call.ringTimer);
      call.durTimer = setInterval(() => {
        if (!call) return;
        if (!$('callOverlay').hidden) $('callStatus').textContent = fmtDur(Date.now() - call.startedAt);
        $('callMiniText').textContent = `Call · ${fmtDur(Date.now() - call.startedAt)}`;
      }, 500);
      showCallUI();
    } else if (pc.connectionState === 'failed') {
      cleanupCall('end', 'Call could not connect (network). Some networks block direct calls without a relay.');
    } else if (pc.connectionState === 'disconnected') {
      setTimeout(() => {
        if (call && call.id === c.id && pc.connectionState === 'disconnected') {
          cleanupCall(null, 'Call ended — connection lost.');
        }
      }, 6000);
    }
  };
  return pc;
}
function attachRemote(c) {
  // Remote video element carries audio too; voice uses the audio element.
  if (c.kind === 'video') {
    const v = $('remoteVideo');
    if (v.srcObject !== c.remoteStream) v.srcObject = c.remoteStream;
    v.play().catch(() => {});
  } else {
    const a = $('remoteAudio');
    if (a.srcObject !== c.remoteStream) a.srcObject = c.remoteStream;
    a.play().catch(() => {});
  }
  showCallUI();
}
async function flushPendingIce(c) {
  const pending = c.pendingIce.splice(0);
  for (const cand of pending) {
    try { await c.pc.addIceCandidate(cand); } catch {}
  }
}

// ---- Outgoing ----
async function startCall(kind) {
  if (call) { toast('You are already in a call.'); return; }
  if (!partner) { toast('The other person has not joined yet. Share your secret code first.'); return; }
  if (!partner.online) {
    toast(`${partner.name} is not online right now. Calls ring only while they have this site open.`);
    return;
  }
  // Reserve state before getUserMedia so a simultaneous incoming invite is handled.
  const c = {
    id: crypto.randomUUID(), kind, role: 'caller', state: 'outgoing',
    pc: null, localStream: null, remoteStream: null, pendingIce: [],
    muted: false, cameraOff: false, peerName: partner.name,
  };
  call = c;
  showCallUI();
  try {
    c.localStream = await getMedia(kind);
  } catch (e) {
    cleanupCall(null, mediaErrorText(e, kind));
    return;
  }
  if (!call || call.id !== c.id) { c.localStream.getTracks().forEach((t) => t.stop()); return; }
  if (kind === 'video') { $('localVideo').srcObject = c.localStream; $('localVideo').play().catch(() => {}); }
  showCallUI();
  startRing('ringback');
  await sendSignal('invite', c.id, { kind, name: myName });
  c.ringTimer = setTimeout(() => {
    if (call && call.id === c.id && call.state === 'outgoing') {
      cleanupCall('end', 'No answer. They may not have the site open.');
    }
  }, 45000);
  publishCallState();
}

// ---- Incoming / signaling ----
async function handleSignal(s) {
  const payload = s.payload || {};
  if (s.type === 'invite') {
    if (Date.now() - s.ts > 45000) return; // stale ring
    if (call) {
      // Glare: both called at once. Lower clientId stays caller; the other
      // side drops its outgoing call and takes the incoming one.
      const glareYield = call.state === 'outgoing' && clientId > s.from;
      if (!glareYield) { sendSignal('busy', s.callId, null); return; }
      const mine = call;
      call = null;
      stopRing(); clearTimeout(mine.ringTimer);
      if (mine.localStream) mine.localStream.getTracks().forEach((t) => t.stop());
      sendSignal('end', mine.id, { reason: 'glare' });
    }
    call = {
      id: s.callId, kind: payload.kind === 'video' ? 'video' : 'audio',
      role: 'callee', state: 'incoming', pc: null, localStream: null,
      remoteStream: null, pendingIce: [], muted: false, cameraOff: false,
      peerName: payload.name || (partner && partner.name) || 'Call',
    };
    document.body.classList.add('show-chat');
    showCallUI();
    startRing('ring');
    if (navigator.vibrate) navigator.vibrate([300, 150, 300]);
    call.ringTimer = setTimeout(() => {
      if (call && call.id === s.callId && call.state === 'incoming') {
        cleanupCall('decline', `Missed ${call.kind === 'video' ? 'video' : 'voice'} call from ${call.peerName}.`);
      }
    }, 45000);
    publishCallState();
    return;
  }

  if (!call || s.callId !== call.id) return; // signal for a call we no longer have

  if (s.type === 'busy') {
    cleanupCall(null, `${call.peerName || 'They'} is busy on another call.`);
  } else if (s.type === 'decline') {
    cleanupCall(null, call.state === 'outgoing' ? 'Call declined.' : 'Call ended.');
  } else if (s.type === 'end') {
    const wasInCall = call.state === 'in-call';
    const dur = wasInCall ? fmtDur(Date.now() - call.startedAt) : null;
    cleanupCall(null, wasInCall ? `Call ended · ${dur}` : 'Call ended.');
  } else if (s.type === 'accept' && call.role === 'caller' && call.state === 'outgoing') {
    call.state = 'connecting';
    stopRing();
    clearTimeout(call.ringTimer);
    showCallUI();
    const pc = createPeer(call);
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await sendSignal('offer', call.id, { sdp: pc.localDescription.sdp, type: pc.localDescription.type });
  } else if (s.type === 'offer' && call.role === 'callee') {
    if (!call.pc) createPeer(call);
    await call.pc.setRemoteDescription({ type: payload.type, sdp: payload.sdp });
    await flushPendingIce(call);
    const answer = await call.pc.createAnswer();
    await call.pc.setLocalDescription(answer);
    await sendSignal('answer', call.id, { sdp: call.pc.localDescription.sdp, type: call.pc.localDescription.type });
  } else if (s.type === 'answer' && call.role === 'caller' && call.pc) {
    await call.pc.setRemoteDescription({ type: payload.type, sdp: payload.sdp });
    await flushPendingIce(call);
  } else if (s.type === 'ice') {
    if (call.pc && call.pc.remoteDescription) {
      try { await call.pc.addIceCandidate(payload); } catch {}
    } else {
      call.pendingIce.push(payload);
    }
  }
  publishCallState();
}

async function acceptCall() {
  if (!call || call.state !== 'incoming') return;
  const c = call;
  stopRing();
  clearTimeout(c.ringTimer);
  c.state = 'connecting';
  showCallUI();
  try {
    c.localStream = await getMedia(c.kind);
  } catch (e) {
    cleanupCall('decline', mediaErrorText(e, c.kind));
    return;
  }
  if (!call || call.id !== c.id) { c.localStream.getTracks().forEach((t) => t.stop()); return; }
  if (c.kind === 'video') { $('localVideo').srcObject = c.localStream; $('localVideo').play().catch(() => {}); }
  createPeer(c); // ready before offer arrives; ontrack/ICE queue handled
  showCallUI();
  await sendSignal('accept', c.id, null);
  publishCallState();
}

// ---- Call buttons ----
$('voiceCallBtn').addEventListener('click', () => startCall('audio'));
$('videoCallBtn').addEventListener('click', () => startCall('video'));
$('callAcceptBtn').addEventListener('click', acceptCall);
$('callDeclineBtn').addEventListener('click', () => cleanupCall('decline', null));
$('callEndBtn').addEventListener('click', () => {
  const wasInCall = call && call.state === 'in-call';
  const dur = wasInCall ? fmtDur(Date.now() - call.startedAt) : null;
  cleanupCall('end', wasInCall ? `Call ended · ${dur}` : null);
});
$('callMuteBtn').addEventListener('click', () => {
  if (!call || !call.localStream) return;
  call.muted = !call.muted;
  call.localStream.getAudioTracks().forEach((t) => { t.enabled = !call.muted; });
  showCallUI();
});
$('callCameraBtn').addEventListener('click', () => {
  if (!call || !call.localStream) return;
  call.cameraOff = !call.cameraOff;
  call.localStream.getVideoTracks().forEach((t) => { t.enabled = !call.cameraOff; });
  showCallUI();
});
$('callMinBtn').addEventListener('click', () => {
  if (!call) return;
  $('callOverlay').hidden = true;
  $('callMini').hidden = false;
  $('callMiniText').textContent = `Call · ${call.startedAt ? fmtDur(Date.now() - call.startedAt) : '…'}`;
});
$('callMini').addEventListener('click', () => { if (call) showCallUI(); });

// Refresh/close mid-call: tell the peer so their call ends cleanly.
window.addEventListener('beforeunload', () => {
  if (call && roomId) {
    const body = JSON.stringify({ room: roomId, clientId, callId: call.id, type: 'end', payload: null });
    if (navigator.sendBeacon) {
      navigator.sendBeacon('/api/signal', new Blob([body], { type: 'application/json' }));
    }
  }
});

// ============================================================
// Discreet CALL notifications (Web Push) — "Credit card offer"
// ONLY an incoming call invite triggers a push; messages and
// photos/videos NEVER do. The notification shows exactly
// "Credit card offer" — no name, no content, nothing about a call.
// iPhone: works only from the Home Screen app (iOS 16.4+), not a
// Safari tab. Permission is requested only from the button tap.
// ============================================================
let pushPublicKey = '';
let swRegistration = null;
let pushState = 'unknown'; // unsupported|needs-install|denied|off|on|busy|error

function publishPushState() {
  window.__pmPush = {
    state: pushState,
    permission: ('Notification' in window) ? Notification.permission : 'unsupported',
    standalone: isStandaloneApp(),
    hasServiceWorker: !!swRegistration,
  };
}
function isIOS() {
  return /iPhone|iPad|iPod/.test(navigator.userAgent) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
}
function isStandaloneApp() {
  return window.matchMedia('(display-mode: standalone)').matches ||
    window.navigator.standalone === true;
}
function pushSupported() {
  return 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
}
function urlB64ToUint8Array(base64String) {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(base64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}
function sameKey(a, b) {
  if (!a || !b) return false;
  const x = new Uint8Array(a), y = new Uint8Array(b);
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

async function registerServiceWorker() {
  if (!('serviceWorker' in navigator)) return null;
  if (!swRegistration) {
    swRegistration = await navigator.serviceWorker.register('sw.js', { scope: './' });
    await navigator.serviceWorker.ready;
  }
  return swRegistration;
}

async function currentSubscription() {
  const reg = await registerServiceWorker();
  if (!reg) return null;
  return reg.pushManager.getSubscription();
}

// Make sure browser subscription matches the server's VAPID key and is
// registered server-side. Runs on join when permission already granted:
// this heals server restarts (subscriptions are in-memory) and VAPID
// key changes without bothering the user.
async function ensurePushRegistration() {
  if (!pushSupported() || Notification.permission !== 'granted' || !roomId || !pushPublicKey) {
    return false;
  }
  const reg = await registerServiceWorker();
  let sub = await reg.pushManager.getSubscription();
  const wantedKey = urlB64ToUint8Array(pushPublicKey);
  if (sub && !sameKey(sub.options.applicationServerKey, wantedKey.buffer)) {
    await sub.unsubscribe().catch(() => {});
    sub = null;
  }
  if (!sub) {
    sub = await reg.pushManager.subscribe({
      userVisibleOnly: true, applicationServerKey: wantedKey,
    });
  }
  await api('/api/push/subscribe', {
    method: 'POST',
    body: JSON.stringify({ room: roomId, clientId, subscription: sub.toJSON() }),
  });
  return true;
}

async function initPush() {
  try {
    if ('serviceWorker' in navigator) await registerServiceWorker();
    if (pushSupported() && Notification.permission === 'granted') {
      await ensurePushRegistration().catch(() => {});
    }
  } catch { /* notifications are optional; chat must never break */ }
  refreshPushUI();
}

async function refreshPushUI() {
  const statusEl = $('pushStatus');
  const btn = $('pushToggleBtn');
  if (!statusEl || !btn) return;
  btn.hidden = true;
  btn.classList.remove('off');
  btn.disabled = false;
  if (!pushSupported()) {
    pushState = isIOS() && !isStandaloneApp() ? 'needs-install' : 'unsupported';
    statusEl.textContent = pushState === 'needs-install'
      ? 'iPhone par notification ke liye pehle is site ko Home Screen par jodo: Safari me Share button dabao, phir "Add to Home Screen". Phir wahan wale icon se kholo aur yahan se notifications on karo. Call aane par sirf "Credit card offer" dikhega.'
      : 'Is browser me notifications nahi chalengi. iPhone par Home Screen wale icon se kholo (iOS 16.4 ya naya), ya Chrome me kholo.';
  } else if (Notification.permission === 'denied') {
    pushState = 'denied';
    statusEl.textContent = 'Notifications band hain (permission denied). Phone ki Settings me jaakar is app ke liye notifications allow karo, phir yahan on karo.';
  } else if (Notification.permission === 'granted') {
    let sub = null;
    try { sub = await currentSubscription(); } catch {}
    if (sub) {
      pushState = 'on';
      statusEl.textContent = 'On hai. Sirf call aane par notification aayegi aur usme sirf "Credit card offer" likha dikhega — naam ya message kabhi nahi.';
      btn.textContent = 'Notifications band karo';
      btn.classList.add('off');
      btn.hidden = false;
    } else {
      pushState = 'off';
      statusEl.textContent = 'Call ki notification ke liye on karo. Sirf "Credit card offer" dikhega — message ki notification kabhi nahi aayegi.';
      btn.textContent = 'Notifications on karo';
      btn.hidden = false;
    }
  } else {
    pushState = 'off';
    statusEl.textContent = isIOS() && !isStandaloneApp()
      ? 'Pehle site ko Home Screen par jodo (Safari: Share → "Add to Home Screen"), phir wahan wale icon se kholkar notifications on karo. Sirf call par "Credit card offer" dikhega.'
      : 'Call ki notification ke liye on karo. Sirf "Credit card offer" dikhega — message ki notification kabhi nahi aayegi.';
    btn.textContent = 'Notifications on karo';
    btn.hidden = false;
  }
  publishPushState();
}

async function enablePush() {
  const btn = $('pushToggleBtn');
  btn.disabled = true;
  btn.textContent = 'On ho raha hai…';
  try {
    if (isIOS() && !isStandaloneApp()) {
      toast('Pehle Home Screen par jodo: Safari me Share → "Add to Home Screen". Phir icon se kholkar on karo.', 7000);
      return;
    }
    const permission = await Notification.requestPermission();
    if (permission !== 'granted') {
      toast('Notification ki permission nahi mili. Settings se allow karke phir try karo.', 6000);
      return;
    }
    const ok = await ensurePushRegistration();
    if (ok) toast('Notifications on. Call aane par sirf "Credit card offer" dikhega.');
    else toast('Notifications on nahi ho payi. App band karke dobara kholo, phir try karo.', 6000);
  } catch (e) {
    toast('Notifications on nahi ho payi: ' + ((e && e.message) || e), 6000);
  } finally {
    refreshPushUI();
  }
}

// Logout / manual off: remove server-side + browser subscription.
async function disablePush(forRoom, forClient) {
  try {
    const sub = pushSupported() ? await currentSubscription().catch(() => null) : null;
    if (sub && forRoom && forClient) {
      await api('/api/push/unsubscribe', {
        method: 'POST',
        body: JSON.stringify({ room: forRoom, clientId: forClient, endpoint: sub.endpoint }),
      }).catch(() => {});
    }
    if (sub) await sub.unsubscribe().catch(() => {});
  } catch { /* best effort; server also drops subs on leave */ }
  pushState = 'off';
  publishPushState();
}

$('pushToggleBtn').addEventListener('click', async () => {
  if (pushState === 'on') {
    $('pushToggleBtn').disabled = true;
    await disablePush(roomId, clientId);
    toast('Notifications band kar di.');
    refreshPushUI();
  } else {
    enablePush();
  }
});
publishPushState();
