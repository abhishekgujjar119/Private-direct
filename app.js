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
  lastSignalSeq = data.signalSeq || 0; // ignore stale call signals from before join
  // Keep name+code only for this tab session so refresh works;
  // closing the tab forgets the code.
  sessionStorage.setItem('pm-name', name);
  sessionStorage.setItem('pm-code', code);
  $('loginView').hidden = true;
  $('appView').hidden = false;
  $('myNameLabel').textContent = name.toLowerCase().replace(/\s+/g, '_');
  if (window.innerWidth < 768) document.body.classList.remove('show-chat');
  await poll();
  if (!pollTimer) {
    pollTimer = setInterval(poll, 1000);
    setInterval(renderMeta, 1000); // countdown ticking
    setInterval(pollSignals, 300); // call signaling (invite/SDP/ICE)
  }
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
