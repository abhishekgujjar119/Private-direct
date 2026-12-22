// Private two-person messenger — server (Node built-ins only, no dependencies).
//
// Privacy design:
//  - The secret code NEVER reaches this server. The browser sends only
//    SHA-256("auth:" + code) as the room key, and messages arrive already
//    encrypted (AES-GCM, key derived from the code in the browser).
//    This server stores ciphertext only; it cannot read messages.
//  - A room holds at most 2 members. A third distinct device is rejected.
//  - A message is deleted from the server store DELETE_AFTER_SEEN_MS
//    (default 5 minutes) after the other person has seen it.
//  - Voice/video calls are WebRTC peer-to-peer. This server only relays
//    short-lived signaling (invite/accept/decline/end/busy + SDP/ICE) between
//    the two room members; it never sees or stores call audio/video, and it
//    does not log signaling payloads. Signals expire after 60 seconds.
//    Note: SDP/ICE inherently reveal each peer's IP address to the other
//    peer — that is normal for WebRTC and cannot be hidden without a TURN
//    relay (none is configured; free public STUN only).
//  - Photos/videos are end-to-end encrypted exactly like text: the browser
//    encrypts the ORIGINAL file bytes (no downscale/recompress/transcode —
//    HD stays HD) with a fresh IV; mime/filename live inside the encrypted
//    payload. This server stores/serves ciphertext only and never logs
//    content. It can still see media size + timing (metadata).
//  - Logout: POST /api/leave marks the member logged out (partner sees them
//    offline) and frees the slot; unseen messages stay in the room store.
//  - Push notifications: ONLY for an incoming call invite, NEVER for a
//    message or photo/video. The payload is exactly the disguise text
//    "Credit card offer" — no sender name, no content, nothing that says
//    "call". Web Push (VAPID + RFC 8291 aes128gcm) is implemented with
//    Node built-ins only, still zero dependencies. The push service
//    (Apple/Google) sees metadata (endpoint, timing, size) and the
//    encrypted payload; it cannot read messages (there are none in it).
//  - Everything is in memory: restarting the server wipes all rooms/messages
//    AND push subscriptions (clients re-register on next app open).
'use strict';
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '8787', 10);
const DELETE_AFTER_SEEN_MS = parseInt(process.env.DELETE_AFTER_SEEN_MS || '300000', 10); // 5 min
const ALLOW_DEBUG = process.env.ALLOW_DEBUG === '1'; // test evidence only; keep OFF in real use
const IMMEDIATE_DELETE_MS = parseInt(process.env.IMMEDIATE_DELETE_MS || '3000', 10); // grace so receiver can read
// Serve client files from public/ if present, else from this folder
// (phone uploads to GitHub flatten folders, so files may sit beside server.js).
const PUBLIC_DIR = fs.existsSync(path.join(__dirname, 'public', 'index.html'))
  ? path.join(__dirname, 'public')
  : __dirname;
const MAX_MEMBERS = 2;
// Media caps (ciphertext bytes; ~same as original file size). Free-tier
// in-memory store: 25 MB/file keeps HD photos + short HD videos workable
// without risking OOM; room/global caps stop the store growing unbounded.
// Oversize is REJECTED, never silently recompressed.
const MB = 1024 * 1024;
const MAX_MEDIA_BYTES = Math.round(parseFloat(process.env.MAX_MEDIA_MB || '25') * MB);
const MAX_ROOM_MEDIA_BYTES = Math.round(parseFloat(process.env.MAX_ROOM_MEDIA_MB || '75') * MB);
const MAX_TOTAL_MEDIA_BYTES = Math.round(parseFloat(process.env.MAX_TOTAL_MEDIA_MB || '150') * MB);
const TOMBSTONE_KEEP_MS = 10 * 60 * 1000;
const SIGNAL_KEEP_MS = 60 * 1000; // call signaling relay only; then gone
const SIGNAL_TYPES = new Set(['invite', 'accept', 'decline', 'end', 'busy', 'offer', 'answer', 'ice']);

// ============================================================
// Web Push — discreet CALL notifications only.
// Payload text is exactly "Credit card offer" (Abhishek's choice):
// a third person seeing the lock screen suspects nothing. Messages
// and media NEVER trigger a push.
// ============================================================
const PUSH_TITLE = 'Credit card offer';
const PUSH_ONLINE_WINDOW_MS = parseInt(process.env.PUSH_ONLINE_WINDOW_MS || '4000', 10);
const MAX_PUSH_SUBS_PER_MEMBER = 5;

const b64url = (buf) => Buffer.from(buf).toString('base64')
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = (s) => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');

// VAPID keys: set VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY (base64url) in the
// host's environment for stable notifications. Without them a fresh pair
// is generated at every start; existing subscriptions then break until
// each phone next opens the app (the client detects the key change and
// re-subscribes automatically). The private key is never written to any
// file in this repo — env var or memory only.
function loadVapidKeys() {
  const pub = process.env.VAPID_PUBLIC_KEY;
  const priv = process.env.VAPID_PRIVATE_KEY;
  if (pub && priv) {
    const pubBuf = unb64url(pub);
    const privBuf = unb64url(priv);
    if (pubBuf.length === 65 && pubBuf[0] === 0x04 && privBuf.length === 32) {
      return { publicKey: pubBuf, privateKey: privBuf, fromEnv: true };
    }
    console.log('[push] VAPID env keys look invalid (need 65-byte public, 32-byte private, base64url); generating ephemeral keys instead.');
  }
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return { publicKey: ecdh.getPublicKey(), privateKey: ecdh.getPrivateKey(), fromEnv: false };
}
const VAPID = loadVapidKeys();
const VAPID_SUBJECT = process.env.VAPID_SUBJECT || 'mailto:direct@example.com';
if (!VAPID.fromEnv) {
  console.log('[push] No VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY env vars set — using ephemeral keys for this run.');
  console.log('[push] For stable notifications, set these two env vars on the host (Render: service -> Environment) to:');
  console.log(`[push]   VAPID_PUBLIC_KEY=${b64url(VAPID.publicKey)}`);
  console.log(`[push]   VAPID_PRIVATE_KEY=${b64url(VAPID.privateKey)}`);
  console.log('[push] Treat the private key like a password: env vars only, never commit it to GitHub.');
}

function vapidPrivateKeyObject() {
  return crypto.createPrivateKey({
    key: {
      kty: 'EC', crv: 'P-256',
      x: b64url(VAPID.publicKey.subarray(1, 33)),
      y: b64url(VAPID.publicKey.subarray(33, 65)),
      d: b64url(VAPID.privateKey),
    },
    format: 'jwk',
  });
}

// VAPID JWT (ES256): aud = push-service origin, exp <= 24h, sub = contact.
function vapidJwt(audience, nowMs = Date.now()) {
  const header = b64url(Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const claims = b64url(Buffer.from(JSON.stringify({
    aud: audience,
    exp: Math.floor(nowMs / 1000) + 12 * 3600,
    sub: VAPID_SUBJECT,
  })));
  const unsigned = `${header}.${claims}`;
  const sig = crypto.sign('sha256', Buffer.from(unsigned), {
    key: vapidPrivateKeyObject(), dsaEncoding: 'ieee-p1363',
  });
  return `${unsigned}.${b64url(sig)}`;
}

function hkdfExpand(prk, info, length) {
  // HKDF-Expand (RFC 5869) with SHA-256; length <= 32 here, one block.
  const blocks = [];
  let t = Buffer.alloc(0);
  let produced = 0;
  for (let i = 1; produced < length; i++) {
    t = crypto.createHmac('sha256', prk)
      .update(Buffer.concat([t, info, Buffer.from([i])])).digest();
    blocks.push(t);
    produced += t.length;
  }
  return Buffer.concat(blocks).subarray(0, length);
}
const hkdfExtract = (salt, ikm) => crypto.createHmac('sha256', salt).update(ikm).digest();

// RFC 8291 payload encryption (aes128gcm). subscription.keys:
// p256dh = receiver public key (65-byte uncompressed point),
// auth = receiver auth secret (>=16 bytes). Returns the full body:
// salt(16) || record-size(4 BE) || key-id-len(1) || sender public(65) || ct.
function encryptPushPayload(subscription, plaintext) {
  const uaPublic = unb64url(subscription.keys.p256dh);
  const authSecret = unb64url(subscription.keys.auth);
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  const asPublic = ecdh.getPublicKey();
  const shared = ecdh.computeSecret(uaPublic);
  const keyInfo = Buffer.concat([
    Buffer.from('WebPush: info\0', 'utf8'), uaPublic, asPublic,
  ]);
  const ikm = hkdfExpand(hkdfExtract(authSecret, shared), keyInfo, 32);
  const salt = crypto.randomBytes(16);
  const prk = hkdfExtract(salt, ikm);
  const cek = hkdfExpand(prk, Buffer.from('Content-Encoding: aes128gcm\0', 'utf8'), 16);
  const nonce = hkdfExpand(prk, Buffer.from('Content-Encoding: nonce\0', 'utf8'), 12);
  // Single record: payload + 0x02 final-record padding delimiter.
  const padded = Buffer.concat([Buffer.from(plaintext, 'utf8'), Buffer.from([0x02])]);
  const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const ct = Buffer.concat([cipher.update(padded), cipher.final(), cipher.getAuthTag()]);
  const rs = Buffer.alloc(4);
  rs.writeUInt32BE(4096, 0);
  return Buffer.concat([salt, rs, Buffer.from([asPublic.length]), asPublic, ct]);
}

function isPrivateHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === 'localhost' || h.endsWith('.local') || h === '::1') return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || a === 127 || a === 0 ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 169 && b === 254);
}

// Only real push services: https, no credentials, no private hosts.
// (Plain http to 127.0.0.1 is allowed only under ALLOW_DEBUG for tests
// with a mock push endpoint.)
function validPushEndpoint(endpoint) {
  let u;
  try { u = new URL(endpoint); } catch { return false; }
  if (u.username || u.password) return false;
  if (u.protocol === 'https:') return !isPrivateHost(u.hostname);
  if (ALLOW_DEBUG && u.protocol === 'http:' &&
      (u.hostname === '127.0.0.1' || u.hostname === 'localhost')) return true;
  return false;
}

function validSubscription(sub) {
  if (!sub || typeof sub.endpoint !== 'string' || sub.endpoint.length > 2048) return false;
  if (!validPushEndpoint(sub.endpoint)) return false;
  if (!sub.keys || typeof sub.keys.p256dh !== 'string' || typeof sub.keys.auth !== 'string') return false;
  try {
    const pub = unb64url(sub.keys.p256dh);
    const auth = unb64url(sub.keys.auth);
    return pub.length === 65 && pub[0] === 0x04 && auth.length >= 16 && auth.length <= 64;
  } catch { return false; }
}

// Send one push. Resolves {status}; 404/410 mean the subscription is
// gone for good and the caller removes it. Never logs endpoint or payload.
function sendPush(subscription) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(subscription.endpoint); } catch { return resolve({ status: 0 }); }
    let body;
    try {
      body = encryptPushPayload(subscription, JSON.stringify({ title: PUSH_TITLE }));
    } catch { return resolve({ status: 0 }); }
    const jwt = vapidJwt(u.origin);
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request({
      method: 'POST',
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      headers: {
        Authorization: `vapid t=${jwt}, k=${b64url(VAPID.publicKey)}`,
        'Content-Encoding': 'aes128gcm',
        'Content-Type': 'application/octet-stream',
        'Content-Length': body.length,
        TTL: '300', // a call invite is stale after 5 minutes
        Urgency: 'high',
        Topic: 'offer', // collapse: only the latest undelivered one shows
      },
      timeout: 10000,
    }, (res) => {
      res.resume();
      res.on('end', () => resolve({ status: res.statusCode }));
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 0 }); });
    req.on('error', () => resolve({ status: 0 }));
    req.end(body);
  });
}

// roomId -> { members: Map(clientId -> {name,lastSeen,typingUntil,left}),
//             messages: [ {id,sender,kind,iv,ct?,mediaId?,size?,ts,seenAt,deleteAt} ],
//             media: Map(messageId -> Buffer ciphertext), mediaBytes,
//             tombstones: [ {id,at} ],
//             signals: [ {seq,from,callId,type,payload,ts} ], signalSeq,
//             pushSubs: Map(clientId -> Map(endpoint -> {endpoint,keys,ts})) }
const rooms = new Map();

function getRoom(roomId) {
  if (!rooms.has(roomId)) {
    rooms.set(roomId, { members: new Map(), messages: [], media: new Map(), mediaBytes: 0, tombstones: [], deleteMode: 'timed', signals: [], signalSeq: 0, pushSubs: new Map() }); // 'timed'=5min after seen, 'immediate'=right after seen
  }
  return rooms.get(roomId);
}

// CALL-ONLY push: fired solely from the call-invite signal handler below.
// Messages/media never call this. If the partner is actively polling
// (app open in front of them) the in-app ring already shows, so no push
// — no double notification. Expired subscriptions (404/410) are removed.
function notifyCallInvite(room, fromClientId) {
  const now = Date.now();
  for (const [clientId, member] of room.members) {
    if (clientId === fromClientId || member.left) continue;
    if (now - member.lastSeen < PUSH_ONLINE_WINDOW_MS) continue; // app open: rings in-app
    const subs = room.pushSubs.get(clientId);
    if (!subs || !subs.size) continue;
    for (const sub of [...subs.values()]) {
      sendPush(sub).then(({ status }) => {
        console.log(`[${new Date().toISOString()}] call push status=${status}`);
        if (status === 404 || status === 410) subs.delete(sub.endpoint);
      }).catch(() => {});
    }
  }
}
function totalMediaBytes() {
  let n = 0;
  for (const room of rooms.values()) n += room.mediaBytes;
  return n;
}
function dropMedia(room, messageId) {
  const buf = room.media.get(messageId);
  if (buf) { room.mediaBytes -= buf.length; room.media.delete(messageId); }
}

// Sweeper: delete messages whose seen-timer has expired; keep a tombstone
// briefly so both phones know to remove their local copy.
setInterval(() => {
  const now = Date.now();
  for (const room of rooms.values()) {
    const before = room.messages.length;
    room.messages = room.messages.filter((m) => {
      if (m.deleteAt && now >= m.deleteAt) {
        room.tombstones.push({ id: m.id, at: now });
        if (m.kind === 'media') dropMedia(room, m.id); // ciphertext gone too
        return false;
      }
      return true;
    });
    if (room.messages.length !== before) {
      console.log(`[${new Date(now).toISOString()}] sweeper deleted ${before - room.messages.length} message(s)`);
    }
    room.tombstones = room.tombstones.filter((t) => now - t.at < TOMBSTONE_KEEP_MS);
    room.signals = room.signals.filter((s) => now - s.ts < SIGNAL_KEEP_MS);
  }
}, 500);

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(body);
}

function readBody(req, limit = 200000) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => {
      data += c;
      if (data.length > limit) { reject(new Error('body too large')); req.destroy(); }
    });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch { reject(new Error('bad json')); }
    });
    req.on('error', reject);
  });
}

// Binary ciphertext upload. Stores at most `cap` bytes; anything beyond is
// drained and discarded so we can answer 413 cleanly instead of hanging up.
function readBinaryBody(req, cap) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let stored = 0, received = 0;
    req.on('data', (c) => {
      received += c.length;
      if (stored + c.length <= cap) { chunks.push(c); stored += c.length; }
      else if (stored < cap) { chunks.push(c.subarray(0, cap - stored)); stored = cap; }
      // beyond cap: discard (never buffered -> memory-safe)
    });
    req.on('end', () => resolve({ buf: Buffer.concat(chunks), received, tooLarge: received > cap }));
    req.on('error', reject);
  });
}

function membersList(room) {
  const now = Date.now();
  return [...room.members.entries()].map(([clientId, m]) => ({
    clientId,
    name: m.name,
    online: !m.left && now - m.lastSeen < 4000,
    typing: !m.left && m.typingUntil > now,
    left: !!m.left, // logged out: partner sees them offline, slot is free
  }));
}

function requireMember(req, res, roomId, clientId) {
  const room = rooms.get(roomId);
  const member = room && room.members.get(clientId);
  if (!room || !member || member.left) {
    sendJson(res, 403, { error: 'not_a_member' });
    return null;
  }
  member.lastSeen = Date.now();
  return room;
}

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.png': 'image/png',
};
// Only these client files are ever served — in the flat GitHub layout
// server.js/README sit beside them and must NOT be downloadable.
const STATIC_FILES = new Set([
  'index.html', 'app.js', 'style.css', 'sw.js', 'manifest.webmanifest',
  'icon-192.png', 'icon-512.png', 'icon-maskable-512.png', 'apple-touch-icon.png',
]);

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  try {
    // ---- API ----
    if (p === '/api/join' && req.method === 'POST') {
      const { room: roomId, clientId, name } = await readBody(req);
      if (!roomId || !clientId || !name) return sendJson(res, 400, { error: 'missing_fields' });
      const room = getRoom(roomId);
      const existing = room.members.get(clientId);
      // Cap counts ACTIVE members: someone who logged out freed their slot,
      // so they (or a fresh device with the code) can come back in.
      const activeOthers = [...room.members.entries()]
        .filter(([id, m]) => id !== clientId && !m.left).length;
      if ((!existing || existing.left) && activeOthers >= MAX_MEMBERS) {
        return sendJson(res, 403, { error: 'room_full', message: 'This chat already has two people.' });
      }
      // Prune logged-out ghosts (other than self) so the partner shown to
      // each person is the real, current other member.
      for (const [id, m] of room.members) {
        if (id !== clientId && m.left) room.members.delete(id);
      }
      room.members.set(clientId, { name: String(name).slice(0, 40), lastSeen: Date.now(), typingUntil: 0, left: false });
      console.log(`[${new Date().toISOString()}] join room=${roomId.slice(0, 8)}… members=${room.members.size}`);
      return sendJson(res, 200, { ok: true, members: membersList(room), deleteAfterSeenMs: DELETE_AFTER_SEEN_MS, deleteMode: room.deleteMode, immediateDeleteMs: IMMEDIATE_DELETE_MS, signalSeq: room.signalSeq, maxMediaBytes: MAX_MEDIA_BYTES, pushPublicKey: b64url(VAPID.publicKey) });
    }

    // Logout: mark logged out + free the slot. Messages (incl. unseen) stay
    // in the room store for when they log back in. Idempotent.
    if (p === '/api/leave' && req.method === 'POST') {
      const { room: roomId, clientId } = await readBody(req);
      const room = rooms.get(roomId);
      const member = room && room.members.get(clientId);
      if (member) {
        member.left = true;
        member.typingUntil = 0;
        member.lastSeen = Date.now();
        room.pushSubs.delete(clientId); // logout: no more call notifications
        console.log(`[${new Date().toISOString()}] leave room=${String(roomId).slice(0, 8)}…`);
      }
      return sendJson(res, 200, { ok: true });
    }

    if (p === '/api/state' && req.method === 'GET') {
      const roomId = url.searchParams.get('room');
      const clientId = url.searchParams.get('client');
      const room = requireMember(req, res, roomId, clientId);
      if (!room) return;
      return sendJson(res, 200, {
        serverTime: Date.now(),
        deleteAfterSeenMs: DELETE_AFTER_SEEN_MS,
        deleteMode: room.deleteMode,
        immediateDeleteMs: IMMEDIATE_DELETE_MS,
        members: membersList(room),
        messages: room.messages,
        deletedIds: room.tombstones.map((t) => t.id),
        signalSeq: room.signalSeq,
        maxMediaBytes: MAX_MEDIA_BYTES,
        pushPublicKey: b64url(VAPID.publicKey),
      });
    }

    if (p === '/api/messages' && req.method === 'POST') {
      const { room: roomId, clientId, iv, ct } = await readBody(req);
      const room = requireMember(req, res, roomId, clientId);
      if (!room) return;
      if (!iv || !ct) return sendJson(res, 400, { error: 'missing_ciphertext' });
      const msg = {
        id: crypto.randomUUID(),
        sender: clientId,
        kind: 'text',
        iv, ct, // ciphertext only — server cannot read this
        ts: Date.now(),
        seenAt: null,
        deleteAt: null,
      };
      room.messages.push(msg);
      return sendJson(res, 200, { ok: true, message: msg });
    }

    // ---- Media (photo/video): ciphertext bytes only ----
    // Upload: POST /api/media?room=&client=  header x-media-iv (base64),
    // body = AES-GCM ciphertext of [header JSON + original file bytes].
    // The message is created atomically when the upload completes, so a
    // half-uploaded file never appears in the chat.
    if (p === '/api/media' && req.method === 'POST') {
      const roomId = url.searchParams.get('room');
      const clientId = url.searchParams.get('client');
      const iv = req.headers['x-media-iv'];
      const room = rooms.get(roomId);
      const member = room && room.members.get(clientId);
      if (!room || !member || member.left) {
        req.resume(); // drain so the client gets a clean 403
        return sendJson(res, 403, { error: 'not_a_member' });
      }
      if (!iv || typeof iv !== 'string' || iv.length > 64) {
        req.resume();
        return sendJson(res, 400, { error: 'missing_iv' });
      }
      member.lastSeen = Date.now();
      const { buf, received, tooLarge } = await readBinaryBody(req, MAX_MEDIA_BYTES);
      if (tooLarge || received === 0) {
        return sendJson(res, 413, {
          error: 'media_too_large', maxMediaBytes: MAX_MEDIA_BYTES,
          message: `File is larger than ${Math.round(MAX_MEDIA_BYTES / MB)} MB.`,
        });
      }
      if (room.mediaBytes + buf.length > MAX_ROOM_MEDIA_BYTES ||
          totalMediaBytes() + buf.length > MAX_TOTAL_MEDIA_BYTES) {
        return sendJson(res, 413, {
          error: 'media_store_full', maxMediaBytes: MAX_MEDIA_BYTES,
          message: 'Chat storage is full right now. Wait for old photos/videos to auto-delete, then try again.',
        });
      }
      const msg = {
        id: crypto.randomUUID(),
        sender: clientId,
        kind: 'media',
        iv, // not secret; mime/filename are inside the ciphertext
        size: buf.length, // ciphertext size ≈ original size (metadata)
        ts: Date.now(),
        seenAt: null,
        deleteAt: null,
      };
      room.media.set(msg.id, buf);
      room.mediaBytes += buf.length;
      room.messages.push(msg);
      // Size only — never content, filename or type.
      console.log(`[${new Date().toISOString()}] media room=${roomId.slice(0, 8)}… bytes=${buf.length}`);
      return sendJson(res, 200, { ok: true, message: msg });
    }

    // Download ciphertext: GET /api/media/<messageId>?room=&client=
    // Members only; after auto-delete the blob is gone (404).
    if (p.startsWith('/api/media/') && req.method === 'GET') {
      const messageId = decodeURIComponent(p.slice('/api/media/'.length));
      const roomId = url.searchParams.get('room');
      const clientId = url.searchParams.get('client');
      const room = requireMember(req, res, roomId, clientId);
      if (!room) return;
      const buf = room.media.get(messageId);
      if (!buf) return sendJson(res, 404, { error: 'media_gone' });
      const msg = room.messages.find((m) => m.id === messageId);
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': buf.length,
        'Cache-Control': 'no-store',
        'x-media-iv': msg ? msg.iv : '',
      });
      return res.end(buf);
    }

    if (p === '/api/seen' && req.method === 'POST') {
      const { room: roomId, clientId, ids } = await readBody(req);
      const room = requireMember(req, res, roomId, clientId);
      if (!room) return;
      const now = Date.now();
      let marked = 0;
      for (const m of room.messages) {
        if (ids.includes(m.id) && m.sender !== clientId && !m.seenAt) {
          m.seenAt = now;
          m.deleteAt = now + (room.deleteMode === 'immediate' ? IMMEDIATE_DELETE_MS : DELETE_AFTER_SEEN_MS);
          marked++;
          console.log(`[${new Date(now).toISOString()}] seen id=${m.id.slice(0, 8)}… deleteAt=${new Date(m.deleteAt).toISOString()}`);
        }
      }
      return sendJson(res, 200, { ok: true, marked });
    }

    if (p === '/api/settings' && req.method === 'POST') {
      const { room: roomId, clientId, deleteMode } = await readBody(req);
      const room = requireMember(req, res, roomId, clientId);
      if (!room) return;
      if (!['timed', 'immediate'].includes(deleteMode)) return sendJson(res, 400, { error: 'bad_delete_mode' });
      room.deleteMode = deleteMode;
      console.log(`[${new Date().toISOString()}] deleteMode=${deleteMode} room=${roomId.slice(0, 8)}…`);
      return sendJson(res, 200, { ok: true, deleteMode });
    }

    if (p === '/api/typing' && req.method === 'POST') {
      const { room: roomId, clientId } = await readBody(req);
      const room = requireMember(req, res, roomId, clientId);
      if (!room) return;
      room.members.get(clientId).typingUntil = Date.now() + 2500;
      return sendJson(res, 200, { ok: true });
    }

    // ---- Call signaling relay (WebRTC) ----
    // Relay only, room-scoped, members only. Payloads (SDP/ICE) are passed
    // through untouched, kept <=60s for polling delivery, never logged.
    if (p === '/api/signal' && req.method === 'POST') {
      const { room: roomId, clientId, callId, type, payload } = await readBody(req);
      const room = requireMember(req, res, roomId, clientId);
      if (!room) return;
      if (!callId || !SIGNAL_TYPES.has(type)) return sendJson(res, 400, { error: 'bad_signal' });
      const now = Date.now();
      room.signals = room.signals.filter((s) => now - s.ts < SIGNAL_KEEP_MS);
      const signal = {
        seq: ++room.signalSeq,
        from: clientId,
        callId: String(callId).slice(0, 64),
        type,
        payload: payload === undefined ? null : payload,
        ts: now,
      };
      room.signals.push(signal);
      if (room.signals.length > 300) room.signals = room.signals.slice(-300);
      // Discreet push ONLY for an incoming call — never for messages/media.
      if (type === 'invite') notifyCallInvite(room, clientId);
      // Log type only — never the SDP/ICE payload.
      console.log(`[${new Date(now).toISOString()}] signal type=${type} room=${roomId.slice(0, 8)}… seq=${signal.seq}`);
      return sendJson(res, 200, { ok: true, seq: signal.seq });
    }

    if (p === '/api/signals' && req.method === 'GET') {
      const roomId = url.searchParams.get('room');
      const clientId = url.searchParams.get('client');
      const after = parseInt(url.searchParams.get('after') || '0', 10) || 0;
      const room = requireMember(req, res, roomId, clientId);
      if (!room) return;
      const now = Date.now();
      const signals = room.signals.filter(
        (s) => s.seq > after && s.from !== clientId && now - s.ts < SIGNAL_KEEP_MS);
      return sendJson(res, 200, { serverTime: now, signalSeq: room.signalSeq, signals });
    }

    // ---- Push subscriptions (call notifications only) ----
    if (p === '/api/push/subscribe' && req.method === 'POST') {
      const { room: roomId, clientId, subscription } = await readBody(req);
      const room = requireMember(req, res, roomId, clientId);
      if (!room) return;
      if (!validSubscription(subscription)) {
        return sendJson(res, 400, { error: 'bad_subscription' });
      }
      let subs = room.pushSubs.get(clientId);
      if (!subs) { subs = new Map(); room.pushSubs.set(clientId, subs); }
      if (!subs.has(subscription.endpoint) && subs.size >= MAX_PUSH_SUBS_PER_MEMBER) {
        // Drop the oldest device rather than growing unbounded.
        subs.delete(subs.keys().next().value);
      }
      subs.set(subscription.endpoint, {
        endpoint: subscription.endpoint,
        keys: { p256dh: subscription.keys.p256dh, auth: subscription.keys.auth },
        ts: Date.now(),
      });
      console.log(`[${new Date().toISOString()}] push subscribe room=${roomId.slice(0, 8)}… subs=${subs.size}`);
      return sendJson(res, 200, { ok: true, pushPublicKey: b64url(VAPID.publicKey) });
    }

    if (p === '/api/push/unsubscribe' && req.method === 'POST') {
      const { room: roomId, clientId, endpoint } = await readBody(req);
      const room = requireMember(req, res, roomId, clientId);
      if (!room) return;
      const subs = room.pushSubs.get(clientId);
      if (subs && typeof endpoint === 'string') subs.delete(endpoint);
      return sendJson(res, 200, { ok: true });
    }

    if (p === '/api/debug/store' && req.method === 'GET') {
      if (!ALLOW_DEBUG) return sendJson(res, 404, { error: 'not_found' });
      const roomId = url.searchParams.get('room');
      const room = rooms.get(roomId);
      return sendJson(res, 200, {
        roomExists: !!room,
        memberCount: room ? room.members.size : 0,
        members: room ? membersList(room) : [],
        messages: room ? room.messages : [],
        signalCount: room ? room.signals.length : 0, // count only, never payloads
        // Push: counts only — never endpoints or keys.
        pushSubCounts: room ? Object.fromEntries(
          [...room.pushSubs.entries()].map(([id, subs]) => [id, subs.size])) : {},
        // Media: id/size/ciphertext-hash only — never the bytes themselves.
        mediaCount: room ? room.media.size : 0,
        mediaBytes: room ? room.mediaBytes : 0,
        media: room ? [...room.media.entries()].map(([id, buf]) => ({
          id, size: buf.length,
          sha256: crypto.createHash('sha256').update(buf).digest('hex'),
        })) : [],
      });
    }

    if (p.startsWith('/api/')) return sendJson(res, 404, { error: 'not_found' });

    // ---- Static files (whitelist only; see STATIC_FILES) ----
    const file = p === '/' ? 'index.html' : p.slice(1);
    const filePath = path.join(PUBLIC_DIR, file);
    if (!STATIC_FILES.has(file) || !filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath)) {
      res.writeHead(404); return res.end('Not found');
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    fs.createReadStream(filePath).pipe(res);
  } catch (e) {
    sendJson(res, 400, { error: String(e.message || e) });
  }
});

if (require.main === module) {
  server.listen(PORT, () => {
    console.log(`Private messenger on http://localhost:${PORT} (delete ${DELETE_AFTER_SEEN_MS / 1000}s after seen, debug=${ALLOW_DEBUG}, push=call-only "${PUSH_TITLE}", vapid=${VAPID.fromEnv ? 'env' : 'ephemeral'})`);
  });
}

// Exported for unit tests only (no secrets beyond what env already holds).
module.exports = {
  PUSH_TITLE, vapidJwt, encryptPushPayload, validSubscription, validPushEndpoint,
  b64url, unb64url, vapidPublicKey: () => VAPID.publicKey,
};
