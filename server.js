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
//  - Everything is in memory: restarting the server wipes all rooms/messages.
'use strict';
const http = require('http');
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
const TOMBSTONE_KEEP_MS = 10 * 60 * 1000;
const SIGNAL_KEEP_MS = 60 * 1000; // call signaling relay only; then gone
const SIGNAL_TYPES = new Set(['invite', 'accept', 'decline', 'end', 'busy', 'offer', 'answer', 'ice']);

// roomId -> { members: Map(clientId -> {name,lastSeen,typingUntil}),
//             messages: [ {id,sender,iv,ct,ts,seenAt,deleteAt} ],
//             tombstones: [ {id,at} ],
//             signals: [ {seq,from,callId,type,payload,ts} ], signalSeq }
const rooms = new Map();

function getRoom(roomId) {
  if (!rooms.has(roomId)) {
    rooms.set(roomId, { members: new Map(), messages: [], tombstones: [], deleteMode: 'timed', signals: [], signalSeq: 0 }); // 'timed'=5min after seen, 'immediate'=right after seen
  }
  return rooms.get(roomId);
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

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => {
      data += c;
      if (data.length > 200000) { reject(new Error('body too large')); req.destroy(); }
    });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch { reject(new Error('bad json')); }
    });
    req.on('error', reject);
  });
}

function membersList(room) {
  const now = Date.now();
  return [...room.members.entries()].map(([clientId, m]) => ({
    clientId,
    name: m.name,
    online: now - m.lastSeen < 4000,
    typing: m.typingUntil > now,
  }));
}

function requireMember(req, res, roomId, clientId) {
  const room = rooms.get(roomId);
  if (!room || !room.members.has(clientId)) {
    sendJson(res, 403, { error: 'not_a_member' });
    return null;
  }
  room.members.get(clientId).lastSeen = Date.now();
  return room;
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  try {
    // ---- API ----
    if (p === '/api/join' && req.method === 'POST') {
      const { room: roomId, clientId, name } = await readBody(req);
      if (!roomId || !clientId || !name) return sendJson(res, 400, { error: 'missing_fields' });
      const room = getRoom(roomId);
      if (!room.members.has(clientId) && room.members.size >= MAX_MEMBERS) {
        return sendJson(res, 403, { error: 'room_full', message: 'This chat already has two people.' });
      }
      room.members.set(clientId, { name: String(name).slice(0, 40), lastSeen: Date.now(), typingUntil: 0 });
      console.log(`[${new Date().toISOString()}] join room=${roomId.slice(0, 8)}… members=${room.members.size}`);
      return sendJson(res, 200, { ok: true, members: membersList(room), deleteAfterSeenMs: DELETE_AFTER_SEEN_MS, deleteMode: room.deleteMode, immediateDeleteMs: IMMEDIATE_DELETE_MS, signalSeq: room.signalSeq });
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
        iv, ct, // ciphertext only — server cannot read this
        ts: Date.now(),
        seenAt: null,
        deleteAt: null,
      };
      room.messages.push(msg);
      return sendJson(res, 200, { ok: true, message: msg });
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

    if (p === '/api/debug/store' && req.method === 'GET') {
      if (!ALLOW_DEBUG) return sendJson(res, 404, { error: 'not_found' });
      const roomId = url.searchParams.get('room');
      const room = rooms.get(roomId);
      return sendJson(res, 200, {
        roomExists: !!room,
        memberCount: room ? room.members.size : 0,
        messages: room ? room.messages : [],
        signalCount: room ? room.signals.length : 0, // count only, never payloads
      });
    }

    if (p.startsWith('/api/')) return sendJson(res, 404, { error: 'not_found' });

    // ---- Static files ----
    const file = p === '/' ? 'index.html' : p.slice(1);
    const filePath = path.join(PUBLIC_DIR, file);
    if (!filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath)) {
      res.writeHead(404); return res.end('Not found');
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    fs.createReadStream(filePath).pipe(res);
  } catch (e) {
    sendJson(res, 400, { error: String(e.message || e) });
  }
});

server.listen(PORT, () => {
  console.log(`Private messenger on http://localhost:${PORT} (delete ${DELETE_AFTER_SEEN_MS / 1000}s after seen, debug=${ALLOW_DEBUG})`);
});
