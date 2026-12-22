# Private Direct — two-person messenger

Instagram-DM-style private chat for exactly two people.

- **Secret code entry** — both people type the same code; the first entry
  creates the room, a third device is rejected. No code is hardcoded:
  Abhishek chooses it and shares it with the other person himself.
- **Auto-delete, two modes** (toggle at the top of the chat, visible to both,
  either person can change it):
  1. **5 minutes** after the message is seen (default)
  2. **Immediately** after seen (3-second grace so the receiver can read it;
     change with `IMMEDIATE_DELETE_MS`)
  Deletion removes the message from both phones **and** the server store.
  Unseen messages are not deleted by the timer.
- **End-to-end encrypted** — AES-GCM in the browser, key derived from the
  secret code (PBKDF2, 150k iterations). The code and plaintext never leave
  the phone; the server only sees `SHA-256("auth:"+code)` as the room key
  and stores ciphertext. Verified in tests: server store contains no plaintext.
- Seen indicator with live delete countdown, typing indicator, online dot,
  dark/light theme, mobile + desktop (two-pane) layout.
- **Voice + video calls** (header phone/video icons) — WebRTC peer-to-peer
  between the two room members. The server only relays short-lived signaling
  (invite/accept/decline/end/busy + SDP/ICE, members only, expires in 60s,
  payloads never logged); call audio/video never touches the server.
  Incoming-call screen with ringtone, mute, camera on/off, duration timer,
  minimize-to-chat (messaging works during a call), busy/declined/missed
  states. ICE uses free public STUN only.

## Honest limits

- **Screenshots cannot be prevented.** Auto-delete removes messages from the
  app and server, not from a screenshot or photo of the screen.
- Whoever knows the secret code *is* one of the two people. Use a long code
  (a sentence), not a PIN — a weak code can be guessed/brute-forced.
- The server can see metadata: that a room exists, member names, message
  times and sizes — but not message contents.
- Everything is in server memory: restarting the server wipes rooms and
  messages (a feature for privacy, but the two people must rejoin).
- A member slot is tied to the browser/device. Clearing browser data or
  changing phone uses a new slot; if both slots are taken, restart the
  server to reset.
- No push notifications — messages arrive while the page is open (1s polling).
- **Calls ring only while both people have the site open.** No push
  notifications means a closed/backgrounded phone will not ring like
  WhatsApp; the caller sees "no answer" after 45 seconds.
- **STUN only, no TURN relay** — most home/mobile networks connect directly,
  but some strict NATs/firewalls may fail to connect a call. There are no
  TURN credentials configured.
- **IP addresses are visible to the other person during a call** — SDP/ICE
  reveal each peer's IP to the other peer. This is normal for WebRTC and
  cannot be hidden without a TURN relay. The server still cannot see call
  audio/video or message contents.
- Calls need camera/mic permission in the browser; denying it shows a clear
  message and no call starts. On iPhone, speaker routing is controlled by
  iOS, not the site.

## Run locally

```bash
node server.js            # http://localhost:8787
PORT=9000 node server.js  # custom port
```

No dependencies; Node 18+ only.

## Put it on the internet (live since 22 Dec 2026 night)

Live at https://private-direct-3q89.onrender.com (Abhishek's Render +
GitHub; repo files are flattened at the root — `server.js` serves client
files from its own folder when `public/` is absent). To update: upload the
flat files (`server.js`, `package.json`, `index.html`, `app.js`, `style.css`,
`README.md`) to the GitHub repo root; Render redeploys. Free tier sleeps
when idle, so first open can take ~50s.

The site needs its small Node server running somewhere with **HTTPS**
(browsers only allow the encryption APIs on secure pages; `localhost` is the
exception). Netlify static hosting alone is not enough because there is a
server part. Options, all needing an account Abhishek creates/approves:

1. **Render / Railway / Fly.io** (free tiers exist): deploy this folder,
   start command `node server.js`, they provide HTTPS. ~10 minutes.
2. **A small VPS**: `node server.js` behind a reverse proxy with a
   Let's Encrypt certificate.
3. **Home hosting** (old laptop + tunnel): possible but the chat dies when
   the laptop is off.

Do **not** set `ALLOW_DEBUG=1` in real use (it exposes the ciphertext store
for testing). `DELETE_AFTER_SEEN_MS` defaults to 300000 (5 minutes).

## Tests (all passing, 23 Dec 2026 night — calls added)

Test server: `PORT=18787 DELETE_AFTER_SEEN_MS=8000 IMMEDIATE_DELETE_MS=1500 ALLOW_DEBUG=1 node server.js`
(shortened timers prove the mechanism; defaults remain 5 min / 3 s grace).

- `node test/api-test.js` — 28 checks: two join, third rejected, wrong code
  lands in a different empty room, ciphertext-only store, wrong code cannot
  decrypt, seen→delete after timer from server + tombstones to both,
  unseen not deleted, order, typing, presence, immediate mode, mode sync.
- `CHROME_BIN=<chrome> node test/browser-test.js` — 17 checks with two
  isolated phone-width (390×844) browser clients: login, chat list preview,
  not-seen-from-list, decrypted bubbles, Seen + countdown, auto-delete on
  both, refresh keeps session and deletions stick, immediate-mode toggle
  syncs to both and deletes right after seen, wrong code empty room.
  Screenshots in `screenshots/`.
- `node test/call-api-test.js` — 19 checks: signaling relay invite/accept/
  offer/answer/ICE/busy/decline/end, room scoping, sender does not receive
  own signal, cursor no-replay, third person cannot signal or read signals,
  invalid signals rejected, debug store exposes signal count only (no SDP).
- `CHROME_BIN=<chrome-headless-shell> node test/call-browser-test.js` —
  22 checks, two separate browser processes with fake mic/camera: decline
  path, voice call connects (`connectionState: connected`, remote audio
  track both sides), duration timer, mute/unmute, minimize + message during
  call, hangup by caller, video call connects (remote audio+video tracks,
  remote video playing 480x270, local preview), camera off/on, hangup by
  callee. Note: the sandbox VM drops all UDP, so the test points the page at
  a local TURN-over-TCP test relay (`test/turn-tcp-test-server.js`, test-only,
  never deployed) — ICE/DTLS/SRTP are real, transport is localhost TCP relay
  instead of direct UDP. Real-phone / real-network calling is unverified
  until Abhishek tries it on the live site.
