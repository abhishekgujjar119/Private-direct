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
- **Photos + videos in original HD quality** (composer camera/image icons) —
  the ORIGINAL file bytes are end-to-end encrypted in the browser (AES-GCM,
  fresh IV per file; mime/filename inside the encrypted payload). No
  downscale, no recompress, no transcode — received bytes are byte-identical
  to sent bytes (hash-verified in tests). The server stores/serves ciphertext
  only and never logs content; it can see size + timing (metadata).
  **Max file size: 25 MB** (free-tier in-memory store; per-room cap 75 MB,
  total cap 150 MB). Bigger files are rejected with a clear message — quality
  is never silently degraded to fit. Upload progress bar, tap photo for
  full-screen, inline video player, Save button. Auto-delete applies to
  media exactly like text (both modes); "seen" for media means downloaded +
  rendered in the open conversation, so immediate-delete cannot wipe a large
  file before it arrives. Unseen media is not deleted by the timer.
- **Log out** (chat-list footer button, or ⓘ info sheet in the chat header,
  with confirm) — ends any active/ringing call (peer gets end/decline),
  tells the server (slot freed, partner sees "Logged out"), stops polling,
  and clears ALL local session state: secret code, keys, identity, cached
  messages and media blobs/object URLs. Refresh after logout shows the login
  screen. Logging back in with the same name + code rejoins the same room
  (identity is derived from name+code, never stored) and unseen
  messages/media are waiting. Logout does **not** delete server-side unseen
  messages, and seen messages keep their auto-delete timers.
- **Discreet call notifications** (Web Push) — ONLY an incoming call
  (voice/video invite) sends a push; messages and photos/videos NEVER do.
  The notification shows exactly **"Credit card offer"** and nothing else:
  no name, no content, nothing that says "call" — a third person seeing
  the lock screen suspects nothing. Tapping it opens the app; the call
  itself still rings in-app (open quickly, the caller waits 45s).
  Turn on/off in the ⓘ info sheet ("Notifications on karo"). If the app
  is already open in front of the other person, no push is sent (the
  in-app ring shows — no double notification). Logout removes the
  subscription. Implemented with Node built-ins only (VAPID + RFC 8291
  aes128gcm), still zero dependencies. The app is installable
  (`manifest.webmanifest`, neutral name "Direct", `sw.js`, neutral icons).
- **Voice + video calls** (header phone/video icons) — WebRTC peer-to-peer
  between the two room members. The server only relays short-lived signaling
  (invite/accept/decline/end/busy + SDP/ICE, members only, expires in 60s,
  payloads never logged); call audio/video never touches the server.
  Incoming-call screen with ringtone, mute, camera on/off, duration timer,
  minimize-to-chat (messaging works during a call), busy/declined/missed
  states. ICE uses free public STUN only.

## Honest limits

- **Screenshots cannot be prevented.** Auto-delete removes messages from the
  app and server, not from a screenshot or photo of the screen. Same for the
  media **Save** button: a saved photo/video stays saved after auto-delete.
- **HD means big files.** Original iPhone photos (HEIC, several MB) and 4K
  videos can exceed the 25 MB cap and will be rejected (never compressed).
  HEIC may not render inline in every browser — then it shows as a labelled
  file bubble with Save instead of breaking. Large uploads/downloads on slow
  networks take time; the progress bar shows upload state. Media is held in
  server memory only: a server restart (incl. free-tier sleep/redeploy)
  wipes undelivered media along with everything else.
- **Logout is local + slot-freeing, not message deletion.** It clears this
  device and frees the member slot; unseen messages/media remain on the
  server for re-login, seen ones keep deleting on schedule, and anyone who
  knows the code can still take the freed slot (whoever knows the code *is*
  one of the two people). The two people should use **different names** —
  identity is derived from name+code, so identical name+code = same person.
- Whoever knows the secret code *is* one of the two people. Use a long code
  (a sentence), not a PIN — a weak code can be guessed/brute-forced.
- The server can see metadata: that a room exists, member names, message
  times and sizes — but not message contents.
- Everything is in server memory: restarting the server wipes rooms and
  messages (a feature for privacy, but the two people must rejoin).
- A member slot is tied to name+code identity. Logging out frees the slot;
  logging back in with the same name+code reclaims it (also on a new phone).
  If both slots are actively taken by other identities, one of them must log
  out first (or the server must restart).
- **Push notifications are call-only.** Messages/photos/videos never send
  one — they arrive while the page is open (1s polling) or wait unseen.
- **iPhone setup (both phones, iOS 16.4+):** open the site in Safari →
  Share → **"Add to Home Screen"** → open it from the new Home Screen
  icon → log in → ⓘ info → **"Notifications on karo"** → Allow. A Safari
  tab alone cannot receive push on iPhone. Android/desktop Chrome can
  enable it directly from the info sheet.
- **The push service sees metadata.** Apple/Google see the subscription
  endpoint, timing and size, and the encrypted payload (which contains
  only "Credit card offer"). They cannot read messages — no message
  content is ever in a push. The notification text is fixed; it cannot
  be customised per person from inside the app.
- **Free-tier sleep weakens push.** Subscriptions live in server memory:
  when Render's free tier sleeps/restarts, subscriptions are wiped, so a
  call made while the server was asleep may not push. Each phone
  re-registers automatically next time the app is opened (permission
  already granted), and setting the VAPID env vars below keeps the keys
  stable across restarts — but it cannot resurrect wiped subscriptions.
  First push after idle can also be delayed by the ~50s wake-up.
- **Calls ring in-app only while the site is open.** With notifications
  on, a closed phone shows "Credit card offer" for an incoming call;
  tapping opens the app and the ring appears if still within 45 seconds.
  Without notifications (or if the server slept), the caller sees
  "no answer" after 45 seconds.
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
`README.md`, `sw.js`, `manifest.webmanifest`, `icon-192.png`, `icon-512.png`,
`icon-maskable-512.png`, `apple-touch-icon.png`) to the GitHub repo root;
Render redeploys. Free tier sleeps when idle, so first open can take ~50s.
Only those whitelisted client files are served — `server.js`/`README.md`
in the flat layout are not downloadable.

### VAPID env vars on Render (stable call notifications)

Without them the server generates fresh VAPID keys at every start and
prints them once in the Render logs. To keep notifications stable:

1. Render dashboard → the `private-direct` service → **Environment**.
2. Add `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY` with the values printed
   in the service logs (`[push] VAPID_PUBLIC_KEY=…`), or any base64url
   P-256 pair (65-byte public point, 32-byte private scalar).
3. Optionally `VAPID_SUBJECT` = `mailto:you@example.com`.
4. Save — Render redeploys. Both phones then open the app once and turn
   notifications on again (old subscriptions were tied to the old keys).

Treat `VAPID_PRIVATE_KEY` like a password: environment variables only,
**never** commit it to GitHub.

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
Media caps: `MAX_MEDIA_MB` (default 25), `MAX_ROOM_MEDIA_MB` (75),
`MAX_TOTAL_MEDIA_MB` (150).

## Tests (all passing, 23 Dec 2026 night — calls, HD media, logout, call-only push)

Test server: `PORT=18787 DELETE_AFTER_SEEN_MS=8000 IMMEDIATE_DELETE_MS=1500 ALLOW_DEBUG=1 MAX_MEDIA_MB=2 node server.js`
(shortened timers / small media cap prove the mechanism; defaults remain
5 min / 3 s grace / 25 MB).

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
- `node test/media-logout-api-test.js` — 31 checks: media upload/download
  ciphertext-only (no plaintext marker, filename, mime or PNG magic in the
  stored/downloaded bytes), decrypted bytes byte-identical to sent (SHA-256
  match — HD, no quality loss), wrong code cannot decrypt, third person
  cannot upload/download media, oversize rejected 413, seen media blob
  deleted from server (download 404) while unseen media remains, logout
  (partner sees logged-out/offline, logged-out member gets 403, idempotent),
  re-login reclaims slot with unseen media waiting, logout frees slot for a
  fresh device and room is then full for the old identity.
- `CHROME_BIN=<chrome-headless-shell> node test/media-logout-browser-test.js`
  — 27 checks, two phone-width clients, generated PNG/MP4: composer media
  buttons, photo bubble renders at original width, list preview without
  marking seen, received photo/video byte-identical (hash match), Seen +
  countdown, full-screen viewer, inline video plays across 1s polls without
  resetting, auto-delete removes media + local caches on both, oversize
  rejected in-app with clear Hinglish message, info-sheet logout with
  confirm, all `pm-` storage + inputs cleared, partner sees "Logged out",
  refresh stays on login, unseen message waits through logout, re-login
  rejoins, logout during a ringing call ends it for the peer.
  Screenshots `12-media-composer.png` … `16-login-after-logout.png`.
- `node test/push-api-test.js` — 41 checks: VAPID JWT (ES256) sign/verify,
  RFC 8291 aes128gcm encrypt→independent-decrypt round-trip (payload is
  exactly `{"title":"Credit card offer"}`), wrong keys cannot decrypt,
  subscribe member-only (third person 403, private-host/malformed rejected),
  mock push endpoint captures the real request: **message → no push,
  media → no push**, call invite → exactly one push with vapid auth +
  aes128gcm + TTL/high-urgency headers, payload leaks no name/content/
  "call" wording, call-end signal → no push, partner app-open → no push
  (in-app ring only), 410 removes the subscription, unsubscribe and
  logout remove subscriptions, PWA static files served, static whitelist
  blocks `server.js`/`README.md`/`package.json`.
- `CHROME_BIN=<chrome-headless-shell> node test/push-browser-test.js` —
  11 checks: manifest linked/discreet/standalone, icons fetch 200,
  apple-touch-icon + theme-color, service worker registers/activates with
  app-root scope, PushManager/Notification APIs present, info-sheet
  notification section (off state + "Notifications on karo" + call-only
  "Credit card offer" wording; headless shell hard-denies permission, so
  only `Notification.permission` is stubbed to render that state),
  real denied state shows Settings guidance, messaging unaffected.
  Screenshots `17-info-notifications.png`, `18-notification-denied.png`.
  **Real Apple push delivery to a real iPhone cannot be verified from the
  build VM** — first real test is on the two phones after Add to Home
  Screen + notifications on.
