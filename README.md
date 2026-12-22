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

## Run locally

```bash
node server.js            # http://localhost:8787
PORT=9000 node server.js  # custom port
```

No dependencies; Node 18+ only.

## Put it on the internet (needs Abhishek's approval — not done yet)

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

## Tests (all passing, 22 Dec 2026 night)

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
