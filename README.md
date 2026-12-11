# QR Assessment Portal (secure)

## Structure
- `server.js` — Express API (auth, server-side scoring and timing, rate limits)
- `answer-key.json` — correct answers (never served to candidates)
- `public/index.html` — frontend (answers stripped; uses Bearer login)
- `loading.html` — standalone "starting your test" page (host it on Netlify); it waits for the Render backend, then redirects
- `package.json` — Node 22.x

## Render deploy
1. Connect this repo (or upload the zip).
2. Build: `npm install`
3. Start: `npm start`
4. Set environment variables:
   - `DATABASE_URL` — Neon / Postgres connection string
   - `AUTH_SECRET` — long random string (32+ chars)
   - `ADMIN_PASS` — strong admin password (recommended)
   - `ADMIN_ID` — optional, default `admin`
   - `TEST_LIMIT_MIN` — optional, test length the server enforces (default `20`, keep in sync with the frontend timer)
   - `SUBMIT_GRACE_SEC` — optional, extra seconds allowed for slow submits (default `120`)
5. Redeploy after setting env vars.

## Netlify
Only `loading.html` belongs on Netlify (rename it to `index.html` there). Do not host
`public/index.html` on Netlify: it calls `/api/...` on its own origin, so it only works when
served by the Render backend.

## First login
If `ADMIN_PASS` was not set, check the Render logs for a generated password on first boot.
Change it immediately from Admin Dashboard → Access Control. Changing the admin password
signs out every other admin session.

## How results are protected
- The browser sends only answers and monitoring data; the server scores them and never sends the score back.
- When a test starts, the server issues a signed start ticket. Results submitted without a valid ticket show
  "Unverified start" in the dashboard; results submitted after the time limit show "Late submit" and are flagged.
- The one-attempt check matches the candidate's name (ignoring case/spacing) or the same email/phone.

## Local
```bash
cp .env.example .env   # fill DATABASE_URL, AUTH_SECRET, ADMIN_PASS
npm install
npm start
# open http://localhost:3000
```
