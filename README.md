# HookLog

**A webhook inspector for backend developers.** Get a URL, point Paystack, Flutterwave, Stripe or GitHub at it, and see every webhook exactly as it arrived: headers, raw body and whether its signature is valid. Watch them live, then replay any of them to your laptop or staging server.

Built with Node.js, Express 5, MongoDB and Server-Sent Events.

## Why

Webhooks are hard to debug: they arrive once, from someone else's server, and most failures are about the exact bytes (a signature computed over re-serialized JSON, a missing header). HookLog keeps the raw request, tells you whether the signature checks out, and lets you send it again as many times as you need while you fix your handler.

## Features

- **Capture anything:** any method, any path under the inbox URL, any content type; text kept as-is, binary as base64, up to 512 KB
- **Signature checks** for common providers:
  - Paystack: HMAC-SHA512 of the raw body (`x-paystack-signature`)
  - Flutterwave: secret hash (`verif-hash`)
  - Stripe: `t=…,v1=…` HMAC-SHA256 with a 5-minute replay window
  - GitHub: `X-Hub-Signature-256`
- **Live view** over Server-Sent Events: requests appear the moment they land
- **Replay** a captured request to any URL with the same method, headers (signature included) and body, and see the status, timing and response
- **SSRF protection:** replays to `localhost`, private networks and cloud metadata addresses (`169.254.169.254`) are refused unless you run HookLog locally with `ALLOW_PRIVATE_TARGETS=true`
- **Private inboxes:** a token (stored as a hash) is needed to read an inbox
- **Retention:** captures delete themselves after 7 days (MongoDB TTL index)

## Quick start

```bash
git clone https://github.com/emmanuelwemida-beep/hooklog.git
cd hooklog
npm install
cp .env.example .env
npm run dev
```

```bash
# Create an inbox that checks Paystack signatures
curl -X POST localhost:4500/api/inboxes -H "Content-Type: application/json" \
  -d '{"name":"Paystack test","provider":"paystack","secret":"sk_test_..."}'
# → { "inbox": { "id": "Xb3…", "url": "http://localhost:4500/h/Xb3…" }, "token": "hl_…" }

# Watch it live
curl -N "localhost:4500/api/inboxes/Xb3…/stream?token=hl_…"

# Replay request <rid> to your local handler
curl -X POST localhost:4500/api/inboxes/Xb3…/requests/<rid>/replay -H "Authorization: Bearer hl_…" \
  -H "Content-Type: application/json" -d '{"targetUrl":"http://localhost:3000/webhooks/paystack"}'
```

## API

| Method | Path | What it does |
|---|---|---|
| POST | `/api/inboxes` | Create an inbox: `{ name?, provider?, secret? }` |
| ANY | `/h/:id` and `/h/:id/*` | The webhook URL: captures the request |
| GET | `/api/inboxes/:id/requests` | Newest captures (token) |
| GET | `/api/inboxes/:id/requests/:rid` | One capture with headers, body, verification and replays |
| POST | `/api/inboxes/:id/requests/:rid/replay` | Send it again: `{ targetUrl }` |
| GET | `/api/inboxes/:id/stream?token=` | Live feed (Server-Sent Events) |

## Tests

```bash
npm test
```

8 integration tests: exact capture (text and binary), token checks, every signature preset including Stripe's replay window, a real replay to a local server, SSRF blocking of loopback, link-local and IPv6 addresses, and the live SSE stream.

## Run with Docker

```bash
cp .env.example .env      # fill in your keys
docker compose up --build # the API and a MongoDB, together
```

The image installs production dependencies only, runs as a non-root user and has a health check.

## Production details

- **Request logging:** structured JSON logs (pino). Every request gets an id, returned in the `X-Request-Id` header and in 500 error bodies, so a bug report can be matched to its log line. Authorization headers and webhook signatures are never logged.
- **Fails fast:** the server refuses to start, with a clear message, if a required setting is missing from `.env`.
- **Code quality:** ESLint is set up; run it with `npm run lint`.
- **Graceful shutdown:** on SIGTERM it stops background jobs, finishes open requests and closes the database connection.

## Deploy on Render

**New → Blueprint**, pick this repo, set `MONGODB_URI` and `PUBLIC_BASE_URL`.

## Author

Built by **Wemida Emmanuel Omoniyi**, backend developer (Node.js, Express, MongoDB).

- Case study: https://wemida-emmanuel.vercel.app/projects/hooklog
- Portfolio: https://wemida-emmanuel.vercel.app
- GitHub: https://github.com/emmanuelwemida-beep
- Email: darewemida@gmail.com

## License

MIT © Wemida Emmanuel Omoniyi
