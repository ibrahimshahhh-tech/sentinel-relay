# Hosting Sentinel Publicly for Free ($0/month)

Sentinel's relay can run in **Public Mode** (`SENTINEL_PUBLIC_HTTP=1`, `SENTINEL_OPEN_SIGNUP=1`, `SENTINEL_DISABLE_ADMIN=1`) behind any free HTTPS reverse proxy or tunnel. Users then open the Android release APK, tap **Create Account**, enter their name + `@username` + your public `https://...` URL, and start chatting end-to-end encrypted.

## Option 1 — Instant Free Public URL from Your Mac (Cloudflare Quick Tunnel, $0)

No account or credit card required. Great for testing immediately with friends anywhere in the world:

```bash
# Terminal 1: Start Sentinel relay in public HTTP mode
cd /Users/ibrahimshah/Desktop/sentinel/backend
SENTINEL_PUBLIC_HTTP=1 SENTINEL_OPEN_SIGNUP=1 PORT=8443 npm start

# Terminal 2: Expose it over public HTTPS (install once: brew install cloudflared)
cloudflared tunnel --url http://127.0.0.1:8443
```

Cloudflare prints a public `https://<random>.trycloudflare.com` URL. Paste that URL into Sentinel's **Relay server URL** box on any Android phone. (Your SQLite database stays persisted in `backend/data/relay.db`.)

## Option 2 — Render.com Free Tier (24/7 Cloud URL, $0)

1. Push this repo to GitHub.
2. Go to [render.com](https://render.com) → **New** → **Blueprint** → select your repo (it automatically detects `render.yaml` and `backend/Dockerfile`).
3. Render gives you a free permanent `https://sentinel-relay.onrender.com` URL with automatic TLS.

> Note: Render's free tier uses ephemeral disk (`/tmp/sentinel-data`) and sleeps after 15 minutes of inactivity. For persistent storage on a free tier, use Cloudflare Tunnel on your own machine or a free Oracle Cloud / Fly.io volume.

## How Two Users Connect

1. Both install `app-release.apk`.
2. Each taps **Create Account**, chooses a Display Name and `@username`, and enters the same `https://...` relay URL.
3. In the **Contacts** tab, tap **My QR** to share your QR code / `@username` / Sentinel ID (`XXXX-XXXX`), or type your friend's `@username` in **Add by @username or XXXX-XXXX** and tap **Find → Add**.
4. Your friend taps **Accept** on the incoming request.
5. Both phones immediately establish a Signal PQXDH + Double Ratchet E2EE session and can chat 1-on-1 or tap **New Group** for encrypted group chats.
