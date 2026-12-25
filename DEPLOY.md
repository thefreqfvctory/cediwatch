# Deploying CediWatch Publicly (Production Guide)

CediWatch is built with Python's standard library (zero external pip dependencies), SQLite WAL persistence, SHA-256 hash-chaining, rate limiting, and API-key protection so anyone in Ghana can verify public contracts from a live HTTPS URL.

## Option 1 — VPS with Docker + Free Automatic HTTPS (Recommended)

1. Provision any Ubuntu 22.04+ VPS (e.g., Hetzner, DigitalOcean, Linode) with ports `80` and `443` open.
2. Point your domain's DNS `A` record (e.g., `cediwatch.org`) to the server's public IP.
3. Upload this project folder to the server and create your `.env`:
   ```bash
   cp .env.example .env
   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   # Paste that generated secret into ADMIN_API_KEY in .env
   # Set CEDIWATCH_DOMAIN=cediwatch.org
   ```
4. Launch publicly with automatic Let's Encrypt HTTPS via Caddy:
   ```bash
   docker compose up -d --build
   ```
5. Verify your live deployment:
   ```bash
   curl https://cediwatch.org/healthz
   ```
6. Trigger your first live GHANEPS crawl:
   ```bash
   curl -X POST -H "X-API-Key: YOUR_ADMIN_API_KEY" https://cediwatch.org/api/ingest/live
   ```

## Option 2 — One-Click Render.com Blueprint

1. Push this folder to a GitHub repository.
2. On Render.com, choose **New → Blueprint** and select the repo (`render.yaml` is already included).
3. Render automatically creates the HTTPS web service, attaches a persistent `/data` disk, generates `ADMIN_API_KEY`, and configures a daily `06:00 UTC` cron job to trigger `POST /api/ingest/live`.
4. Add `CEDIWATCH_PUBLIC_URL` and `ADMIN_API_KEY` to your cron service env vars.

## Independent Public Tamper-Proof Anchoring

Even a server operator should not be able to quietly rewrite the database. Enable `.github/workflows/ingest_and_anchor.yml` by adding two GitHub repository secrets:
- `CEDIWATCH_PUBLIC_URL` (e.g., `https://cediwatch.org`)
- `ADMIN_API_KEY`

Every morning at `06:00 GMT`, GitHub Actions records your vault's `tip_hash` into `anchors/latest_anchor.json` in Git history, giving journalists and civil society an independent timestamped witness of every past capture.

## Admin Import (OCDS JSON / Saved GHANEPS HTML / CSV)

When an agency releases bulk data or GHANEPS updates its HTML markup, upload it securely:
```bash
curl -X POST \
  -H "X-API-Key: YOUR_ADMIN_API_KEY" \
  --data-binary @ghaneps_export.json \
  "https://cediwatch.org/api/ingest/upload?filename=ghaneps_export.json&source_url=https://www.ghaneps.gov.gh/"
```

## Legal & Journalistic Safety Checklist

- Keep the dashboard's **Methodology & Fairness Notice** intact: statistical flags indicate *risk*, never guilt or criminal intent.
- Always link directly to the official source notice and SHA-256 evidence block so journalists, agencies, and the public can inspect the raw captured record.
- Offer a public **right-of-reply / correction contact** email so procuring entities can submit clarifications or updated tender approvals.
- Schedule regular off-site backups of `/data/cediwatch.db`.
