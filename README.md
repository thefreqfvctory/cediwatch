# CediWatch — Civic Cybersecurity & Forensic Transparency Tool for Ghana

Zero-dependency Python 3 implementation of CediWatch:

1. **`live_ingestor.py`** — Connects to Ghana's Electronic Procurement System ([GHANEPS](https://www.ghaneps.gov.gh/epps/viewAllAwardedContracts.do?selectedItem=viewAllAwardedContracts.do)), parses awarded contract HTML tables, Open Contracting Data Standard (OCDS) JSON feeds, or local CSV/JSON/HTML snapshots, seals every raw response into the SHA-256 ledger, and upserts normalized records into SQLite.
2. **`detector.py`** — Runs automated forensic fraud-detection rules:
   - **Price Inflation**: compares unit prices against national medians and Median Absolute Deviation (MAD).
   - **Contract Splitting**: detects clustered awards to the same vendor within a rolling window (default 14 days) that individually sit below a tender approval limit (default GH¢800,000 for goods, GH¢5,000,000 for services, GH¢15,000,000 for works) but collectively exceed it.
   - **Sole-Source Monopolies**: flags vendors capturing an abnormal share (`>= 40%` of sole-source funds and `>= 25%` of total entity spend across `>= 2` awards).
3. **`ledger.py`** — SQLite-backed append-only SHA-256 hash-chained evidence vault. Modifying or deleting a single byte of any stored payload or block header causes `verify_chain()` to fail with the exact block index and mismatch reason.
4. **`app.py`** — Built-in web dashboard & REST API (`http.server`, no external packages needed) with a citizen search bar, risk-ranked alerts, live GHANEPS ingestion trigger, and one-click vault verification.

## Quick Start

Requires Python 3.9+ (uses standard library only — no `pip install` required).

```bash
# 1. Start the dashboard with illustrative DEMO contracts (clearly tagged DEMO)
python3 app.py --demo --port 8080

# 2. Or pull live awarded contracts directly from GHANEPS
python3 live_ingestor.py --live

# 3. Or import a saved GHANEPS HTML page, OCDS JSON feed, or CSV export
python3 live_ingestor.py --file ./my_export.json

# 4. Run the dashboard against your database
python3 app.py --port 8080
```

Open `http://127.0.0.1:8080` in your browser.

## REST API Endpoints

- `GET /api/overview?q=<district_or_vendor>&region=<region>` — KPI summary, filtered contracts, forensic alerts, and vault status.
- `GET /api/ledger/verify` — Full cryptographic chain verification from genesis block to tip.
- `GET /api/ledger/blocks` — Recent ledger block headers (hashes, timestamps, source URLs).
- `GET /api/ledger/proof/<block_index>` — Exportable SHA-256 proof certificate JSON.
- `POST /api/ingest/live` — Trigger a live pull from GHANEPS.

## Production Deployment Notes

- GHANEPS portal HTML layouts can change over time or apply bot filtering/pagination. When adapting `parse_ghaneps_html()` to new columns, inspect a saved page with `python3 live_ingestor.py --file saved_ghaneps.html` before scheduling automated cron runs.
- For public deployment, schedule `python3 live_ingestor.py --live` via cron or systemd timer, back up `cediwatch.db` off-site, and periodically publish the latest `tip_hash` (e.g., to a public GitHub repo or mailing list) so independent journalists can verify the chain was never rewritten.
