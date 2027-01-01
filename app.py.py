"""CediWatch Public Transparency Server & REST API (app.py).

Production-hardened zero-dependency Python 3 server designed for public
hosting behind HTTPS (Render, Fly.io, Railway, or VPS + Docker + Caddy).

Security & Public Reliability Features:
- Environment-driven config (HOST, PORT, CEDIWATCH_DB_PATH, ADMIN_API_KEY)
- Bearer / X-API-Key authentication on mutating endpoints (/api/ingest/*)
- Sliding-window per-IP rate limiting on public endpoints
- Security headers (CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy)
- Full HTML escaping against XSS in the citizen dashboard
- Public endpoints: /healthz, /api/overview, /api/ledger/verify, /api/ledger/anchor,
  /api/revisions, /api/export/csv, and /api/ledger/proof/<block_index>
"""

from __future__ import annotations

import argparse
import csv
import hmac
import io
import json
import os
import threading
import time
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from detector import ForensicDetector
from ledger import DEFAULT_DB_PATH, EvidenceLedger
from live_ingestor import ContractStore, LiveIngestor

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB cap on admin file imports
RATE_LIMIT_REQUESTS = int(os.environ.get("RATE_LIMIT_RPM", "120"))
RATE_LIMIT_WINDOW_SEC = 60.0

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CediWatch — Ghana Public Spending Transparency</title>
<style>
  :root {
    --bg: #0f172a; --surface: #1e293b; --border: #334155;
    --text: #f8fafc; --muted: #94a3b8;
    --gold: #eab308; --green: #22c55e; --red: #ef4444; --orange: #f97316;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
  header { padding: 20px 28px; border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
  .brand h1 { margin: 0; font-size: 1.45rem; letter-spacing: -0.02em; }
  .brand span { color: var(--gold); }
  .brand p { margin: 4px 0 0; color: var(--muted); font-size: 0.9rem; }
  .actions { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
  button, a.btn { background: var(--gold); color: #0f172a; border: 0; padding: 9px 14px; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 0.85rem; text-decoration: none; display: inline-block; }
  button.secondary, a.btn.secondary { background: var(--surface); color: var(--text); border: 1px solid var(--border); }
  main { max-width: 1200px; margin: 0 auto; padding: 24px 20px 56px; }
  .notice { background: #172554; border: 1px solid #1d4ed8; color: #dbeafe; border-radius: 10px; padding: 11px 14px; font-size: 0.86rem; margin-bottom: 18px; line-height: 1.45; }
  .search-bar { display: flex; gap: 10px; margin-bottom: 20px; }
  input[type=search] { flex: 1; padding: 12px 14px; border-radius: 10px; border: 1px solid var(--border); background: var(--surface); color: var(--text); font-size: 0.95rem; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 24px; }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
  .card .label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
  .card .val { font-size: 1.55rem; font-weight: 700; margin-top: 6px; }
  .status-ok { color: var(--green); }
  .status-bad { color: var(--red); }
  h2 { font-size: 1.05rem; margin: 24px 0 10px; color: #e2e8f0; }
  .alert { border-left: 4px solid var(--orange); background: var(--surface); border-radius: 8px; padding: 14px 16px; margin-bottom: 10px; }
  .alert.CRITICAL { border-left-color: var(--red); }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; margin-right: 6px; background: #334155; }
  .badge.CRITICAL { background: rgba(239,68,68,.2); color: #fca5a5; }
  .badge.HIGH { background: rgba(249,115,22,.2); color: #fdba74; }
  .meta { color: var(--muted); font-size: 0.8rem; margin-top: 6px; font-family: ui-monospace, monospace; word-break: break-all; }
  .table-wrap { overflow-x: auto; border-radius: 12px; border: 1px solid var(--border); }
  table { width: 100%; border-collapse: collapse; background: var(--surface); min-width: 720px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); font-size: 0.86rem; }
  th { color: var(--muted); font-weight: 600; background: #162032; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  footer { max-width: 1200px; margin: 0 auto; padding: 18px 20px 36px; color: var(--muted); font-size: 0.82rem; border-top: 1px solid var(--border); }
  a { color: #93c5fd; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>Cedi<span>Watch</span> — Ghana Public Spending Watchdog</h1>
    <p>Automated public procurement monitoring · Statistical risk flags · SHA-256 evidence vault</p>
  </div>
  <div class="actions">
    <button class="secondary" id="verifyBtn">Verify Vault</button>
    <a class="btn secondary" href="/api/ledger/anchor" target="_blank" rel="noopener">Public Chain Anchor</a>
    <a class="btn" id="csvLink" href="/api/export/csv">Export CSV</a>
  </div>
</header>
<main>
  <div class="notice">
    <strong>Methodology &amp; Fairness Notice:</strong> Automated flags below are <em>statistical risk indicators</em> derived from public procurement records and threshold comparisons—not proof or accusations of wrongdoing. Verify every lead against the original source notice and linked SHA-256 evidence hash.
  </div>
  <form class="search-bar" id="searchForm">
    <input id="q" type="search" placeholder="Search district assembly, ministry, vendor, or item (e.g. Accra, Kumasi, Tamale, Cape Coast)..." />
    <button type="submit">Search</button>
  </form>
  <div class="kpis" id="kpis"></div>
  <div id="verifyBanner"></div>
  <h2>Statistical Risk Indicators</h2>
  <div id="alerts"></div>
  <h2>Detected Post-Award Revisions (Silent Edit Monitor)</h2>
  <div id="revisions"></div>
  <h2>Archived Contract Awards</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Contract ID</th><th>Entity / District</th><th>Vendor</th><th>Method</th><th class="num">Amount (GH¢)</th><th>Date</th><th>Proof</th></tr></thead>
      <tbody id="contracts"></tbody>
    </table>
  </div>
</main>
<footer>
  CediWatch stores raw captured snapshots in an append-only SHA-256 hash chain. Inspect live status at <a href="/healthz">/healthz</a> or verify any block via <code>/api/ledger/proof/&lt;block_index&gt;</code>.
</footer>
<script>
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const ghs = n => "GH¢" + Number(n || 0).toLocaleString("en-GH", {minimumFractionDigits: 2, maximumFractionDigits: 2});

async function loadDashboard() {
  const rawQ = document.getElementById("q").value || "";
  const q = encodeURIComponent(rawQ);
  document.getElementById("csvLink").href = `/api/export/csv?q=${q}`;
  const res = await fetch(`/api/overview?q=${q}`);
  const data = await res.json();

  document.getElementById("kpis").innerHTML = `
    <div class="card"><div class="label">Tracked Contracts</div><div class="val">${esc(data.contract_count)}</div></div>
    <div class="card"><div class="label">Total Spend Tracked</div><div class="val">${esc(ghs(data.total_spend_ghs))}</div></div>
    <div class="card"><div class="label">Risk Indicators</div><div class="val" style="color:var(--orange)">${esc(data.alerts.length)}</div></div>
    <div class="card"><div class="label">Evidence Vault</div><div class="val ${data.ledger.is_valid ? 'status-ok' : 'status-bad'}">${data.ledger.is_valid ? 'INTACT' : 'TAMPERED'}</div></div>
  `;

  const alertsEl = document.getElementById("alerts");
  alertsEl.innerHTML = data.alerts.length ? data.alerts.map(a => `
    <div class="alert ${esc(a.severity)}">
      <div><span class="badge ${esc(a.severity)}">${esc(a.severity)}</span><strong>${esc(a.rule.replace(/_/g, " "))}</strong> — ${esc(a.entity)} · ${esc(a.vendor)}</div>
      <div style="margin-top:6px">${esc(a.summary)}</div>
      <div class="meta">Contracts: ${esc(a.contract_ids.join(", "))} · SHA-256: ${esc((a.evidence_hashes[0] || "—").slice(0, 24))}…</div>
    </div>`).join("") : `<div class="card" style="color:var(--muted)">No statistical risk indicators matched this filter.</div>`;

  const revEl = document.getElementById("revisions");
  revEl.innerHTML = (data.revisions && data.revisions.length) ? data.revisions.map(r => `
    <div class="alert HIGH">
      <div><strong>${esc(r.contract_id)}</strong> — field <code>${esc(r.field_name)}</code> changed from <strong>${esc(r.old_value)}</strong> to <strong>${esc(r.new_value)}</strong></div>
      <div class="meta">Detected ${esc(r.detected_at_utc)} · Old Hash: ${esc(r.old_evidence_hash.slice(0,16))}… → New Hash: ${esc(r.new_evidence_hash.slice(0,16))}…</div>
    </div>`).join("") : `<div class="card" style="color:var(--muted)">No post-award edits detected across archived snapshots.</div>`;

  document.getElementById("contracts").innerHTML = data.contracts.length ? data.contracts.map(c => `
    <tr>
      <td>${esc(c.contract_id)}</td>
      <td>${esc(c.entity)}<br><span style="color:var(--muted);font-size:.78rem">${esc(c.region)}</span></td>
      <td>${esc(c.vendor)}</td>
      <td>${esc(c.procurement_method)}</td>
      <td class="num">${esc(Number(c.amount_ghs).toLocaleString("en-GH", {minimumFractionDigits:2}))}</td>
      <td>${esc(c.award_date)}</td>
      <td><a href="/api/ledger/proof/${encodeURIComponent(c.ledger_block_index ?? 0)}" target="_blank" rel="noopener" style="font-family:ui-monospace,monospace;font-size:.78rem">${esc((c.evidence_hash || "").slice(0,12))}…</a></td>
    </tr>`).join("") : `<tr><td colspan="7" style="color:var(--muted);text-align:center;padding:22px">No contracts archived yet. Run the live ingestor to populate real procurement records.</td></tr>`;
}

async function verifyVault() {
  const res = await fetch("/api/ledger/verify");
  const v = await res.json();
  document.getElementById("verifyBanner").innerHTML = `
    <div class="card" style="margin-bottom:16px;border-color:${v.is_valid ? 'var(--green)' : 'var(--red)'}">
      <strong>${v.is_valid ? 'Cryptographic Chain Verified' : 'TAMPERING DETECTED'}</strong> —
      ${esc(v.total_blocks)} block(s) checked. Tip hash: <code>${esc(v.tip_hash.slice(0,28))}…</code>
      ${v.error_reason ? `<div class="status-bad" style="margin-top:6px">${esc(v.error_reason)}</div>` : ''}
    </div>`;
}

document.getElementById("searchForm").addEventListener("submit", e => { e.preventDefault(); loadDashboard(); });
document.getElementById("verifyBtn").addEventListener("click", verifyVault);
loadDashboard();
</script>
</body>
</html>
"""


class RateLimiter:
    """Thread-safe sliding-window per-IP rate limiter."""

    def __init__(self, max_requests: int = RATE_LIMIT_REQUESTS, window_sec: float = RATE_LIMIT_WINDOW_SEC) -> None:
        self.max_requests = max_requests
        self.window_sec = window_sec
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            dq = self._hits[ip]
            while dq and now - dq[0] > self.window_sec:
                dq.popleft()
            if len(dq) >= self.max_requests:
                return False
            dq.append(now)
            return True


def make_handler(db_path: Path, admin_api_key: str = "", allowed_origin: str = "*"):
    store = ContractStore(db_path)
    ledger = EvidenceLedger(db_path)
    detector = ForensicDetector()
    ingestor = LiveIngestor(db_path)
    limiter = RateLimiter()

    class CediWatchHandler(BaseHTTPRequestHandler):
        def _client_ip(self) -> str:
            forwarded = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            return forwarded or self.client_address[0]

        def _add_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none';",
            )
            if allowed_origin:
                self.send_header("Access-Control-Allow-Origin", allowed_origin)

        def _send_json(self, payload: Any, status: int = 200) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._add_security_headers()
            self.end_headers()
            self.wfile.write(raw)

        def _is_authorized(self) -> bool:
            if not admin_api_key:
                # Fail closed on public servers if ADMIN_API_KEY is unset
                return False
            provided = self.headers.get("X-API-Key", "").strip()
            auth_header = self.headers.get("Authorization", "").strip()
            if not provided and auth_header.lower().startswith("bearer "):
                provided = auth_header[7:].strip()
            return bool(provided) and hmac.compare_digest(provided, admin_api_key)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)

            if parsed.path == "/healthz":
                verification = ledger.verify_chain()
                self._send_json(
                    {
                        "status": "ok" if verification.is_valid else "degraded",
                        "ledger_valid": verification.is_valid,
                        "total_blocks": verification.total_blocks,
                    },
                    status=200 if verification.is_valid else 500,
                )
                return

            if not limiter.allow(self._client_ip()):
                self._send_json({"error": "Rate limit exceeded. Try again shortly."}, status=429)
                return

            if parsed.path == "/":
                raw = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self._add_security_headers()
                self.end_headers()
                self.wfile.write(raw)
                return

            if parsed.path == "/api/overview":
                query = (qs.get("q") or [""])[0]
                region = (qs.get("region") or [""])[0]
                contracts = store.list_contracts(query=query, region=region)
                all_contracts = store.list_contracts(limit=5000)
                alerts = detector.audit(all_contracts)
                if query.strip():
                    ql = query.strip().lower()
                    alerts = [
                        a
                        for a in alerts
                        if ql in a.entity.lower()
                        or ql in a.vendor.lower()
                        or ql in a.region.lower()
                        or ql in a.summary.lower()
                    ]
                self._send_json(
                    {
                        "contract_count": len(contracts),
                        "total_spend_ghs": round(
                            sum(float(c["amount_ghs"]) for c in contracts), 2
                        ),
                        "contracts": contracts,
                        "alerts": [a.to_dict() for a in alerts],
                        "revisions": store.list_revisions(limit=25),
                        "ledger": ledger.verify_chain().to_dict(),
                    }
                )
                return

            if parsed.path == "/api/export/archive":
                all_contracts = store.list_contracts(limit=5000)
                archive_payload = {
                    "version": "cediwatch-archive-v1",
                    "exported_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "contracts": all_contracts,
                    "revisions": store.list_revisions(limit=1000),
                    "ledger": ledger.verify_chain().to_dict(),
                }
                self._send_json(archive_payload)
                return

            if parsed.path == "/api/export/csv":
                query = (qs.get("q") or [""])[0]
                contracts = store.list_contracts(query=query, limit=5000)
                buf = io.StringIO()
                writer = csv.writer(buf)
                writer.writerow(
                    [
                        "contract_id", "title", "entity", "region", "vendor",
                        "procurement_type", "procurement_method", "amount_ghs",
                        "award_date", "source_url", "ledger_block_index", "evidence_hash",
                    ]
                )
                for c in contracts:
                    writer.writerow([c.get(k, "") for k in [
                        "contract_id", "title", "entity", "region", "vendor",
                        "procurement_type", "procurement_method", "amount_ghs",
                        "award_date", "source_url", "ledger_block_index", "evidence_hash",
                    ]])
                raw = buf.getvalue().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="cediwatch_contracts.csv"')
                self.send_header("Content-Length", str(len(raw)))
                self._add_security_headers()
                self.end_headers()
                self.wfile.write(raw)
                return

            if parsed.path == "/api/ledger/verify":
                self._send_json(ledger.verify_chain().to_dict())
                return

            if parsed.path == "/api/ledger/anchor":
                v = ledger.verify_chain().to_dict()
                v["service"] = "CediWatch Public Evidence Vault"
                self._send_json(v)
                return

            if parsed.path == "/api/ledger/blocks":
                self._send_json({"blocks": ledger.get_recent_blocks(limit=25)})
                return

            if parsed.path == "/api/revisions":
                self._send_json({"revisions": store.list_revisions(limit=100)})
                return

            if parsed.path.startswith("/api/ledger/proof/"):
                idx_str = parsed.path.rsplit("/", 1)[-1]
                if not idx_str.isdigit():
                    self._send_json({"error": "Invalid block index"}, status=400)
                    return
                proof = ledger.export_proof(int(idx_str))
                if proof is None:
                    self._send_json({"error": "Block not found"}, status=404)
                    return
                self._send_json(proof)
                return

            self._send_json({"error": "Not found"}, status=404)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path not in ("/api/ingest/live", "/api/ingest/upload"):
                self._send_json({"error": "Not found"}, status=404)
                return

            if not self._is_authorized():
                self._send_json(
                    {"error": "Unauthorized. Provide valid X-API-Key or Bearer token (set ADMIN_API_KEY env var)."},
                    status=401,
                )
                return

            if parsed.path == "/api/ingest/live":
                try:
                    result = ingestor.ingest_from_ghaneps()
                    self._send_json({"ok": True, "result": result})
                except Exception:
                    self._send_json({"ok": False, "error": "Live portal fetch failed. Check server logs."}, status=502)
                return

            if parsed.path == "/api/ingest/upload":
                qs = urllib.parse.parse_qs(parsed.query)
                filename = (qs.get("filename") or ["upload.json"])[0]
                source_url = (qs.get("source_url") or ["urn:cediwatch:admin-upload"])[0]
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = 0
                if length <= 0 or length > MAX_UPLOAD_BYTES:
                    self._send_json({"ok": False, "error": "Invalid or oversized payload (max 10 MB)."}, status=400)
                    return
                raw_bytes = self.rfile.read(length)
                try:
                    result = ingestor.ingest_bytes(raw_bytes, source_url=source_url, filename_hint=filename)
                    self._send_json({"ok": True, "result": result})
                except Exception:
                    self._send_json({"ok": False, "error": "Failed to parse uploaded file."}, status=400)
                return

        def log_message(self, format: str, *args: Any) -> None:
            print(f"[CediWatch] {self._client_ip()} - {format % args}", flush=True)

    return CediWatchHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="CediWatch Public Transparency Server")
    parser.add_argument(
        "--db",
        default=os.environ.get("CEDIWATCH_DB_PATH", str(DEFAULT_DB_PATH)),
        help="SQLite DB path",
    )
    parser.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"), help="Bind host")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")), help="Bind port")
    parser.add_argument("--demo", action="store_true", help="Explicitly load opt-in DEMO data")
    args = parser.parse_args()

    db_path = Path(args.db)
    admin_key = os.environ.get("ADMIN_API_KEY", "").strip()
    allowed_origin = os.environ.get("ALLOWED_ORIGIN", "*").strip()

    if args.demo:
        res = LiveIngestor(db_path).seed_sample_data()
        print(f"Seeded {res['records_ingested']} DEMO contracts -> block #{res['ledger_block_index']}")

    # Zero-cost permanent persistence: when free ephemeral /tmp DB starts empty,
    # restore from GitHub archive URL (if set) or pull live from GHANEPS immediately.
    def _bootstrap_if_empty() -> None:
        store = ContractStore(db_path)
        if store.list_contracts(limit=1):
            return
        archive_url = os.environ.get("ARCHIVE_RESTORE_URL", "").strip()
        if archive_url:
            try:
                req = urllib.request.Request(archive_url, headers={"User-Agent": "CediWatch-Bootstrap/1.0"})
                with urllib.request.urlopen(req, timeout=15) as resp:
                    raw = resp.read()
                data = json.loads(raw.decode("utf-8"))
                contracts = data.get("contracts") or []
                if contracts:
                    res = store.upsert_contracts(
                        records=contracts,
                        source_url=archive_url,
                        raw_payload=raw,
                        record_type="github_archive_restore",
                    )
                    print(f"[Bootstrap] Restored {res['records_ingested']} contracts from GitHub archive.", flush=True)
                    return
            except Exception as exc:
                print(f"[Bootstrap] Archive restore skipped ({exc}); trying live GHANEPS pull...", flush=True)
        try:
            res = LiveIngestor(db_path).ingest_from_ghaneps()
            print(f"[Bootstrap] Auto-pulled {res['records_ingested']} live GHANEPS contracts on startup.", flush=True)
        except Exception as exc:
            print(f"[Bootstrap] Startup live pull failed ({exc}).", flush=True)

    threading.Thread(target=_bootstrap_if_empty, daemon=True).start()

    if not admin_key:
        print("[WARN] ADMIN_API_KEY is not set; POST /api/ingest/* endpoints are locked (401).", flush=True)

    server = ThreadingHTTPServer((args.host, args.port), make_handler(db_path, admin_key, allowed_origin))
    print(f"CediWatch listening on http://{args.host}:{args.port} (db={db_path})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down CediWatch.", flush=True)
        server.server_close()


if __name__ == "__main__":
    main()