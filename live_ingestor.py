"""CediWatch Live Data Ingestion Engine (live_ingestor.py).

Production-ready public procurement ingestor for Ghana (GHANEPS / OCDS / CSV):
- Retries transient network errors with exponential backoff.
- Seals every raw HTTP/file capture straight into the SHA-256 EvidenceLedger.
- Tracks mutations: if a previously archived contract's amount, vendor, or title
  changes on a subsequent crawl, the original value is preserved in
  `contract_revisions` and linked to both evidence block hashes.
- Records every crawl attempt in `ingestion_runs` for operational monitoring.

Official public endpoints:
- GHANEPS Awarded Contracts:
  https://www.ghaneps.gov.gh/epps/viewAllAwardedContracts.do?selectedItem=viewAllAwardedContracts.do
- PPA GHANEPS Overview (OCDS links):
  https://www.ppa.gov.gh/ghaneps/overview
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Optional

from ledger import DEFAULT_DB_PATH, EvidenceLedger

GHANEPS_AWARDED_URL = os.environ.get(
    "GHANEPS_AWARDED_URL",
    "https://www.ghaneps.gov.gh/epps/viewAllAwardedContracts.do"
    "?selectedItem=viewAllAwardedContracts.do",
)
DEFAULT_USER_AGENT = os.environ.get(
    "CEDIWATCH_USER_AGENT",
    "CediWatch-CivicTransparencyBot/1.0 (public-interest procurement monitor)",
)


def parse_ghs_amount(raw: str) -> float:
    """Extract numeric GHS value from strings like 'GHS 1,250,000.00' or 'GH¢420,000'."""
    if not raw:
        return 0.0
    cleaned = re.sub(r"[^0-9.]", "", str(raw).replace(",", ""))
    try:
        return float(cleaned) if cleaned else 0.0
    except ValueError:
        return 0.0


class _HTMLTableParser(HTMLParser):
    """Lightweight stdlib HTML table extractor for GHANEPS contract award pages."""

    def __init__(self) -> None:
        super().__init__()
        self.tables: list[list[list[str]]] = []
        self._in_table = False
        self._in_row = False
        self._in_cell = False
        self._cur_table: list[list[str]] = []
        self._cur_row: list[str] = []
        self._cur_cell: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t == "table":
            self._in_table = True
            self._cur_table = []
        elif t == "tr" and self._in_table:
            self._in_row = True
            self._cur_row = []
        elif t in ("td", "th") and self._in_row:
            self._in_cell = True
            self._cur_cell = []

    def handle_data(self, data: str) -> None:
        if self._in_cell:
            self._cur_cell.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("td", "th") and self._in_cell:
            self._in_cell = False
            text = " ".join("".join(self._cur_cell).split())
            self._cur_row.append(text)
        elif t == "tr" and self._in_row:
            self._in_row = False
            if any(cell for cell in self._cur_row):
                self._cur_table.append(self._cur_row)
        elif t == "table" and self._in_table:
            self._in_table = False
            if self._cur_table:
                self.tables.append(self._cur_table)


class ContractStore:
    """SQLite storage for normalized contracts, revision history, and crawl logs."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.ledger = EvidenceLedger(self.db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS contracts (
                    contract_id        TEXT PRIMARY KEY,
                    title              TEXT NOT NULL,
                    entity             TEXT NOT NULL,
                    region             TEXT NOT NULL,
                    vendor             TEXT NOT NULL,
                    procurement_type   TEXT NOT NULL DEFAULT 'goods',
                    procurement_method TEXT NOT NULL DEFAULT 'open_competitive',
                    item_category      TEXT DEFAULT '',
                    quantity           REAL DEFAULT 1,
                    unit_price_ghs     REAL DEFAULT 0,
                    amount_ghs         REAL NOT NULL,
                    award_date         TEXT NOT NULL,
                    source_url         TEXT NOT NULL,
                    ledger_block_index INTEGER,
                    evidence_hash      TEXT NOT NULL,
                    ingested_at_utc    TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS contract_revisions (
                    revision_id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    contract_id          TEXT NOT NULL,
                    field_name           TEXT NOT NULL,
                    old_value            TEXT NOT NULL,
                    new_value            TEXT NOT NULL,
                    old_evidence_hash    TEXT NOT NULL,
                    new_evidence_hash    TEXT NOT NULL,
                    detected_at_utc      TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ingestion_runs (
                    run_id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at_utc    TEXT NOT NULL,
                    source_url        TEXT NOT NULL,
                    record_type       TEXT NOT NULL,
                    status            TEXT NOT NULL,
                    records_ingested  INTEGER DEFAULT 0,
                    revisions_found   INTEGER DEFAULT 0,
                    payload_sha256    TEXT DEFAULT '',
                    error_message     TEXT DEFAULT ''
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_contracts_entity ON contracts(entity);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_contracts_vendor ON contracts(vendor);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_contracts_region ON contracts(region);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_revisions_contract ON contract_revisions(contract_id);"
            )

    def _log_run(
        self,
        source_url: str,
        record_type: str,
        status: str,
        records_ingested: int = 0,
        revisions_found: int = 0,
        payload_sha256: str = "",
        error_message: str = "",
    ) -> None:
        now_utc = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ingestion_runs (
                    started_at_utc, source_url, record_type, status,
                    records_ingested, revisions_found, payload_sha256, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    now_utc,
                    source_url,
                    record_type,
                    status,
                    records_ingested,
                    revisions_found,
                    payload_sha256,
                    error_message[:500],
                ),
            )
            conn.commit()

    def upsert_contracts(
        self,
        records: list[dict[str, Any]],
        source_url: str,
        raw_payload: bytes,
        record_type: str = "contract_snapshot",
    ) -> dict[str, Any]:
        """Seal raw payload into EvidenceLedger, upsert rows, and record any silent edits."""
        block = self.ledger.append(
            raw_payload=raw_payload,
            source_url=source_url,
            record_type=record_type,
            metadata={"record_count": len(records)},
        )
        now_utc = datetime.now(timezone.utc).isoformat()
        inserted = 0
        revisions_found = 0

        with self._connect() as conn:
            for r in records:
                cid = str(r.get("contract_id") or "").strip()
                if not cid:
                    continue
                amount = float(r.get("amount_ghs") or 0)
                if amount <= 0:
                    continue
                qty = float(r.get("quantity") or 1) or 1.0
                unit_price = float(r.get("unit_price_ghs") or (amount / qty))
                new_title = str(r.get("title", "Untitled Contract")).strip()
                new_vendor = str(r.get("vendor", "Unknown Vendor")).strip()

                existing = conn.execute(
                    "SELECT title, vendor, amount_ghs, evidence_hash FROM contracts WHERE contract_id = ?;",
                    (cid,),
                ).fetchone()

                if existing is not None:
                    watched = (
                        ("amount_ghs", str(round(float(existing["amount_ghs"]), 2)), str(round(amount, 2))),
                        ("vendor", str(existing["vendor"]), new_vendor),
                        ("title", str(existing["title"]), new_title),
                    )
                    for field_name, old_val, new_val in watched:
                        if old_val != new_val:
                            conn.execute(
                                """
                                INSERT INTO contract_revisions (
                                    contract_id, field_name, old_value, new_value,
                                    old_evidence_hash, new_evidence_hash, detected_at_utc
                                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                                """,
                                (
                                    cid,
                                    field_name,
                                    old_val,
                                    new_val,
                                    str(existing["evidence_hash"]),
                                    block.payload_sha256,
                                    now_utc,
                                ),
                            )
                            revisions_found += 1

                conn.execute(
                    """
                    INSERT INTO contracts (
                        contract_id, title, entity, region, vendor,
                        procurement_type, procurement_method, item_category,
                        quantity, unit_price_ghs, amount_ghs, award_date,
                        source_url, ledger_block_index, evidence_hash, ingested_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(contract_id) DO UPDATE SET
                        title = excluded.title,
                        vendor = excluded.vendor,
                        amount_ghs = excluded.amount_ghs,
                        unit_price_ghs = excluded.unit_price_ghs,
                        evidence_hash = excluded.evidence_hash,
                        ledger_block_index = excluded.ledger_block_index,
                        ingested_at_utc = excluded.ingested_at_utc;
                    """,
                    (
                        cid,
                        new_title,
                        str(r.get("entity", "Unknown Entity")).strip(),
                        str(r.get("region", "Unknown")).strip(),
                        new_vendor,
                        str(r.get("procurement_type", "goods")).strip(),
                        str(r.get("procurement_method", "open_competitive")).strip(),
                        str(r.get("item_category", "")).strip(),
                        qty,
                        unit_price,
                        amount,
                        str(r.get("award_date", now_utc[:10])).strip(),
                        source_url,
                        block.block_index,
                        block.payload_sha256,
                        now_utc,
                    ),
                )
                inserted += 1
            conn.commit()

        self._log_run(
            source_url=source_url,
            record_type=record_type,
            status="SUCCESS",
            records_ingested=inserted,
            revisions_found=revisions_found,
            payload_sha256=block.payload_sha256,
        )

        return {
            "records_ingested": inserted,
            "revisions_found": revisions_found,
            "ledger_block_index": block.block_index,
            "payload_sha256": block.payload_sha256,
            "block_hash": block.block_hash,
            "source_url": source_url,
        }

    def list_contracts(
        self, query: str = "", region: str = "", limit: int = 500
    ) -> list[dict[str, Any]]:
        """Query stored contracts by keyword and region."""
        sql = "SELECT * FROM contracts WHERE 1=1"
        params: list[Any] = []
        if query.strip():
            like = f"%{query.strip()}%"
            sql += (
                " AND (entity LIKE ? OR vendor LIKE ? OR title LIKE ?"
                " OR item_category LIKE ? OR contract_id LIKE ?)"
            )
            params.extend([like, like, like, like, like])
        if region.strip():
            sql += " AND region = ?"
            params.append(region.strip())
        sql += " ORDER BY award_date DESC, amount_ghs DESC LIMIT ?"
        params.append(max(1, min(limit, 5000)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def list_revisions(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return detected post-award mutations across captured portal snapshots."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM contract_revisions
                ORDER BY detected_at_utc DESC, revision_id DESC
                LIMIT ?;
                """,
                (max(1, min(limit, 1000)),),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_ingestion_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM ingestion_runs ORDER BY run_id DESC LIMIT ?;",
                (max(1, min(limit, 100)),),
            ).fetchall()
        return [dict(r) for r in rows]


class LiveIngestor:
    """Pulls live contract awards from GHANEPS HTML tables, OCDS JSON, or local files."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.store = ContractStore(db_path)

    def fetch_url(self, url: str, timeout: int = 25, retries: int = 3) -> bytes:
        """Fetch public procurement URL with retries and exponential backoff."""
        last_exc: Optional[Exception] = None
        for attempt in range(1, retries + 1):
            try:
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": DEFAULT_USER_AGENT,
                        "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
                    },
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    return resp.read()
            except (urllib.error.URLError, TimeoutError) as exc:
                last_exc = exc
                if attempt < retries:
                    time.sleep(2 ** (attempt - 1))
        raise RuntimeError(f"Failed fetching {url} after {retries} attempts: {last_exc}")

    def parse_ghaneps_html(self, html_bytes: bytes, source_url: str) -> list[dict[str, Any]]:
        """Parse awarded contracts table rows from GHANEPS HTML markup."""
        text = html_bytes.decode("utf-8", errors="replace")
        parser = _HTMLTableParser()
        parser.feed(text)

        contracts: list[dict[str, Any]] = []
        for table in parser.tables:
            if len(table) < 2:
                continue
            headers = [h.lower() for h in table[0]]
            if not any(
                k in " ".join(headers)
                for k in ("title", "tender", "contract", "supplier", "award")
            ):
                continue

            def col_idx(*keywords: str) -> Optional[int]:
                for i, h in enumerate(headers):
                    if any(kw in h for kw in keywords):
                        return i
                return None

            idx_id = col_idx("id", "ref", "number", "no")
            idx_title = col_idx("title", "description", "tender", "contract name")
            idx_entity = col_idx("entity", "organisation", "ministry", "agency", "buyer")
            idx_vendor = col_idx("supplier", "contractor", "vendor", "awarded to")
            idx_amount = col_idx("amount", "value", "price", "ghs", "gh¢")
            idx_date = col_idx("date", "awarded")
            idx_method = col_idx("method", "procedure", "type")

            for row_num, row in enumerate(table[1:], start=1):
                if len(row) < 3:
                    continue

                def get_cell(idx: Optional[int], default: str = "") -> str:
                    if idx is not None and idx < len(row):
                        return row[idx]
                    return default

                amount = parse_ghs_amount(get_cell(idx_amount))
                if amount <= 0:
                    continue
                raw_id = get_cell(idx_id) or f"GHANEPS-{row_num:04d}"
                contracts.append(
                    {
                        "contract_id": raw_id,
                        "title": get_cell(idx_title, "Awarded Contract"),
                        "entity": get_cell(idx_entity, "Public Entity"),
                        "region": "National",
                        "vendor": get_cell(idx_vendor, "Unnamed Supplier"),
                        "procurement_type": "goods",
                        "procurement_method": get_cell(idx_method, "open_competitive"),
                        "item_category": get_cell(idx_title, "")[:40],
                        "quantity": 1,
                        "unit_price_ghs": amount,
                        "amount_ghs": amount,
                        "award_date": get_cell(
                            idx_date, datetime.now(timezone.utc).strftime("%Y-%m-%d")
                        ),
                        "source_url": source_url,
                    }
                )
        return contracts

    def parse_ocds_json(self, raw_bytes: bytes, source_url: str) -> list[dict[str, Any]]:
        """Parse Open Contracting Data Standard (OCDS) release packages."""
        data = json.loads(raw_bytes.decode("utf-8"))
        releases = data.get("releases", [data]) if isinstance(data, dict) else data
        contracts: list[dict[str, Any]] = []
        for rel in releases:
            if not isinstance(rel, dict):
                continue
            buyer = (rel.get("buyer") or {}).get("name", "Unknown Entity")
            tender = rel.get("tender") or {}
            method = tender.get("procurementMethodDetails") or tender.get(
                "procurementMethod", "open_competitive"
            )
            proc_type = tender.get("mainProcurementCategory", "goods")
            for award in rel.get("awards", []):
                val = award.get("value") or {}
                amount = float(val.get("amount") or 0)
                if amount <= 0:
                    continue
                suppliers = award.get("suppliers") or []
                vendor = (
                    suppliers[0].get("name", "Unknown Vendor")
                    if suppliers
                    else "Unknown Vendor"
                )
                items = award.get("items") or tender.get("items") or []
                item_desc = (
                    items[0].get("description", "")
                    if items
                    else tender.get("title", "")
                )
                qty = (
                    float(items[0].get("quantity", 1))
                    if items and items[0].get("quantity")
                    else 1.0
                )
                contracts.append(
                    {
                        "contract_id": str(award.get("id") or rel.get("ocid")),
                        "title": str(
                            award.get("title")
                            or tender.get("title")
                            or "Awarded Contract"
                        ),
                        "entity": buyer,
                        "region": str(award.get("region", "National")),
                        "vendor": vendor,
                        "procurement_type": proc_type,
                        "procurement_method": method,
                        "item_category": str(item_desc)[:60],
                        "quantity": qty,
                        "unit_price_ghs": amount / qty if qty else amount,
                        "amount_ghs": amount,
                        "award_date": str(award.get("date", ""))[:10],
                        "source_url": source_url,
                    }
                )
        return contracts

    def ingest_bytes(
        self, raw_bytes: bytes, source_url: str, filename_hint: str = "upload.json"
    ) -> dict[str, Any]:
        """Parse and seal uploaded HTML, CSV, JSON, or OCDS bytes."""
        suffix = Path(filename_hint).suffix.lower()
        if suffix in (".html", ".htm"):
            records = self.parse_ghaneps_html(raw_bytes, source_url=source_url)
            rec_type = "html_snapshot"
        elif suffix == ".csv":
            reader = csv.DictReader(
                io.StringIO(raw_bytes.decode("utf-8", errors="replace"))
            )
            records = list(reader)
            rec_type = "csv_import"
        else:
            parsed = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(parsed, dict) and "releases" in parsed:
                records = self.parse_ocds_json(raw_bytes, source_url=source_url)
                rec_type = "ocds_json"
            else:
                records = parsed if isinstance(parsed, list) else [parsed]
                rec_type = "json_import"

        return self.store.upsert_contracts(
            records=records,
            source_url=source_url,
            raw_payload=raw_bytes,
            record_type=rec_type,
        )

    def ingest_from_ghaneps(self, url: str = GHANEPS_AWARDED_URL) -> dict[str, Any]:
        """Fetch live HTML directly from GHANEPS and seal into the evidence vault."""
        try:
            raw_html = self.fetch_url(url)
            records = self.parse_ghaneps_html(raw_html, source_url=url)
            return self.store.upsert_contracts(
                records=records,
                source_url=url,
                raw_payload=raw_html,
                record_type="ghaneps_live_html",
            )
        except Exception as exc:
            self.store._log_run(
                source_url=url,
                record_type="ghaneps_live_html",
                status="ERROR",
                error_message=str(exc),
            )
            raise

    def ingest_from_file(self, file_path: str | Path) -> dict[str, Any]:
        path = Path(file_path)
        return self.ingest_bytes(
            raw_bytes=path.read_bytes(),
            source_url=f"file://{path.resolve()}",
            filename_hint=path.name,
        )

    def seed_sample_data(self) -> dict[str, Any]:
        """Opt-in demo dataset (never loaded automatically in production)."""
        sample_contracts = [
            {"contract_id": "DEMO-2026-001", "title": "Supply of 100 Solar Streetlights (DEMO)", "entity": "Cape Coast Metropolitan Assembly", "region": "Central", "vendor": "CoastLine Energy Ltd", "procurement_type": "goods", "procurement_method": "open_competitive", "item_category": "Solar Streetlight 150W", "quantity": 100, "amount_ghs": 380000, "award_date": "2026-10-02"},
            {"contract_id": "DEMO-2026-002", "title": "Supply of 120 Solar Streetlights (DEMO)", "entity": "Kumasi Metropolitan Assembly", "region": "Ashanti", "vendor": "Ashanti BrightWorks", "procurement_type": "goods", "procurement_method": "open_competitive", "item_category": "Solar Streetlight 150W", "quantity": 120, "amount_ghs": 468000, "award_date": "2026-10-08"},
            {"contract_id": "DEMO-2026-003", "title": "Supply of 80 Solar Streetlights (DEMO)", "entity": "Tamale Metropolitan Assembly", "region": "Northern", "vendor": "Savannah Solar Co", "procurement_type": "goods", "procurement_method": "open_competitive", "item_category": "Solar Streetlight 150W", "quantity": 80, "amount_ghs": 320000, "award_date": "2026-10-14"},
            {"contract_id": "DEMO-2026-004", "title": "Emergency Solar Streetlights Lot A (DEMO)", "entity": "Ga East Municipal Assembly", "region": "Greater Accra", "vendor": "Apex Horizon Supplies", "procurement_type": "goods", "procurement_method": "single_source", "item_category": "Solar Streetlight 150W", "quantity": 50, "amount_ghs": 695000, "award_date": "2026-11-03"},
            {"contract_id": "DEMO-2026-005", "title": "Office Laptops Batch 1 (DEMO)", "entity": "Ministry of Works & Demo Unit", "region": "Greater Accra", "vendor": "QuickTech Logistics GH", "procurement_type": "goods", "procurement_method": "open_competitive", "item_category": "Core i7 Office Laptop", "quantity": 40, "amount_ghs": 540000, "award_date": "2026-11-10"},
            {"contract_id": "DEMO-2026-006", "title": "Office Laptops Batch 2 (DEMO)", "entity": "Ministry of Works & Demo Unit", "region": "Greater Accra", "vendor": "QuickTech Logistics GH", "procurement_type": "goods", "procurement_method": "open_competitive", "item_category": "Core i7 Office Laptop", "quantity": 38, "amount_ghs": 513000, "award_date": "2026-11-13"},
            {"contract_id": "DEMO-2026-007", "title": "Office Laptops Batch 3 (DEMO)", "entity": "Ministry of Works & Demo Unit", "region": "Greater Accra", "vendor": "QuickTech Logistics GH", "procurement_type": "goods", "procurement_method": "open_competitive", "item_category": "Core i7 Office Laptop", "quantity": 35, "amount_ghs": 472500, "award_date": "2026-11-16"},
            {"contract_id": "DEMO-2026-008", "title": "Emergency Drainage Desilting (DEMO)", "entity": "Sekondi-Takoradi Demo Assembly", "region": "Western", "vendor": "HarbourLine Contractors", "procurement_type": "works", "procurement_method": "single_source", "item_category": "Drainage Desilting", "quantity": 1, "amount_ghs": 1200000, "award_date": "2026-09-12"},
            {"contract_id": "DEMO-2026-009", "title": "Direct Road Patching Works (DEMO)", "entity": "Sekondi-Takoradi Demo Assembly", "region": "Western", "vendor": "HarbourLine Contractors", "procurement_type": "works", "procurement_method": "single_source", "item_category": "Road Patching", "quantity": 1, "amount_ghs": 1450000, "award_date": "2026-10-05"},
            {"contract_id": "DEMO-2026-010", "title": "Classroom Block Renovation (DEMO)", "entity": "Sekondi-Takoradi Demo Assembly", "region": "Western", "vendor": "TwinCity Builders", "procurement_type": "works", "procurement_method": "open_competitive", "item_category": "School Renovation", "quantity": 1, "amount_ghs": 620000, "award_date": "2026-10-20"},
            {"contract_id": "DEMO-2026-011", "title": "Staff Laptops Procurement (DEMO)", "entity": "Ho Municipal Assembly", "region": "Volta", "vendor": "Volta Digital Systems", "procurement_type": "goods", "procurement_method": "open_competitive", "item_category": "Core i7 Office Laptop", "quantity": 25, "amount_ghs": 312500, "award_date": "2026-10-28"},
            {"contract_id": "DEMO-2026-012", "title": "IT Unit Laptops (DEMO)", "entity": "Sunyani Municipal Assembly", "region": "Bono", "vendor": "BonoTech Ltd", "procurement_type": "goods", "procurement_method": "open_competitive", "item_category": "Core i7 Office Laptop", "quantity": 20, "amount_ghs": 256000, "award_date": "2026-11-01"},
        ]
        raw_bytes = json.dumps(sample_contracts, indent=2).encode("utf-8")
        return self.store.upsert_contracts(
            records=sample_contracts,
            source_url="urn:cediwatch:demo-dataset-v1",
            raw_payload=raw_bytes,
            record_type="demo_seed",
        )


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="CediWatch Live Data Ingestor")
    ap.add_argument(
        "--db",
        default=os.environ.get("CEDIWATCH_DB_PATH", str(DEFAULT_DB_PATH)),
        help="SQLite DB path",
    )
    ap.add_argument("--live", action="store_true", help="Pull live HTML from GHANEPS")
    ap.add_argument("--url", default=GHANEPS_AWARDED_URL, help="Override portal URL")
    ap.add_argument("--file", help="Import local HTML/JSON/OCDS/CSV file")
    ap.add_argument("--export-anchor", help="Write latest SHA-256 chain anchor JSON")
    ap.add_argument("--demo", action="store_true", help="Load opt-in DEMO records")
    args = ap.parse_args()

    ingestor = LiveIngestor(args.db)
    if args.live:
        print(json.dumps(ingestor.ingest_from_ghaneps(args.url), indent=2))
    elif args.file:
        print(json.dumps(ingestor.ingest_from_file(args.file), indent=2))
    elif args.demo:
        print(json.dumps(ingestor.seed_sample_data(), indent=2))
    else:
        ap.print_help()

    if args.export_anchor:
        v = ingestor.store.ledger.verify_chain().to_dict()
        anchor_path = Path(args.export_anchor)
        anchor_path.parent.mkdir(parents=True, exist_ok=True)
        anchor_path.write_text(json.dumps(v, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote public chain anchor -> {anchor_path}")
