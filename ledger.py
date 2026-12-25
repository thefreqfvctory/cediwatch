"""CediWatch Tamper-Proof Evidence Vault (ledger.py).

Implements an append-only SQLite ledger where every captured government portal
snapshot (HTML, JSON, PDF, or normalized award record) is hashed with SHA-256
and cryptographically chained to the previous block.

If any byte of a stored record, metadata field, or captured payload is later
altered or deleted, `verify_chain()` immediately detects and reports the exact
block index and mismatch.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

GENESIS_PREV_HASH = "0" * 64
DEFAULT_DB_PATH = Path("cediwatch.db")


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    """Serialize an object deterministically for reproducible hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_block_hash(
    block_index: int,
    timestamp_utc: str,
    source_url: str,
    record_type: str,
    payload_sha256: str,
    metadata_json: str,
    prev_hash: str,
) -> str:
    """Compute the SHA-256 hash sealing a ledger block."""
    body = canonical_json(
        {
            "block_index": block_index,
            "timestamp_utc": timestamp_utc,
            "source_url": source_url,
            "record_type": record_type,
            "payload_sha256": payload_sha256,
            "metadata_json": metadata_json,
            "prev_hash": prev_hash,
        }
    )
    return sha256_bytes(body.encode("utf-8"))


@dataclass
class LedgerBlock:
    block_index: int
    timestamp_utc: str
    source_url: str
    record_type: str
    payload_sha256: str
    metadata: dict[str, Any]
    prev_hash: str
    block_hash: str
    payload_size_bytes: int


@dataclass
class ChainVerificationResult:
    is_valid: bool
    total_blocks: int
    tip_hash: str
    checked_at_utc: str
    error_block_index: Optional[int] = None
    error_reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class EvidenceLedger:
    """SQLite-backed SHA-256 hash-chained evidence vault."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS evidence_blocks (
                    block_index        INTEGER PRIMARY KEY,
                    timestamp_utc      TEXT NOT NULL,
                    source_url         TEXT NOT NULL,
                    record_type        TEXT NOT NULL,
                    payload_sha256     TEXT NOT NULL,
                    metadata_json      TEXT NOT NULL,
                    prev_hash          TEXT NOT NULL,
                    block_hash         TEXT NOT NULL UNIQUE,
                    payload_size_bytes INTEGER NOT NULL,
                    raw_payload        BLOB NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_evidence_source
                ON evidence_blocks(source_url);
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_evidence_payload_hash
                ON evidence_blocks(payload_sha256);
                """
            )

    def append(
        self,
        raw_payload: bytes,
        source_url: str,
        record_type: str = "contract_snapshot",
        metadata: Optional[dict[str, Any]] = None,
        timestamp_utc: Optional[str] = None,
    ) -> LedgerBlock:
        """Seal raw evidence bytes into the next block in the hash chain."""
        if not isinstance(raw_payload, (bytes, bytearray)):
            raise TypeError("raw_payload must be bytes")
        raw_bytes = bytes(raw_payload)
        meta_dict = metadata or {}
        meta_str = canonical_json(meta_dict)
        ts = timestamp_utc or datetime.now(timezone.utc).isoformat()
        payload_hash = sha256_bytes(raw_bytes)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                SELECT block_index, block_hash
                FROM evidence_blocks
                ORDER BY block_index DESC
                LIMIT 1;
                """
            ).fetchone()
            if row is None:
                next_index = 0
                prev_hash = GENESIS_PREV_HASH
            else:
                next_index = int(row["block_index"]) + 1
                prev_hash = str(row["block_hash"])

            block_hash = compute_block_hash(
                block_index=next_index,
                timestamp_utc=ts,
                source_url=source_url,
                record_type=record_type,
                payload_sha256=payload_hash,
                metadata_json=meta_str,
                prev_hash=prev_hash,
            )

            conn.execute(
                """
                INSERT INTO evidence_blocks (
                    block_index, timestamp_utc, source_url, record_type,
                    payload_sha256, metadata_json, prev_hash, block_hash,
                    payload_size_bytes, raw_payload
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    next_index,
                    ts,
                    source_url,
                    record_type,
                    payload_hash,
                    meta_str,
                    prev_hash,
                    block_hash,
                    len(raw_bytes),
                    sqlite3.Binary(raw_bytes),
                ),
            )
            conn.commit()

        return LedgerBlock(
            block_index=next_index,
            timestamp_utc=ts,
            source_url=source_url,
            record_type=record_type,
            payload_sha256=payload_hash,
            metadata=meta_dict,
            prev_hash=prev_hash,
            block_hash=block_hash,
            payload_size_bytes=len(raw_bytes),
        )

    def verify_chain(self) -> ChainVerificationResult:
        """Re-hash every block and payload from genesis to tip to detect tampering."""
        checked_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT block_index, timestamp_utc, source_url, record_type,
                       payload_sha256, metadata_json, prev_hash, block_hash,
                       payload_size_bytes, raw_payload
                FROM evidence_blocks
                ORDER BY block_index ASC;
                """
            ).fetchall()

        if not rows:
            return ChainVerificationResult(
                is_valid=True,
                total_blocks=0,
                tip_hash=GENESIS_PREV_HASH,
                checked_at_utc=checked_at,
            )

        expected_prev_hash = GENESIS_PREV_HASH
        for expected_idx, row in enumerate(rows):
            idx = int(row["block_index"])
            if idx != expected_idx:
                return ChainVerificationResult(
                    is_valid=False,
                    total_blocks=len(rows),
                    tip_hash=expected_prev_hash,
                    checked_at_utc=checked_at,
                    error_block_index=idx,
                    error_reason=f"Missing or out-of-order block (expected index {expected_idx}, found {idx}).",
                )

            if row["prev_hash"] != expected_prev_hash:
                return ChainVerificationResult(
                    is_valid=False,
                    total_blocks=len(rows),
                    tip_hash=expected_prev_hash,
                    checked_at_utc=checked_at,
                    error_block_index=idx,
                    error_reason=(
                        f"Broken chain link at block {idx}: prev_hash mismatch."
                    ),
                )

            raw_bytes = bytes(row["raw_payload"])
            actual_payload_hash = sha256_bytes(raw_bytes)
            if actual_payload_hash != row["payload_sha256"]:
                return ChainVerificationResult(
                    is_valid=False,
                    total_blocks=len(rows),
                    tip_hash=expected_prev_hash,
                    checked_at_utc=checked_at,
                    error_block_index=idx,
                    error_reason=(
                        f"Payload tampered at block {idx}: SHA-256 digest mismatch."
                    ),
                )

            if len(raw_bytes) != int(row["payload_size_bytes"]):
                return ChainVerificationResult(
                    is_valid=False,
                    total_blocks=len(rows),
                    tip_hash=expected_prev_hash,
                    checked_at_utc=checked_at,
                    error_block_index=idx,
                    error_reason=f"Payload size mismatch at block {idx}.",
                )

            recomputed_block_hash = compute_block_hash(
                block_index=idx,
                timestamp_utc=row["timestamp_utc"],
                source_url=row["source_url"],
                record_type=row["record_type"],
                payload_sha256=row["payload_sha256"],
                metadata_json=row["metadata_json"],
                prev_hash=row["prev_hash"],
            )
            if recomputed_block_hash != row["block_hash"]:
                return ChainVerificationResult(
                    is_valid=False,
                    total_blocks=len(rows),
                    tip_hash=expected_prev_hash,
                    checked_at_utc=checked_at,
                    error_block_index=idx,
                    error_reason=(
                        f"Block header tampered at block {idx}: block_hash mismatch."
                    ),
                )

            expected_prev_hash = str(row["block_hash"])

        return ChainVerificationResult(
            is_valid=True,
            total_blocks=len(rows),
            tip_hash=expected_prev_hash,
            checked_at_utc=checked_at,
        )

    def get_recent_blocks(self, limit: int = 25) -> list[dict[str, Any]]:
        """Return recent block headers (without raw binary payloads)."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT block_index, timestamp_utc, source_url, record_type,
                       payload_sha256, metadata_json, prev_hash, block_hash,
                       payload_size_bytes
                FROM evidence_blocks
                ORDER BY block_index DESC
                LIMIT ?;
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "block_index": int(r["block_index"]),
                "timestamp_utc": r["timestamp_utc"],
                "source_url": r["source_url"],
                "record_type": r["record_type"],
                "payload_sha256": r["payload_sha256"],
                "metadata": json.loads(r["metadata_json"]),
                "prev_hash": r["prev_hash"],
                "block_hash": r["block_hash"],
                "payload_size_bytes": int(r["payload_size_bytes"]),
            }
            for r in rows
        ]

    def export_proof(self, block_index: int) -> Optional[dict[str, Any]]:
        """Export a self-contained cryptographic proof certificate for one block."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT block_index, timestamp_utc, source_url, record_type,
                       payload_sha256, metadata_json, prev_hash, block_hash,
                       payload_size_bytes
                FROM evidence_blocks
                WHERE block_index = ?;
                """,
                (block_index,),
            ).fetchone()
        if row is None:
            return None
        return {
            "ledger": "CediWatch Evidence Vault v1",
            "algorithm": "SHA-256",
            "block_index": int(row["block_index"]),
            "timestamp_utc": row["timestamp_utc"],
            "source_url": row["source_url"],
            "record_type": row["record_type"],
            "payload_sha256": row["payload_sha256"],
            "payload_size_bytes": int(row["payload_size_bytes"]),
            "metadata": json.loads(row["metadata_json"]),
            "prev_hash": row["prev_hash"],
            "block_hash": row["block_hash"],
        }


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        vault = EvidenceLedger(Path(tmp) / "test_vault.db")
        b0 = vault.append(
            b'{"contract":"GH-2026-001","amount_ghs":420000}',
            source_url="https://www.ghaneps.gov.gh/epps/viewAllAwardedContracts.do",
            metadata={"entity": "Accra Metropolitan Assembly"},
        )
        print("Appended block 0:", b0.block_hash)
        print("Chain valid:", vault.verify_chain().to_dict())
