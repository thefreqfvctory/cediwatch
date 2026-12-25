"""CediWatch Automated Forensic Auditing Engine (detector.py).

Runs statistical anomaly and risk-indicator rules over normalized Ghanaian
public procurement contract awards:
1. Price Inflation       — compares unit prices against national medians (MAD/ratio).
2. Contract Splitting    — catches clustered awards to the same vendor within N days
                           individually below a PPA approval ceiling but collectively
                           exceeding it (e.g., GH¢800,000 for goods).
3. Sole-Source Monopolies — flags vendors capturing an abnormal share of
                           non-competitive / single-source spend at an entity.
4. Rapid Repeat Awards   — spots consecutive awards (same entity + same vendor
                           within 48 hours, or identical-amount bursts) even when
                           below approval thresholds, so journalists can check for
                           separate lots vs. duplicate entries.
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Iterable, Optional

DEFAULT_THRESHOLDS_GHS: dict[str, float] = {
    "goods": 800_000.0,
    "services": 5_000_000.0,
    "works": 15_000_000.0,
}

SOLE_SOURCE_LABELS = {
    "single-source",
    "single source",
    "sole-source",
    "sole source",
    "direct procurement",
    "single_source",
}


@dataclass
class AuditAlert:
    rule: str                  # PRICE_INFLATION | CONTRACT_SPLITTING | SOLE_SOURCE_MONOPOLY | RAPID_REPEAT_AWARD
    severity: str              # CRITICAL | HIGH | MEDIUM
    entity: str
    vendor: str
    region: str
    amount_ghs: float
    summary: str
    evidence_hashes: list[str] = field(default_factory=list)
    contract_ids: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    detected_date: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_datetime(date_str: str) -> Optional[datetime]:
    """Parse GHANEPS timestamps (including YYYY/MM/DD HH:MM:SS) and ISO dates."""
    if not date_str:
        return None
    raw = date_str.strip()
    for fmt in (
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
        "%Y/%m/%d",
        "%Y-%m-%d",
        "%d/%m/%Y",
        "%d-%m-%Y",
    ):
        try:
            return datetime.strptime(raw[: len(fmt) + 2].strip(), fmt)
        except ValueError:
            continue
    # Fallback to first 10 chars (date only)
    date_only = raw[:10]
    for fmt in ("%Y/%m/%d", "%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y"):
        try:
            return datetime.strptime(date_only, fmt)
        except ValueError:
            continue
    return None


def _is_sole_source(method: str) -> bool:
    return (method or "").strip().lower() in SOLE_SOURCE_LABELS


def _normalize_category(category: str) -> str:
    cat = (category or "goods").strip().lower()
    if "work" in cat or "construct" in cat or "road" in cat:
        return "works"
    if "service" in cat or "consult" in cat:
        return "services"
    return "goods"


def _severity_from_ratio(ratio: float) -> str:
    if ratio >= 2.5:
        return "CRITICAL"
    if ratio >= 1.8:
        return "HIGH"
    return "MEDIUM"


class ForensicDetector:
    """Stateless forensic auditor over a list of contract award dicts."""

    def __init__(
        self,
        thresholds_ghs: Optional[dict[str, float]] = None,
        price_ratio_threshold: float = 1.6,
        modified_z_threshold: float = 3.5,
        split_window_days: int = 14,
        rapid_repeat_hours: float = 48.0,
        sole_source_share_threshold: float = 0.40,
        sole_source_min_awards: int = 2,
    ) -> None:
        self.thresholds_ghs = dict(DEFAULT_THRESHOLDS_GHS)
        if thresholds_ghs:
            self.thresholds_ghs.update(thresholds_ghs)
        self.price_ratio_threshold = price_ratio_threshold
        self.modified_z_threshold = modified_z_threshold
        self.split_window_days = split_window_days
        self.rapid_repeat_hours = rapid_repeat_hours
        self.sole_source_share_threshold = sole_source_share_threshold
        self.sole_source_min_awards = sole_source_min_awards

    def audit(self, contracts: Iterable[dict[str, Any]]) -> list[AuditAlert]:
        records = list(contracts)
        alerts: list[AuditAlert] = []
        alerts.extend(self.detect_price_inflation(records))
        alerts.extend(self.detect_contract_splitting(records))
        alerts.extend(self.detect_sole_source_monopolies(records))
        alerts.extend(self.detect_rapid_repeat_awards(records))

        severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
        alerts.sort(
            key=lambda a: (severity_rank.get(a.severity, 3), -float(a.amount_ghs))
        )
        return alerts

    def detect_price_inflation(self, contracts: list[dict[str, Any]]) -> list[AuditAlert]:
        by_item: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for c in contracts:
            item_key = (c.get("item_category") or "").strip().lower()
            qty = float(c.get("quantity") or 0)
            amount = float(c.get("amount_ghs") or 0)
            unit_price = c.get("unit_price_ghs")
            if unit_price is None and qty > 0 and amount > 0:
                unit_price = amount / qty
            if item_key and unit_price is not None and float(unit_price) > 0:
                enriched = dict(c)
                enriched["_unit_price"] = float(unit_price)
                by_item[item_key].append(enriched)

        alerts: list[AuditAlert] = []
        for item_key, group in by_item.items():
            if len(group) < 3:
                continue
            prices = [g["_unit_price"] for g in group]
            median_price = statistics.median(prices)
            if median_price <= 0:
                continue
            mad = statistics.median([abs(p - median_price) for p in prices])

            for c in group:
                up = c["_unit_price"]
                ratio = up / median_price
                mod_z = (0.6745 * (up - median_price) / mad) if mad > 0 else 0.0
                if ratio >= self.price_ratio_threshold or (
                    mad > 0 and mod_z >= self.modified_z_threshold and ratio > 1.25
                ):
                    pct_above = (ratio - 1.0) * 100.0
                    est_overpay = max(0.0, (up - median_price) * float(c.get("quantity") or 1))
                    alerts.append(
                        AuditAlert(
                            rule="PRICE_INFLATION",
                            severity=_severity_from_ratio(ratio),
                            entity=str(c.get("entity", "Unknown Entity")),
                            vendor=str(c.get("vendor", "Unknown Vendor")),
                            region=str(c.get("region", "Unknown")),
                            amount_ghs=round(float(c.get("amount_ghs") or 0), 2),
                            summary=(
                                f"Paid GH¢{up:,.2f}/unit for '{c.get('item_category')}' "
                                f"vs. national median GH¢{median_price:,.2f} "
                                f"(+{pct_above:.0f}%, est. GH¢{est_overpay:,.0f} excess)."
                            ),
                            evidence_hashes=[str(c["evidence_hash"])] if c.get("evidence_hash") else [],
                            contract_ids=[str(c.get("contract_id", ""))],
                            metrics={
                                "unit_price_ghs": round(up, 2),
                                "national_median_ghs": round(median_price, 2),
                                "ratio_to_median": round(ratio, 2),
                                "modified_z_score": round(mod_z, 2),
                                "estimated_excess_ghs": round(est_overpay, 2),
                                "sample_size": len(group),
                            },
                            detected_date=str(c.get("award_date", "")),
                        )
                    )
        return alerts

    def detect_contract_splitting(self, contracts: list[dict[str, Any]]) -> list[AuditAlert]:
        grouped: dict[tuple[str, str, str], list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)
        for c in contracts:
            dt = _parse_datetime(str(c.get("award_date", "")))
            if dt is None:
                continue
            entity = str(c.get("entity", "")).strip()
            vendor = str(c.get("vendor", "")).strip()
            norm_cat = _normalize_category(str(c.get("procurement_type", "goods")))
            amount = float(c.get("amount_ghs") or 0)
            threshold = self.thresholds_ghs[norm_cat]
            if entity and vendor and 0 < amount < threshold:
                grouped[(entity, vendor, norm_cat)].append((dt, c))

        alerts: list[AuditAlert] = []
        for (entity, vendor, norm_cat), items in grouped.items():
            if len(items) < 2:
                continue
            items.sort(key=lambda x: x[0])
            threshold = self.thresholds_ghs[norm_cat]

            visited_ids: set[str] = set()
            for i in range(len(items)):
                start_dt = items[i][0]
                window_records = [
                    rec
                    for dt, rec in items[i:]
                    if (dt - start_dt).days <= self.split_window_days
                ]
                if len(window_records) < 2:
                    continue
                total = sum(float(r.get("amount_ghs") or 0) for r in window_records)
                ids = [str(r.get("contract_id", "")) for r in window_records]
                if total > threshold and not all(cid in visited_ids for cid in ids):
                    visited_ids.update(ids)
                    end_dt = max(_parse_datetime(str(r.get("award_date", ""))) for r in window_records)
                    span_days = (end_dt - start_dt).days
                    ratio = total / threshold
                    alerts.append(
                        AuditAlert(
                            rule="CONTRACT_SPLITTING",
                            severity="CRITICAL" if ratio >= 1.75 else "HIGH",
                            entity=entity,
                            vendor=vendor,
                            region=str(window_records[0].get("region", "Unknown")),
                            amount_ghs=round(total, 2),
                            summary=(
                                f"{len(window_records)} {norm_cat} contracts awarded "
                                f"within {span_days} day(s) individually under "
                                f"GH¢{threshold:,.0f} but totaling GH¢{total:,.2f} "
                                f"({ratio:.2f}x the approval threshold)."
                            ),
                            evidence_hashes=sorted({str(r["evidence_hash"]) for r in window_records if r.get("evidence_hash")}),
                            contract_ids=ids,
                            metrics={
                                "contract_count": len(window_records),
                                "window_days": span_days,
                                "threshold_ghs": threshold,
                                "combined_total_ghs": round(total, 2),
                                "ratio_to_threshold": round(ratio, 2),
                                "procurement_type": norm_cat,
                            },
                            detected_date=start_dt.strftime("%Y-%m-%d"),
                        )
                    )
        return alerts

    def detect_rapid_repeat_awards(self, contracts: list[dict[str, Any]]) -> list[AuditAlert]:
        """Flag 2+ awards to the same vendor at the same entity within 48 hours (even below threshold)."""
        grouped: dict[tuple[str, str], list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)
        for c in contracts:
            dt = _parse_datetime(str(c.get("award_date", "")))
            entity = str(c.get("entity", "")).strip()
            vendor = str(c.get("vendor", "")).strip()
            amount = float(c.get("amount_ghs") or 0)
            if dt and entity and vendor and amount > 0:
                grouped[(entity, vendor)].append((dt, c))

        alerts: list[AuditAlert] = []
        for (entity, vendor), items in grouped.items():
            if len(items) < 2:
                continue
            items.sort(key=lambda x: x[0])
            visited_ids: set[str] = set()
            for i in range(len(items)):
                start_dt = items[i][0]
                cluster = [
                    (dt, rec)
                    for dt, rec in items[i:]
                    if (dt - start_dt).total_seconds() <= self.rapid_repeat_hours * 3600
                ]
                if len(cluster) < 2:
                    continue
                ids = [str(r.get("contract_id", "")) for _, r in cluster]
                if all(cid in visited_ids for cid in ids):
                    continue
                visited_ids.update(ids)
                end_dt = cluster[-1][0]
                span_sec = int((end_dt - start_dt).total_seconds())
                amounts = [round(float(r.get("amount_ghs") or 0), 2) for _, r in cluster]
                total = sum(amounts)
                identical = len(set(amounts)) == 1
                span_label = (
                    f"{span_sec} second(s)"
                    if span_sec < 120
                    else (
                        f"{span_sec // 60} minute(s)"
                        if span_sec < 7200
                        else f"{span_sec / 3600:.1f} hour(s)"
                    )
                )
                extra = " with identical contract amounts" if identical else ""
                alerts.append(
                    AuditAlert(
                        rule="RAPID_REPEAT_AWARD",
                        severity="MEDIUM",
                        entity=entity,
                        vendor=vendor,
                        region=str(cluster[0][1].get("region", "Unknown")),
                        amount_ghs=round(total, 2),
                        summary=(
                            f"{len(cluster)} consecutive awards recorded within {span_label}{extra}, "
                            f"totaling GH¢{total:,.2f}. Verify whether these are distinct lots "
                            f"or duplicate portal entries."
                        ),
                        evidence_hashes=sorted({str(r["evidence_hash"]) for _, r in cluster if r.get("evidence_hash")}),
                        contract_ids=ids,
                        metrics={
                            "award_count": len(cluster),
                            "span_seconds": span_sec,
                            "identical_amounts": identical,
                            "individual_amounts_ghs": amounts,
                        },
                        detected_date=start_dt.strftime("%Y-%m-%d"),
                    )
                )
        return alerts

    def detect_sole_source_monopolies(self, contracts: list[dict[str, Any]]) -> list[AuditAlert]:
        entity_total_spend: dict[str, float] = defaultdict(float)
        entity_sole_spend: dict[str, float] = defaultdict(float)
        vendor_sole_records: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        entity_region: dict[str, str] = {}

        for c in contracts:
            entity = str(c.get("entity", "")).strip()
            vendor = str(c.get("vendor", "")).strip()
            amount = float(c.get("amount_ghs") or 0)
            if not entity or not vendor or amount <= 0:
                continue
            entity_region.setdefault(entity, str(c.get("region", "Unknown")))
            entity_total_spend[entity] += amount
            if _is_sole_source(str(c.get("procurement_method", ""))):
                entity_sole_spend[entity] += amount
                vendor_sole_records[(entity, vendor)].append(c)

        alerts: list[AuditAlert] = []
        for (entity, vendor), recs in vendor_sole_records.items():
            if len(recs) < self.sole_source_min_awards:
                continue
            vendor_sole_total = sum(float(r.get("amount_ghs") or 0) for r in recs)
            total_sole = entity_sole_spend[entity]
            total_all = entity_total_spend[entity]
            share_of_sole = vendor_sole_total / total_sole if total_sole > 0 else 0.0
            share_of_all = vendor_sole_total / total_all if total_all > 0 else 0.0

            if share_of_sole >= self.sole_source_share_threshold and share_of_all >= 0.25:
                latest_date = max(str(r.get("award_date", "")) for r in recs)
                severity = "CRITICAL" if share_of_all >= 0.55 else "HIGH"
                alerts.append(
                    AuditAlert(
                        rule="SOLE_SOURCE_MONOPOLY",
                        severity=severity,
                        entity=entity,
                        vendor=vendor,
                        region=entity_region.get(entity, "Unknown"),
                        amount_ghs=round(vendor_sole_total, 2),
                        summary=(
                            f"Captured {share_of_sole * 100:.0f}% of sole-source funds "
                            f"({share_of_all * 100:.0f}% of total tracked spend) across "
                            f"{len(recs)} non-competitive awards totaling "
                            f"GH¢{vendor_sole_total:,.2f}."
                        ),
                        evidence_hashes=sorted({str(r["evidence_hash"]) for r in recs if r.get("evidence_hash")}),
                        contract_ids=[str(r.get("contract_id", "")) for r in recs],
                        metrics={
                            "sole_source_award_count": len(recs),
                            "share_of_sole_source_pct": round(share_of_sole * 100, 1),
                            "share_of_total_spend_pct": round(share_of_all * 100, 1),
                            "entity_total_spend_ghs": round(total_all, 2),
                        },
                        detected_date=latest_date,
                    )
                )
        return alerts