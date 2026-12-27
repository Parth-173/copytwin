"""Type-1 exact copy of GST breakdown (comments/whitespace only differ)."""

from __future__ import annotations


def compute_gst_breakdown(amount: float, rate_pct: float, interstate: bool = False) -> dict[str, float]:
    # Exact duplicate body with extra comment and spacing
    if amount < 0 or rate_pct < 0:
        raise ValueError("amount and rate_pct must be non-negative")

    tax = round(amount * (rate_pct / 100.0), 2)
    if interstate:
        return {"cgst": 0.0, "sgst": 0.0, "igst": tax, "total": round(amount + tax, 2)}

    half = round(tax / 2.0, 2)
    return {"cgst": half, "sgst": round(tax - half, 2), "igst": 0.0, "total": round(amount + tax, 2)}
