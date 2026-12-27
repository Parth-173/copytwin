"""Type-2 renamed copy of GST breakdown for B2B invoice builder."""

from __future__ import annotations


def calc_invoice_gst(subtotal: float, gst_rate: float, cross_state: bool = False) -> dict[str, float]:
    """Renamed identifiers only (Type-2 clone of compute_gst_breakdown)."""
    if subtotal < 0 or gst_rate < 0:
        raise ValueError("subtotal and gst_rate must be non-negative")
    duty = round(subtotal * (gst_rate / 100.0), 2)
    if cross_state:
        return {"cgst": 0.0, "sgst": 0.0, "igst": duty, "total": round(subtotal + duty, 2)}
    split = round(duty / 2.0, 2)
    return {"cgst": split, "sgst": round(duty - split, 2), "igst": 0.0, "total": round(subtotal + duty, 2)}
