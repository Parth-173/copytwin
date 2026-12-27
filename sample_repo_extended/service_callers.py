"""Service layer invoking shipping and GST clones, plus dead-code probes."""

from __future__ import annotations

import csv  # Intentionally unused import for DeadCodeMap

from shipping_legacy import legacy_parcel_rate
from shipping_v1 import calculate_shipping_fee
from shipping_v2 import compute_delivery_charge
from tax_india_type2 import calc_invoice_gst
from tax_india_v1 import compute_gst_breakdown


# Trivial 1-line wrappers (<20 CopyTwin tokens) should NOT form a cluster
def quote_standard_shipping(weight_kg: float, subtotal: float, express: bool = False) -> float:
    return calculate_shipping_fee(weight_kg, subtotal, express)


def quote_marketplace_shipping(weight_kg: float, subtotal: float, express: bool = False) -> float:
    return compute_delivery_charge(weight_kg, subtotal, express)


def quote_legacy_shipping(weight_kg: float, subtotal: float, express: bool = False) -> float:
    return legacy_parcel_rate(weight_kg, subtotal, express)


def build_retail_invoice(amount: float, rate_pct: float) -> dict[str, float]:
    return compute_gst_breakdown(amount, rate_pct, False)


def build_b2b_invoice(amount: float, rate_pct: float) -> dict[str, float]:
    return calc_invoice_gst(amount, rate_pct, True)


def resolve_handler(registry: object, handler_name: str):
    """Dynamic getattr triggers DeadCodeMap manual-check caveat."""
    return getattr(registry, handler_name, None)


def obsolete_tax_helper(value: float) -> float:
    """Unused standalone helper for DeadCodeMap detection."""
    return round(value * 0.18, 2)
