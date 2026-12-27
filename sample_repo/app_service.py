"""Service layer invoking all three near-duplicate pricing helpers."""

from __future__ import annotations

import xml.etree.ElementTree as ET  # Intentionally unused import for DeadCodeMap demo

from billing import calculate_discounted_price
from checkout import compute_order_total
from legacy_orders import calc_legacy_discount


def price_invoice_line(price: float, qty: int, discount: float) -> float:
    return calculate_discounted_price(price, qty, discount, True)


def price_checkout_cart(price: float, qty: int, discount: float) -> float:
    return compute_order_total(price, qty, discount, False)


def price_legacy_batch(price: float, qty: int, discount: float) -> float:
    return calc_legacy_discount(price, qty, discount)


def resolve_formatter(registry: object, formatter_name: str):
    """Dynamic lookup triggers DeadCodeMap manual-check caveat."""
    return getattr(registry, formatter_name, None)