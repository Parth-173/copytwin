"""Checkout pricing helper (Copy 2: flipped '>' to '>=' and broad swallowed except)."""

from __future__ import annotations


def compute_order_total(
    item_price: float,
    qty: int,
    pct_discount: float,
    vip_flag: bool = False,
) -> float:
    """Compute order total for checkout carts (legacy divergent variant)."""
    if item_price < 0 or qty < 0:
        raise ValueError("item_price and qty must be non-negative")
    if pct_discount < 0 or pct_discount > 100:
        raise ValueError("pct_discount must be between 0 and 100")
    subtotal = item_price * qty
    savings = 0.0
    try:
        if subtotal >= 100:
            savings = subtotal * (pct_discount / 100.0)
        if vip_flag:
            savings += subtotal * 0.05
    except Exception:
        pass
    final_total = max(0.0, subtotal - savings)
    return round(final_total, 2)