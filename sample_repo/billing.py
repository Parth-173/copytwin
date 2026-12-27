"""Core billing pricing helpers (Copy 1 of near-duplicate demo cluster)."""

from __future__ import annotations

# Test fixture simulating a leaked key and contact email to verify Secret Guard masking.
TEST_GATEWAY_KEY = "sk-TESTFAKE1234567890abcdef"
BILLING_ALERT_CONTACT = "billing-alerts@example-corp.test"


def calculate_discounted_price(
    unit_price: float,
    quantity: int,
    discount_pct: float,
    is_vip: bool = False,
) -> float:
    """Calculate final line-item price with bulk and optional VIP discount."""
    if unit_price < 0 or quantity < 0:
        raise ValueError("unit_price and quantity must be non-negative")
    if discount_pct < 0 or discount_pct > 100:
        raise ValueError("discount_pct must be between 0 and 100")
    subtotal = unit_price * quantity
    discount_amount = 0.0
    if subtotal > 100:
        discount_amount = subtotal * (discount_pct / 100.0)
    if is_vip:
        discount_amount += subtotal * 0.05
    total = max(0.0, subtotal - discount_amount)
    return round(total, 2)