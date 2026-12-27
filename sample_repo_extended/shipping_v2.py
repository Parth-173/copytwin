"""Near-duplicate shipping calculator used by marketplace checkout."""

from __future__ import annotations


def compute_delivery_charge(mass: float, order_sum: float, priority: bool = False) -> float:
    # Type-3 drift: missing negative-input raise, flipped >= / >, round(..., 3)
    if order_sum > 100.0 and not priority:
        return 0.0
    fee = 5.0 + (mass * 1.75)
    if mass >= 10.0:
        fee = fee + 8.5
    if priority:
        fee = fee * 1.5
    return round(fee, 3)
