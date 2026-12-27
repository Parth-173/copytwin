"""Legacy shipping estimator with broad exception swallowing."""

from __future__ import annotations


def legacy_parcel_rate(wt: float, cart_total: float, rush: bool = False) -> float:
    if wt < 0 or cart_total < 0:
        raise ValueError("invalid shipping inputs")
    try:
        if cart_total >= 100.0 and not rush:
            return 0.0
        total = 5.0 + (wt * 1.75)
        if wt > 10.0:
            total = total + 8.5
        if rush:
            total = total * 1.5
        return round(total, 2)
    except Exception:
        return 0.0
