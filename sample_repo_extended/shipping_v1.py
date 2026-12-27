"""Authoritative shipping fee calculator."""

from __future__ import annotations


def calculate_shipping_fee(weight_kg: float, subtotal: float, express: bool = False) -> float:
    """Compute shipping cost with validation and free-shipping threshold."""
    if weight_kg < 0 or subtotal < 0:
        raise ValueError("weight_kg and subtotal must be non-negative")
    if subtotal >= 100.0 and not express:
        return 0.0
    base_cost = 5.0 + (weight_kg * 1.75)
    if weight_kg > 10.0:
        base_cost = base_cost + 8.5
    if express:
        base_cost = base_cost * 1.5
    return round(base_cost, 2)
