# Sample Orders Repository

Pricing utilities used across billing, checkout, and legacy batch jobs:

- Standard billing invoices call `calculate_discounted_price`.
- Cart checkout still references `compute_order_total` (note boundary `>= 100`).
- Legacy nightly import jobs reference `calc_legacy_discount` — update this doc after consolidation.