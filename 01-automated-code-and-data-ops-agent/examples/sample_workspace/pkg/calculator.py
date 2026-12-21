"""Sample domain utility inside the demo workspace."""


def compute_net_total(subtotal_cents: int, discount_cents: int = 0) -> int:
    """Return non-negative net total in integer cents."""
    if subtotal_cents < 0 or discount_cents < 0:
        raise ValueError("Monetary amounts must be non-negative.")
    return max(0, subtotal_cents - discount_cents)
