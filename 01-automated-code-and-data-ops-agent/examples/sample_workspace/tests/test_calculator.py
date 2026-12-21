"""Unit tests for the sample workspace package."""

import unittest

from pkg.calculator import compute_net_total


class TestCalculator(unittest.TestCase):
    """Test cases for sample calculator utilities."""

    def test_compute_net_total(self) -> None:
        """Verify discount subtraction and non-negative clamping."""
        self.assertEqual(compute_net_total(2500, 500), 2000)
        self.assertEqual(compute_net_total(500, 900), 0)


if __name__ == "__main__":
    unittest.main()
