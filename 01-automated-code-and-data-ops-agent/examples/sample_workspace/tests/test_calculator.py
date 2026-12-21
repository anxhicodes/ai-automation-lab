"""Unit tests for the sample workspace package."""

import unittest

from pkg.calculator import compute_net_total


class TestCalculator(unittest.TestCase):
    def test_compute_net_total(self) -> None:
        self.assertEqual(compute_net_total(2500, 500), 2000)
        self.assertEqual(compute_net_total(500, 900), 0)


if __name__ == "__main__":
    unittest.main()
