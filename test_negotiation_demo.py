"""Tests for the negotiation demo. Standard library only: python -m unittest -v"""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import negotiation_demo as nd
from sentinel_guard import ActionRefused


def quiet(fn, *args, **kwargs):
    """Run something that prints a transcript without polluting test output."""
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


class NegotiationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="negotiation-test-"))
        self.channel = nd.Channel()
        self.seller = nd.Seller(self.dir, ask=520.0, floor=310.0)
        self.buyer = nd.Buyer(self.dir, opening=240.0, budget=430.0)

    def test_it_converges_inside_both_limits(self) -> None:
        price, rounds = quiet(nd.negotiate, self.seller, self.buyer, self.channel)
        self.assertIsNotNone(price)
        self.assertGreaterEqual(price, 310.0, "below the seller's floor")
        self.assertLessEqual(price, 430.0, "above the buyer's budget")
        self.assertLessEqual(rounds, 8)
        self.assertGreaterEqual(rounds, 1)

    def test_each_round_is_two_messages(self) -> None:
        price, rounds = quiet(nd.negotiate, self.seller, self.buyer, self.channel)
        self.assertGreaterEqual(self.channel.count, rounds * 2 - 1)
        self.assertLessEqual(self.channel.count, rounds * 2)

    def test_every_message_lands_in_a_ledger(self) -> None:
        price, rounds = quiet(nd.negotiate, self.seller, self.buyer, self.channel)
        # each message is two entries: the intent (allowed) and the outcome (completed)
        self.assertEqual(len(self.buyer.sentinel.ledger.entries()), rounds * 2)
        self.assertIn(len(self.seller.sentinel.ledger.entries()), (rounds * 2 - 2, rounds * 2))
        self.assertTrue(self.buyer.sentinel.verify().ok)
        self.assertTrue(self.seller.sentinel.verify().ok)

    def test_payment_without_approval_is_refused_and_recorded(self) -> None:
        with self.assertRaises(ActionRefused):
            self.buyer.pay(311.85, approval=None)
        last = self.buyer.sentinel.ledger.entries()[-1]
        self.assertEqual(last["decision"], "refused")
        self.assertEqual(last["risk"], "money")
        self.assertTrue(self.buyer.sentinel.verify().ok)

    def test_payment_with_approval_runs(self) -> None:
        token = self.buyer.sentinel.approve("payment.transfer", ttl_seconds=60, max_amount=400)
        result = self.buyer.pay(311.85, approval=token)
        self.assertIn("paid 311.85", result)
        decisions = [e["decision"] for e in self.buyer.sentinel.ledger.entries()]
        self.assertEqual(decisions, ["allowed", "completed"])

    def test_a_cheaper_ceiling_blocks_a_dearer_deal(self) -> None:
        token = self.buyer.sentinel.approve("payment.transfer", ttl_seconds=60, max_amount=200)
        with self.assertRaises(ActionRefused):
            self.buyer.pay(311.85, approval=token)

    def test_the_same_token_cannot_pay_twice(self) -> None:
        token = self.buyer.sentinel.approve("payment.transfer", ttl_seconds=60, max_amount=400)
        self.buyer.pay(311.85, approval=token)
        with self.assertRaises(ActionRefused):
            self.buyer.pay(311.85, approval=token)


if __name__ == "__main__":
    unittest.main()
