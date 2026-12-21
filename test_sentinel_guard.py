"""Tests for sentinel_guard. Standard library only: python -m unittest -v"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sentinel_guard import (
    ActionRefused,
    ApprovalError,
    Ledger,
    Policy,
    Risk,
    Sentinel,
    TamperDetected,
    load_or_create_key,
    mint_approval,
    read_approval,
    sha256_hex,
)


class LedgerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.key = load_or_create_key(self.dir / "k.key")
        self.path = self.dir / "log.jsonl"
        self.ledger = Ledger(self.path, key=self.key)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _three(self) -> Ledger:
        for i in range(3):
            self.ledger.append(
                action=f"step.{i}",
                risk=Risk.READ,
                why=f"reason {i}",
                evidence=[f"source-{i}"],
            )
        return self.ledger

    # -- clean ---------------------------------------------------------

    def test_empty_ledger_verifies(self) -> None:
        report = self.ledger.verify()
        self.assertTrue(report.ok, report.problems)
        self.assertEqual(report.entries_checked, 0)

    def test_chain_links_and_verifies(self) -> None:
        self._three()
        report = self.ledger.verify()
        self.assertTrue(report.ok, report.problems)
        self.assertEqual(report.entries_checked, 3)
        self.assertTrue(report.signed)
        entries = self.ledger.entries()
        self.assertEqual([e["seq"] for e in entries], [1, 2, 3])
        self.assertEqual(entries[0]["prev_hash"], "0" * 64)
        self.assertEqual(entries[1]["prev_hash"], entries[0]["hash"])

    def test_evidence_and_why_are_stored(self) -> None:
        entry = self.ledger.append(
            action="web.search",
            risk=Risk.READ,
            why="find vendors",
            evidence=["https://example.com/a", "https://example.com/b"],
        )
        self.assertEqual(entry["why"], "find vendors")
        self.assertEqual(entry["evidence"], ["https://example.com/a", "https://example.com/b"])

    # -- tampering -----------------------------------------------------

    def _rewrite(self, mutate) -> None:
        lines = self.path.read_text(encoding="utf-8").splitlines()
        entries = [json.loads(line) for line in lines]
        entries = mutate(entries)
        self.path.write_text(
            "\n".join(json.dumps(e, sort_keys=True) for e in entries) + "\n", encoding="utf-8"
        )

    def test_editing_an_entry_is_detected(self) -> None:
        self._three()

        def edit(entries):
            entries[1]["why"] = "a reason that was never given"
            return entries

        self._rewrite(edit)
        report = self.ledger.verify()
        self.assertFalse(report.ok)
        self.assertIn("altered", report.problems[0])
        self.assertIn("seq 2", report.problems[0])

    def test_editing_the_result_is_detected(self) -> None:
        self._three()

        def edit(entries):
            entries[2]["result"] = "something else happened"
            return entries

        self._rewrite(edit)
        self.assertFalse(self.ledger.verify().ok)

    def test_deleting_an_entry_is_detected(self) -> None:
        self._three()

        def drop(entries):
            return entries[:1] + entries[2:]

        self._rewrite(drop)
        report = self.ledger.verify()
        self.assertFalse(report.ok)
        self.assertTrue(any("chain broken" in p or "missing" in p for p in report.problems))

    def test_reordering_entries_is_detected(self) -> None:
        self._three()

        def swap(entries):
            entries[1], entries[2] = entries[2], entries[1]
            return entries

        self._rewrite(swap)
        self.assertFalse(self.ledger.verify().ok)

    def test_truncating_the_end_is_detected(self) -> None:
        self._three()

        def truncate(entries):
            return entries[:2]

        self._rewrite(truncate)
        report = self.ledger.verify()
        self.assertFalse(report.ok)
        self.assertIn("deleted from the end", report.problems[0])

    def test_rewriting_the_whole_chain_without_the_key_is_detected(self) -> None:
        """The strongest attack: recompute every hash. The MACs still fail."""
        self._three()

        def rewrite(entries):
            out = []
            prev = "0" * 64
            for i, entry in enumerate(entries):
                entry = dict(entry)
                entry.pop("mac", None)
                entry["why"] = f"rewritten reason {i}"
                entry["prev_hash"] = prev
                body = {k: v for k, v in entry.items() if k != "hash"}
                entry["hash"] = sha256_hex(
                    json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
                )
                prev = entry["hash"]
                out.append(entry)
            return out

        self._rewrite(rewrite)
        report = self.ledger.verify()
        self.assertFalse(report.ok)
        self.assertIn("MAC", report.problems[0])

    def test_invalid_json_line_is_reported(self) -> None:
        self._three()
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write("{not json\n")
        report = self.ledger.verify()
        self.assertFalse(report.ok)
        self.assertIn("not valid JSON", report.problems[0])

    def test_export_carries_every_entry(self) -> None:
        self._three()
        out = self.ledger.export(self.dir / "export.json")
        data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(len(data["entries"]), 3)
        self.assertTrue(data["verification"]["ok"])


class ApprovalTokenTest(unittest.TestCase):
    def setUp(self) -> None:
        self.key = load_or_create_key(Path(tempfile.mkdtemp()) / "k.key")

    def test_round_trip(self) -> None:
        token = mint_approval(self.key, "invoice.pay", ttl_seconds=60, max_amount=50, note="inv 12")
        claims = read_approval(self.key, token)
        self.assertEqual(claims["action"], "invoice.pay")
        self.assertEqual(claims["max_amount"], 50)
        self.assertEqual(claims["note"], "inv 12")

    def test_wrong_key_rejected(self) -> None:
        token = mint_approval(self.key, "invoice.pay", ttl_seconds=60)
        other = load_or_create_key(Path(tempfile.mkdtemp()) / "other.key")
        with self.assertRaises(ApprovalError):
            read_approval(other, token)

    def test_expired_rejected(self) -> None:
        token = mint_approval(self.key, "invoice.pay", ttl_seconds=1, now=1000.0)
        with self.assertRaises(ApprovalError):
            read_approval(self.key, token, now=5000.0)

    def test_tampered_body_rejected(self) -> None:
        token = mint_approval(self.key, "invoice.pay", ttl_seconds=600, max_amount=10)
        prefix, body, sig = token.split(".")
        forged = prefix + "." + body[:-2] + "AA" + "." + sig
        with self.assertRaises(ApprovalError):
            read_approval(self.key, forged)

    def test_garbage_rejected(self) -> None:
        with self.assertRaises(ApprovalError):
            read_approval(self.key, "not-a-token")


class GuardTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.sentinel = Sentinel(
            ledger_path=self.dir / "agent.log", key_path=self.dir / "agent.key"
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_allowed_action_runs_and_is_recorded(self) -> None:
        out = self.sentinel.call(
            "web.search", lambda: "ok", risk=Risk.READ, why="look something up", evidence=["url"]
        )
        self.assertEqual(out, "ok")
        entries = self.sentinel.ledger.entries()
        self.assertEqual([e["decision"] for e in entries], ["allowed", "completed"])
        self.assertEqual(entries[0]["risk"], "read")
        self.assertTrue(self.sentinel.verify().ok)

    def test_money_action_without_approval_is_refused_and_recorded(self) -> None:
        def pay() -> str:
            raise AssertionError("the guard must not run this")

        with self.assertRaises(ActionRefused) as ctx:
            self.sentinel.call("invoice.pay", pay, risk=Risk.MONEY, amount=40, why="pay invoice")
        self.assertIn("approval token", ctx.exception.reason)

        entries = self.sentinel.ledger.entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["decision"], "refused")
        self.assertEqual(entries[0]["action"], "invoice.pay")
        self.assertIn("approval token", entries[0]["reason"])
        self.assertTrue(self.sentinel.verify().ok)

    def test_outbound_action_needs_approval(self) -> None:
        with self.assertRaises(ActionRefused):
            self.sentinel.call("email.send", lambda: "sent", risk=Risk.OUTBOUND, why="reply")
        token = self.sentinel.approve("email.send", ttl_seconds=60)
        out = self.sentinel.call(
            "email.send", lambda: "sent", risk=Risk.OUTBOUND, why="reply", approval=token
        )
        self.assertEqual(out, "sent")

    def test_money_action_with_approval_runs(self) -> None:
        token = self.sentinel.approve("invoice.pay", ttl_seconds=60, max_amount=50)
        out = self.sentinel.call(
            "invoice.pay", lambda: "paid", risk=Risk.MONEY, amount=40, why="pay invoice", approval=token
        )
        self.assertEqual(out, "paid")
        entries = self.sentinel.ledger.entries()
        self.assertEqual(entries[0]["decision"], "allowed")
        self.assertIsNotNone(entries[0]["approval"])
        self.assertEqual(entries[0]["approval"]["max_amount"], 50)

    def test_token_is_single_use(self) -> None:
        token = self.sentinel.approve("invoice.pay", ttl_seconds=60)
        self.sentinel.call("invoice.pay", lambda: "paid", risk=Risk.MONEY, why="first", approval=token)
        with self.assertRaises(ActionRefused) as ctx:
            self.sentinel.call("invoice.pay", lambda: "paid", risk=Risk.MONEY, why="second", approval=token)
        self.assertIn("already been used", ctx.exception.reason)

    def test_token_bound_to_action_name(self) -> None:
        token = self.sentinel.approve("invoice.pay", ttl_seconds=60)
        with self.assertRaises(ActionRefused) as ctx:
            self.sentinel.call("wallet.transfer", lambda: "x", risk=Risk.MONEY, why="other", approval=token)
        self.assertIn("not", ctx.exception.reason)

    def test_amount_over_ceiling_refused(self) -> None:
        token = self.sentinel.approve("invoice.pay", ttl_seconds=60, max_amount=50)
        with self.assertRaises(ActionRefused) as ctx:
            self.sentinel.call(
                "invoice.pay", lambda: "paid", risk=Risk.MONEY, amount=500, why="too much", approval=token
            )
        self.assertIn("exceeds", ctx.exception.reason)

    def test_expired_token_refused(self) -> None:
        # mint directly with a past timestamp: the CLI cannot produce this
        token = mint_approval(self.sentinel.key, "invoice.pay", ttl_seconds=10, now=1000.0)
        with self.assertRaises(ActionRefused) as ctx:
            self.sentinel.call("invoice.pay", lambda: "x", risk=Risk.MONEY, why="late", approval=token)
        self.assertIn("expired", ctx.exception.reason)

    def test_forged_token_refused(self) -> None:
        with self.assertRaises(ActionRefused):
            self.sentinel.call(
                "invoice.pay", lambda: "x", risk=Risk.MONEY, why="forged", approval="sg1.abc.def"
            )

    def test_failed_action_is_recorded_and_raised(self) -> None:
        def boom() -> None:
            raise RuntimeError("the site was down")

        with self.assertRaises(RuntimeError):
            self.sentinel.call("web.fetch", boom, risk=Risk.READ, why="fetch a page")
        entries = self.sentinel.ledger.entries()
        self.assertEqual(entries[-1]["decision"], "failed")
        self.assertIn("the site was down", entries[-1]["reason"])
        self.assertEqual(entries[-1]["ref"], entries[0]["seq"])
        self.assertTrue(self.sentinel.verify().ok)

    def test_why_is_required(self) -> None:
        with self.assertRaises(ValueError):
            self.sentinel.call("web.search", lambda: "x", risk=Risk.READ, why="  ")

    def test_decorator_form(self) -> None:
        @self.sentinel.action("email.send", risk=Risk.OUTBOUND, why="reply to a customer")
        def send(to: str, body: str) -> str:
            return f"sent to {to}"

        with self.assertRaises(ActionRefused):
            send("a@example.com", "hi")
        token = self.sentinel.approve("email.send", ttl_seconds=60)
        self.assertEqual(send("a@example.com", "hi", approval=token), "sent to a@example.com")

    def test_custom_policy_can_require_more(self) -> None:
        strict = Sentinel(
            ledger_path=self.dir / "strict.log",
            key_path=self.dir / "strict.key",
            policy=Policy(approval_required=frozenset({Risk.MONEY, Risk.OUTBOUND, Risk.DESTRUCTIVE})),
        )
        with self.assertRaises(ActionRefused):
            strict.call("files.delete", lambda: "gone", risk=Risk.DESTRUCTIVE, why="cleanup")

    def test_verification_survives_a_new_process(self) -> None:
        self.sentinel.call("web.search", lambda: "ok", risk=Risk.READ, why="one")
        reopened = Sentinel(
            ledger_path=self.dir / "agent.log", key_path=self.dir / "agent.key", create_key=False
        )
        self.assertTrue(reopened.verify().ok)
        reopened.call("web.search", lambda: "ok", risk=Risk.READ, why="two")
        self.assertEqual(len(reopened.ledger.entries()), 4)


if __name__ == "__main__":
    unittest.main()
