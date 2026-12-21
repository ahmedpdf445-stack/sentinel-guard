"""A five-step demo of sentinel_guard, on a throwaway ledger.

Run it:

    python3 demo.py

It shows an allowed action, a refused money action, the same money action
with a human approval, a clean verification, and then a dirty one after
somebody edits the log by hand.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from sentinel_guard import ActionRefused, Sentinel, Risk


def rule(title: str) -> None:
    print(f"\n{title}\n{'-' * len(title)}")


def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="sentinel-demo-"))
    ledger_path = workdir / "agent.log"
    sentinel = Sentinel(ledger_path=ledger_path, key_path=workdir / "agent.key")

    rule("1. An allowed action: reading a page")
    summary = sentinel.call(
        "web.search",
        lambda: "3 suppliers found",
        risk=Risk.READ,
        why="find suppliers for the first product",
        evidence=["https://example.com/suppliers"],
    )
    print(f"ran, result: {summary!r}")

    rule("2. A money action with no approval: refused, and recorded")
    try:
        sentinel.call(
            "invoice.pay",
            lambda: (_ for _ in ()).throw(AssertionError("this must never run")),
            risk=Risk.MONEY,
            amount=40,
            why="pay invoice 12",
            target="invoice-12",
        )
    except ActionRefused as exc:
        print(f"refused: {exc.reason}")

    rule("3. The same action, with a token the human minted")
    token = sentinel.approve("invoice.pay", ttl_seconds=600, max_amount=50, note="invoice 12 is real")
    print(f"human token: {token[:38]}... (single use, capped at 50)")
    paid = sentinel.call(
        "invoice.pay",
        lambda: "paid 40",
        risk=Risk.MONEY,
        amount=40,
        why="pay invoice 12",
        target="invoice-12",
        approval=token,
    )
    print(f"ran, result: {paid!r}")

    rule("4. Verify the log as it stands")
    report = sentinel.verify()
    print(report.summary())

    rule("5. Somebody edits the log by hand, then we verify again")
    lines = ledger_path.read_text(encoding="utf-8").splitlines()
    entries = [json.loads(line) for line in lines]
    original = entries[1]["why"]
    entries[1]["why"] = "pay invoice 12 (this is not what the agent said)"
    ledger_path.write_text("\n".join(json.dumps(e, sort_keys=True) for e in entries) + "\n", encoding="utf-8")
    print(f"entry #2 'why' changed from {original!r} to {entries[1]['why']!r}")

    dirty = sentinel.verify()
    print(dirty.summary())
    for problem in dirty.problems:
        print(f"  - {problem}")

    print(f"\nfull ledger: {ledger_path}")
    print("(it is a throwaway directory; delete it whenever)")
    return 0 if report.ok and not dirty.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
