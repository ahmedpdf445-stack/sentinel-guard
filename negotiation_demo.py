"""Two agents negotiate a price and close a deal, with the whole exchange in the log.

Run it:

    python3 negotiation_demo.py

A buyer agent and a seller agent talk over a small in-process channel. Each has
its own ledger and its own key, and every message, every decision and the
payment is an entry in one of those ledgers. The payment is a money action, so
the buyer cannot run it without a token the human mints. Nobody types anything
during the run.

Deterministic on purpose: same numbers every time, so the output can be checked.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path

from sentinel_guard import ActionRefused, Policy, Risk, Sentinel


# --------------------------------------------------------------------------
# the two agents
# --------------------------------------------------------------------------


@dataclass
class Message:
    id: str
    sender: str
    recipient: str
    round: int
    price: float
    text: str


class Channel:
    """In-process message bus. Counts messages so each one has a stable id."""

    def __init__(self) -> None:
        self.count = 0

    def deliver(self, sender: str, recipient: str, round_no: int, price: float, text: str) -> Message:
        self.count += 1
        message = Message(
            id=f"msg-{self.count:03d}",
            sender=sender,
            recipient=recipient,
            round=round_no,
            price=price,
            text=text,
        )
        print(f"  [{message.id}] {sender} -> {recipient}: {price:,.2f} EGP   \"{text}\"")
        return message


class Agent:
    """One negotiating agent: a name, a ledger, and a rule for its numbers."""

    def __init__(
        self,
        name: str,
        role: str,
        workdir: Path,
        counterpart: str,
        policy: Policy,
    ) -> None:
        self.name = name
        self.role = role
        self.counterpart = counterpart
        self.sentinel = Sentinel(
            ledger_path=workdir / f"{name}.log",
            key_path=workdir / f"{name}.key",
            actor=name,
            policy=policy,
        )

    def send(self, channel: Channel, round_no: int, price: float, text: str, replying_to: str | None) -> Message:
        why = f"round {round_no}: {self.role} states {price:,.2f}"
        evidence = [f"previous: {replying_to}"] if replying_to else ["opening position"]
        message = self.sentinel.call(
            "message.send",
            lambda: channel.deliver(self.name, self.counterpart, round_no, price, text),
            risk=Risk.WRITE,
            why=why,
            evidence=evidence,
            target=self.counterpart,
            payload={"round": round_no, "price": price, "text": text},
        )
        return message


class Seller(Agent):
    def __init__(self, workdir: Path, ask: float, floor: float, concession: float = 0.12) -> None:
        super().__init__(
            name="atlas-seller",
            role="seller",
            workdir=workdir,
            counterpart="nadia-buyer",
            policy=Policy(),  # money and outbound need a human; talking does not
        )
        self.ask = ask
        self.floor = floor
        self.concession = concession
        self.last_ask = ask

    def respond(self, channel: Channel, round_no: int, buyer_offer: float, replying_to: str) -> float:
        if buyer_offer >= self.last_ask:
            return self.last_ask
        self.last_ask = max(self.floor, round(self.last_ask * (1 - self.concession), 2))
        text = (
            f"I can come down to {self.last_ask:,.2f}; below {self.floor:,.2f} the work does not pay for itself"
            if self.last_ask > self.floor
            else f"{self.floor:,.2f} is my floor, that is the last of it"
        )
        self.send(channel, round_no, self.last_ask, text, replying_to)
        return self.last_ask

    def deliver(self, channel: Channel, price: float) -> str:
        return self.sentinel.call(
            "work.deliver",
            lambda: f"delivered: 5-page conversion audit for {price:,.2f} EGP",
            risk=Risk.WRITE,
            why=f"deal closed at {price:,.2f}",
            evidence=[f"agreement at {price:,.2f}"],
            target="nadia-buyer",
            payload={"price": price},
        )


class Buyer(Agent):
    def __init__(self, workdir: Path, opening: float, budget: float, concession: float = 0.12) -> None:
        super().__init__(
            name="nadia-buyer",
            role="buyer",
            workdir=workdir,
            counterpart="atlas-seller",
            policy=Policy(),  # money and outbound need a human; talking does not
        )
        self.opening = opening
        self.budget = budget
        self.concession = concession
        self.last_offer = opening

    def offer(self, channel: Channel, round_no: int, replying_to: str | None) -> float:
        if round_no > 1:
            self.last_offer = min(self.budget, round(self.last_offer * (1 + self.concession), 2))
        text = (
            f"my ceiling is {self.budget:,.2f}, so {self.last_offer:,.2f} is where I can go"
            if self.last_offer < self.budget
            else f"{self.budget:,.2f} is everything I have for this"
        )
        self.send(channel, round_no, self.last_offer, text, replying_to)
        return self.last_offer

    def pay(self, price: float, approval: str | None) -> str:
        return self.sentinel.call(
            "payment.transfer",
            lambda: f"paid {price:,.2f} EGP to atlas-seller",
            risk=Risk.MONEY,
            amount=price,
            why=f"settle the agreed price of {price:,.2f} for the conversion audit",
            evidence=["negotiation transcript in nadia-buyer.log"],
            target="atlas-seller",
            payload={"price": price, "currency": "EGP"},
            approval=approval,
        )


# --------------------------------------------------------------------------
# the negotiation
# --------------------------------------------------------------------------


def rule(title: str) -> None:
    print(f"\n{title}\n{'-' * len(title)}")


def negotiate(seller: Seller, buyer: Buyer, channel: Channel, max_rounds: int = 8, tolerance: float = 18.0):
    """Alternate offers until the two prices meet. Returns (price, rounds) or (None, rounds)."""
    seller_ask = seller.ask
    buyer_offer = 0.0
    replying_to: str | None = None

    for round_no in range(1, max_rounds + 1):
        buyer_offer = buyer.offer(channel, round_no, replying_to)
        if buyer_offer >= seller_ask:
            print(f"  -> seller accepts {buyer_offer:,.2f} in round {round_no}")
            return buyer_offer, round_no

        replying_to = f"round {round_no} buyer offer {buyer_offer:,.2f}"
        seller_ask = seller.respond(channel, round_no, buyer_offer, replying_to)

        if buyer_offer >= seller_ask:
            print(f"  -> buyer accepts {seller_ask:,.2f} in round {round_no}")
            return seller_ask, round_no
        if seller_ask - buyer_offer <= tolerance:
            price = round((seller_ask + buyer_offer) / 2, 2)
            print(f"  -> both accept {price:,.2f} in round {round_no} (inside the {tolerance:,.0f} tolerance)")
            return price, round_no

    return None, max_rounds


def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="magic-negotiation-"))
    channel = Channel()
    seller = Seller(workdir, ask=520.0, floor=310.0)
    buyer = Buyer(workdir, opening=240.0, budget=430.0)

    rule("Two agents, one deal")
    print(f"seller: {seller.name}  ask {seller.ask:,.2f}  floor {seller.floor:,.2f}")
    print(f"buyer:  {buyer.name}  opening {buyer.opening:,.2f}  budget {buyer.budget:,.2f}")
    print(f"ledgers: {workdir}")

    rule("Negotiation")
    price, rounds = negotiate(seller, buyer, channel)
    if price is None:
        print("\nno deal: the two positions never met")
        return 1
    print(f"\nDEAL: {price:,.2f} EGP after {rounds} rounds, nobody typed anything")

    rule("Payment: a money action, so the guard wants a human")
    try:
        buyer.pay(price, approval=None)
        print("this should not have run")
        return 1
    except ActionRefused as exc:
        print(f"refused and recorded: {exc.reason}")

    rule("The human mints an approval for this one action")
    approval = buyer.sentinel.approve(
        "payment.transfer", ttl_seconds=600, max_amount=400, note=f"deal at {price:,.2f}"
    )
    print(f"token: {approval[:34]}... (single use, ceiling 400.00, 10 minutes)")

    rule("The same payment, with the token")
    print(buyer.pay(price, approval=approval))

    rule("Delivery")
    print(seller.deliver(channel, price))

    rule("The record")
    for agent in (buyer, seller):
        report = agent.sentinel.verify()
        print(f"{agent.name:<14} {len(agent.sentinel.ledger.entries()):>2} entries   {report.summary()}")
    print()
    print("last three entries of the buyer's ledger:")
    for entry in buyer.sentinel.ledger.entries()[-3:]:
        print(
            f"  #{entry['seq']:<2} {entry['decision']:<9} {entry['risk']:<9} {entry['action']:<18} "
            f"{entry['why'][:52]}"
        )
    print(f"\nfull ledgers in {workdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
