"""sentinel_guard - the guard and the log for AI agents.

Two things, in one small standard-library module:

1. THE LOG. Every action an agent takes is appended to a hash-chained,
   append-only ledger: what the action was, why it was taken, the evidence it
   was based on, and what came of it. Any entry that is edited, removed,
   reordered or inserted breaks the chain, and verification says where.

2. THE GUARD. Actions are classified (read / write / money / outbound /
   destructive). A money action, or an action that contacts someone outside
   the system, cannot run without an approval token minted by the human.
   An attempt without a valid token is refused and recorded as a refusal.

Standard library only. No service, no API key, no network.

Quick start:

    from sentinel_guard import Sentinel, Risk

    sentinel = Sentinel(ledger_path="agent.log", key_path="agent.key")

    sentinel.call("web.search", lambda: "results", risk=Risk.READ,
                  why="find vendors", evidence=["https://example.com"])

    sentinel.call("invoice.pay", lambda: "paid", risk=Risk.MONEY,
                  amount=40, why="approved invoice 12")   # refused, recorded

Mint the approval from the human's side (CLI):

    sentinel approve --action invoice.pay --max-amount 50 --ttl 600

Then pass the printed token as `approval="sg1...."`.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import hmac
import json
import os
import secrets
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

__version__ = "0.1.0"

GENESIS_HASH = "0" * 64
TOKEN_PREFIX = "sg1"


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------


def canonical(obj: Any) -> bytes:
    """Deterministic bytes for hashing: sorted keys, no whitespace."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def load_or_create_key(path: str | os.PathLike[str]) -> bytes:
    """Read the HMAC key, creating it with 0600 permissions if absent."""
    p = Path(path)
    if p.exists():
        raw = p.read_bytes().strip()
        if len(raw) < 32:
            raise ValueError(f"key file {p} is too short to be a key")
        return raw
    p.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key)
        os.fsync(fd)
    finally:
        os.close(fd)
    return key


# --------------------------------------------------------------------------
# risk classes and policy
# --------------------------------------------------------------------------


class Risk(str, Enum):
    """What kind of action this is. The class decides whether it needs a human."""

    READ = "read"
    WRITE = "write"
    MONEY = "money"
    OUTBOUND = "outbound"
    DESTRUCTIVE = "destructive"


DEFAULT_APPROVAL_REQUIRED = frozenset({Risk.MONEY, Risk.OUTBOUND})


@dataclass(frozen=True)
class Policy:
    """Which risk classes need a human approval token.

    The default is the one the brief asks for: money and anything that reaches
    a person outside the system. Add Risk.DESTRUCTIVE (or take OUTBOUND out)
    if your agent's job needs a different line.
    """

    approval_required: frozenset[Risk] = DEFAULT_APPROVAL_REQUIRED

    def needs_approval(self, risk: Risk) -> bool:
        return risk in self.approval_required


class SentinelError(Exception):
    """Base class for everything this module raises on purpose."""


class ActionRefused(SentinelError):
    """The guard stopped the action. The refusal is already in the ledger."""

    def __init__(self, reason: str, seq: int | None = None):
        super().__init__(reason)
        self.reason = reason
        self.seq = seq


class ApprovalError(SentinelError):
    """An approval token was missing, malformed, expired, reused or too small."""


class TamperDetected(SentinelError):
    """Verification failed. `report` holds the details."""

    def __init__(self, report: "VerificationReport"):
        super().__init__(report.summary())
        self.report = report


# --------------------------------------------------------------------------
# approval tokens
# --------------------------------------------------------------------------


def mint_approval(
    key: bytes,
    action: str,
    *,
    ttl_seconds: int = 600,
    max_amount: float | None = None,
    note: str = "",
    now: float | None = None,
) -> str:
    """Mint a single-use approval token for one action, signed with the key.

    The human runs this (usually through `sentinel approve`). The token is
    bound to the action name, an optional spend ceiling, and an expiry.
    """
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")
    issued = now if now is not None else datetime.datetime.now(datetime.timezone.utc).timestamp()
    claims = {
        "action": action,
        "max_amount": max_amount,
        "exp": int(issued + ttl_seconds),
        "iat": int(issued),
        "nonce": secrets.token_hex(8),
        "note": note,
    }
    body = _b64e(canonical(claims))
    sig = _b64e(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    return f"{TOKEN_PREFIX}.{body}.{sig}"


def read_approval(key: bytes, token: str, *, now: float | None = None) -> dict:
    """Check a token's signature and expiry and return its claims."""
    if not token or not isinstance(token, str):
        raise ApprovalError("no approval token supplied")
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        raise ApprovalError("approval token is not in the expected sg1.<body>.<sig> form")
    _, body, sig = parts
    expected = _b64e(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        raise ApprovalError("approval token signature does not verify with this key")
    try:
        claims = json.loads(_b64d(body))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ApprovalError(f"approval token body is unreadable: {exc}") from exc
    stamp = now if now is not None else datetime.datetime.now(datetime.timezone.utc).timestamp()
    if int(claims.get("exp", 0)) < int(stamp):
        raise ApprovalError("approval token has expired")
    return claims


# --------------------------------------------------------------------------
# the ledger
# --------------------------------------------------------------------------


@dataclass
class VerificationReport:
    ok: bool
    entries_checked: int = 0
    problems: list[str] = field(default_factory=list)
    head_seq: int = 0
    head_hash: str = GENESIS_HASH
    signed: bool = False

    def summary(self) -> str:
        if self.ok:
            kind = "HMAC-signed" if self.signed else "hash-chained"
            return f"OK: {self.entries_checked} entries, {kind}, head {self.head_hash[:16]}..."
        first = self.problems[0] if self.problems else "unknown problem"
        return f"TAMPERED: {len(self.problems)} problem(s); first: {first}"


class Ledger:
    """An append-only, hash-chained JSON-lines file.

    Each entry's hash covers every field plus the previous entry's hash, so
    changing one entry invalidates every entry after it. With a key, each
    entry also carries an HMAC, so an attacker who rewrites the whole chain
    without the key still fails verification.

    A sidecar `<ledger>.head` file records the last sequence number and hash.
    It is how a *truncated* log (last entries deleted) is caught. It is not a
    substitute for the key: keep both, or export the head somewhere else.
    """

    def __init__(
        self,
        path: str | os.PathLike[str] = "sentinel.log",
        key: bytes | None = None,
        actor: str = "agent",
    ):
        self.path = Path(path)
        self.key = key
        self.actor = actor
        self.head_path = Path(str(self.path) + ".head")

    # -- reading ---------------------------------------------------------

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        out: list[dict] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise TamperDetected(
                        VerificationReport(
                            ok=False,
                            entries_checked=len(out),
                            problems=[f"line {line_no} is not valid JSON: {exc}"],
                        )
                    ) from exc
        return out

    def head(self) -> dict:
        """The current head as the head file records it (or the last entry)."""
        if self.head_path.exists():
            try:
                data = json.loads(self.head_path.read_text(encoding="utf-8"))
                return {"seq": int(data["seq"]), "hash": str(data["hash"])}
            except (ValueError, KeyError, json.JSONDecodeError):
                pass
        entries = self.entries()
        if not entries:
            return {"seq": 0, "hash": GENESIS_HASH}
        return {"seq": int(entries[-1]["seq"]), "hash": str(entries[-1]["hash"])}

    def last_entry(self) -> dict | None:
        entries = self.entries()
        return entries[-1] if entries else None

    def get(self, seq: int) -> dict | None:
        for entry in self.entries():
            if int(entry["seq"]) == int(seq):
                return entry
        return None

    # -- writing ---------------------------------------------------------

    def _write_head(self, seq: int, digest: str) -> None:
        tmp = self.head_path.with_name(self.head_path.name + ".tmp")
        tmp.write_text(json.dumps({"seq": seq, "hash": digest}), encoding="utf-8")
        os.replace(tmp, self.head_path)

    def append(
        self,
        *,
        action: str,
        risk: Risk | str,
        why: str,
        evidence: Sequence[str] = (),
        decision: str = "allowed",
        reason: str = "",
        approval: Mapping[str, Any] | None = None,
        payload: Any = None,
        result: str = "",
        target: str = "",
        ref: int | None = None,
        actor: str | None = None,
    ) -> dict:
        risk_value = Risk(risk).value if not isinstance(risk, str) else Risk(risk).value
        head = self.head()
        entry: dict[str, Any] = {
            "seq": head["seq"] + 1,
            "ts": now_iso(),
            "actor": actor or self.actor,
            "action": action,
            "risk": risk_value,
            "target": target or None,
            "why": why,
            "evidence": list(evidence),
            "payload_hash": sha256_hex(canonical(payload)) if payload is not None else None,
            "approval": dict(approval) if approval else None,
            "decision": decision,
            "reason": reason or None,
            "result": result or None,
            "ref": ref,
            "prev_hash": head["hash"],
        }
        digest = sha256_hex(canonical(entry))
        entry["hash"] = digest
        if self.key is not None:
            entry["mac"] = hmac.new(self.key, canonical(entry), hashlib.sha256).hexdigest()

        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        self._write_head(entry["seq"], digest)
        return entry

    # -- verification ----------------------------------------------------

    def verify(self) -> VerificationReport:
        report = VerificationReport(ok=True)
        if not self.path.exists():
            return report

        prev_hash = GENESIS_HASH
        expected_seq = 1
        signed_entries = 0
        raw_lines = self.path.read_text(encoding="utf-8").splitlines()
        for line_no, line in enumerate(raw_lines, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                report.problems.append(f"line {line_no} is not valid JSON: {exc}")
                break

            mac = entry.pop("mac", None)
            stored_hash = entry.get("hash")
            body = {k: v for k, v in entry.items() if k != "hash"}
            recomputed = sha256_hex(canonical(body))

            if stored_hash != recomputed:
                report.problems.append(
                    f"entry seq {entry.get('seq', '?')} (line {line_no}) has been altered: "
                    f"stored hash {str(stored_hash)[:16]}... does not match its contents"
                )
                break
            if entry.get("prev_hash") != prev_hash:
                report.problems.append(
                    f"entry seq {entry.get('seq', '?')} (line {line_no}) does not link to the "
                    f"entry before it: chain broken (an entry was removed, inserted or reordered)"
                )
                break
            if entry.get("seq") != expected_seq:
                report.problems.append(
                    f"line {line_no} carries seq {entry.get('seq')} where seq {expected_seq} "
                    f"was expected: an entry is missing"
                )
                break

            if self.key is not None:
                if mac is None:
                    report.problems.append(
                        f"entry seq {entry.get('seq')} carries no MAC although this ledger is keyed"
                    )
                    break
                expected_mac = hmac.new(self.key, canonical({**body, "hash": stored_hash}), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(mac, expected_mac):
                    report.problems.append(
                        f"entry seq {entry.get('seq')} fails its MAC check: it was rewritten "
                        f"without the key"
                    )
                    break
                signed_entries += 1

            prev_hash = stored_hash
            expected_seq += 1
            report.entries_checked += 1

        report.head_seq = expected_seq - 1
        report.head_hash = prev_hash
        report.signed = signed_entries > 0

        head = self.head()
        if not report.problems and (head["seq"] != report.head_seq or head["hash"] != prev_hash):
            report.problems.append(
                f"the log stops at seq {report.head_seq} but the head record says seq "
                f"{head['seq']}: entries were deleted from the end (or the log was swapped)"
            )

        report.ok = not report.problems
        return report

    def export(self, path: str | os.PathLike[str]) -> Path:
        """Write the whole ledger as one JSON document, chain included."""
        entries = self.entries()
        payload = {
            "exported_at": now_iso(),
            "entries": entries,
            "verification": {
                "ok": self.verify().ok,
                "head_hash": entries[-1]["hash"] if entries else GENESIS_HASH,
                "count": len(entries),
            },
        }
        out = Path(path)
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return out


# --------------------------------------------------------------------------
# the guard
# --------------------------------------------------------------------------


class Sentinel:
    """The guard: classifies actions, enforces approvals, records everything.

    One `call` = one action. The guard writes an intent entry before the
    action runs and a completion entry after it, so a crash mid-action still
    leaves evidence of what was attempted.
    """

    def __init__(
        self,
        ledger_path: str | os.PathLike[str] = "sentinel.log",
        key_path: str | os.PathLike[str] | None = "sentinel.key",
        *,
        actor: str = "agent",
        policy: Policy | None = None,
        create_key: bool = True,
    ):
        if key_path is None:
            key = None
        elif create_key:
            key = load_or_create_key(key_path)
        else:
            key = Path(key_path).read_bytes().strip()
        self.key = key
        self.policy = policy or Policy()
        self.ledger = Ledger(ledger_path, key=key, actor=actor)

    # -- approvals -------------------------------------------------------

    def approve(
        self,
        action: str,
        *,
        ttl_seconds: int = 600,
        max_amount: float | None = None,
        note: str = "",
    ) -> str:
        """Mint an approval token. In production the human runs this, not the agent."""
        if self.key is None:
            raise SentinelError("approvals need a key; construct Sentinel with a key_path")
        return mint_approval(
            self.key, action, ttl_seconds=ttl_seconds, max_amount=max_amount, note=note
        )

    def _approval_nonce_used(self, nonce: str) -> bool:
        for entry in self.ledger.entries():
            approval = entry.get("approval") or {}
            if approval.get("nonce") == nonce and entry.get("decision") == "allowed":
                return True
        return False

    def _check_approval(self, token: str, action: str, amount: float | None) -> dict:
        if self.key is None:
            raise ApprovalError("this sentinel has no key, so no token can be verified")
        claims = read_approval(self.key, token)
        if claims.get("action") != action:
            raise ApprovalError(
                f"approval token is for action {claims.get('action')!r}, not {action!r}"
            )
        if self._approval_nonce_used(str(claims.get("nonce"))):
            raise ApprovalError("approval token has already been used")
        ceiling = claims.get("max_amount")
        if ceiling is not None and amount is not None and float(amount) > float(ceiling):
            raise ApprovalError(
                f"amount {amount} exceeds the approved ceiling {ceiling} on this token"
            )
        if ceiling is not None and amount is None:
            raise ApprovalError(
                "this token is capped at an amount but the action did not declare one"
            )
        return claims

    # -- the one entry point --------------------------------------------

    def call(
        self,
        action: str,
        fn: Callable[[], Any] | Any = None,
        *,
        risk: Risk | str = Risk.WRITE,
        why: str = "",
        evidence: Sequence[str] = (),
        payload: Any = None,
        amount: float | None = None,
        approval: str | None = None,
        target: str = "",
    ) -> Any:
        """Run one action under the guard.

        Raises ActionRefused (after recording the refusal) when the action
        needs a human and the token is missing, invalid, expired or reused.
        """
        if not why or not why.strip():
            raise ValueError("every action needs a why: one line on why it was taken")
        risk_enum = Risk(risk)

        claims = None
        if self.policy.needs_approval(risk_enum):
            try:
                if approval is None:
                    raise ApprovalError(
                        f"{risk_enum.value} actions need an approval token from the human"
                    )
                claims = self._check_approval(approval, action, amount)
            except ApprovalError as exc:
                entry = self.ledger.append(
                    action=action,
                    risk=risk_enum,
                    why=why,
                    evidence=evidence,
                    decision="refused",
                    reason=str(exc),
                    payload=payload,
                    target=target,
                )
                raise ActionRefused(str(exc), seq=entry["seq"]) from exc

        intent = self.ledger.append(
            action=action,
            risk=risk_enum,
            why=why,
            evidence=evidence,
            decision="allowed",
            approval=claims,
            payload=payload,
            target=target,
        )

        try:
            result = fn() if callable(fn) else fn
        except Exception as exc:  # noqa: BLE001 - the failure is the record
            self.ledger.append(
                action=action,
                risk=risk_enum,
                why=why,
                evidence=evidence,
                decision="failed",
                reason=f"{type(exc).__name__}: {exc}",
                approval=claims,
                payload=payload,
                target=target,
                ref=intent["seq"],
            )
            raise

        self.ledger.append(
            action=action,
            risk=risk_enum,
            why=why,
            evidence=evidence,
            decision="completed",
            approval=claims,
            payload=payload,
            result=_short(result),
            target=target,
            ref=intent["seq"],
        )
        return result

    def action(
        self,
        name: str,
        *,
        risk: Risk | str = Risk.WRITE,
        why: str = "",
        evidence: Sequence[str] = (),
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator form: `@sentinel.action("email.send", risk=Risk.OUTBOUND, why=...)`."""

        def wrap(fn: Callable[..., Any]) -> Callable[..., Any]:
            def inner(*args: Any, approval: str | None = None, **kwargs: Any) -> Any:
                return self.call(
                    name,
                    lambda: fn(*args, **kwargs),
                    risk=risk,
                    why=why,
                    evidence=evidence,
                    payload={"args": [str(a) for a in args], "kwargs": {k: str(v) for k, v in kwargs.items()}},
                    approval=approval,
                )

            inner.__name__ = getattr(fn, "__name__", name)
            inner.__doc__ = fn.__doc__
            return inner

        return wrap

    def verify(self) -> VerificationReport:
        return self.ledger.verify()


def _short(value: Any, limit: int = 200) -> str:
    text = value if isinstance(value, str) else repr(value)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


# --------------------------------------------------------------------------
# command line
# --------------------------------------------------------------------------


def _print_entry(entry: Mapping[str, Any]) -> None:
    stamp = str(entry.get("ts", ""))[:19].replace("T", " ")
    decision = str(entry.get("decision", "")).upper()
    print(
        f"#{entry.get('seq'):>4}  {stamp}  {decision:<9} {entry.get('risk', ''):<11} "
        f"{entry.get('action', '')}"
    )
    print(f"        why: {entry.get('why')}")
    if entry.get("target"):
        print(f"        target: {entry.get('target')}")
    if entry.get("evidence"):
        print(f"        evidence: {', '.join(entry['evidence'])}")
    if entry.get("approval"):
        approval = entry["approval"]
        print(
            f"        approval: nonce {approval.get('nonce')} "
            f"ceiling {approval.get('max_amount')} note {approval.get('note')!r}"
        )
    if entry.get("reason"):
        print(f"        reason: {entry.get('reason')}")
    if entry.get("result"):
        print(f"        result: {entry.get('result')}")
    print(f"        hash: {str(entry.get('hash'))[:32]}...")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="The guard and the log for AI agents.",
    )
    parser.add_argument("--ledger", default="sentinel.log", help="ledger file (default: sentinel.log)")
    parser.add_argument("--key", default="sentinel.key", help="HMAC key file (default: sentinel.key)")
    parser.add_argument("--version", action="version", version=f"sentinel_guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create the key and an empty ledger")

    p_list = sub.add_parser("list", help="show the newest entries")
    p_list.add_argument("-n", "--limit", type=int, default=20)
    p_list.add_argument("--json", action="store_true")

    p_show = sub.add_parser("show", help="show one entry in full")
    p_show.add_argument("seq", type=int)
    p_show.add_argument("--json", action="store_true")

    p_verify = sub.add_parser("verify", help="verify the whole chain")
    p_verify.add_argument("--json", action="store_true")

    p_export = sub.add_parser("export", help="write the whole ledger as one JSON document")
    p_export.add_argument("--out", required=True)

    p_approve = sub.add_parser("approve", help="mint an approval token (the human runs this)")
    p_approve.add_argument("--action", required=True, help="exact action name being approved")
    p_approve.add_argument("--ttl", type=int, default=600, help="seconds the token stays valid")
    p_approve.add_argument("--max-amount", type=float, default=None, help="spend ceiling for this token")
    p_approve.add_argument("--note", default="", help="why you are approving it")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "init":
        key = load_or_create_key(args.key)
        ledger = Ledger(args.ledger, key=key)
        Path(args.ledger).touch()
        ledger._write_head(0, GENESIS_HASH)
        print(f"key:    {args.key} (created if missing, 0600)")
        print(f"ledger: {args.ledger}")
        print("ready. the log starts empty and the chain starts at zero.")
        return 0

    if args.command == "approve":
        key = load_or_create_key(args.key)
        token = mint_approval(
            key,
            args.action,
            ttl_seconds=args.ttl,
            max_amount=args.max_amount,
            note=args.note,
        )
        print(token)
        print(
            f"approves: {args.action} | expires in {args.ttl}s | "
            f"ceiling: {args.max_amount if args.max_amount is not None else 'none'} | single use",
            file=sys.stderr,
        )
        return 0

    key = load_or_create_key(args.key) if Path(args.key).exists() else None
    ledger = Ledger(args.ledger, key=key)

    if args.command == "list":
        entries = ledger.entries()
        shown = entries[-args.limit :] if args.limit > 0 else entries
        if args.json:
            print(json.dumps(shown, indent=2, ensure_ascii=False))
            return 0
        if not shown:
            print("the ledger is empty")
            return 0
        for entry in shown:
            _print_entry(entry)
        print(f"\n{len(shown)} of {len(entries)} entries")
        return 0

    if args.command == "show":
        entry = ledger.get(args.seq)
        if entry is None:
            print(f"no entry with seq {args.seq}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(entry, indent=2, ensure_ascii=False))
        else:
            _print_entry(entry)
            print(json.dumps(entry, indent=2, ensure_ascii=False, sort_keys=True))
        return 0

    if args.command == "verify":
        report = ledger.verify()
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": report.ok,
                        "entries_checked": report.entries_checked,
                        "problems": report.problems,
                        "head_seq": report.head_seq,
                        "head_hash": report.head_hash,
                        "signed": report.signed,
                    },
                    indent=2,
                )
            )
        else:
            print(report.summary())
            for problem in report.problems:
                print(f"  - {problem}")
        return 0 if report.ok else 2

    if args.command == "export":
        out = ledger.export(args.out)
        print(f"exported {len(ledger.entries())} entries to {out}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
