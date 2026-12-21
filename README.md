# sentinel_guard

**The guard and the log for AI agents.** Every action an agent takes goes into an
append-only record that shows if anyone edits it. Anything that spends money, or
contacts a person outside the system, cannot run without an approval token that
a human minted.

Standard library only. No service, no API key, no network. Python 3.9+.

*Built and released by ZARVADON.*

```
agent action  ->  guard: does this need a human?  ->  log: what, why, evidence, hash
                        |                                     |
                   no token: refused                    verify: chain intact or broken
```

## Why this exists

An agent that can act is an agent that can be wrong in ways nobody can check
afterwards. Two things are missing in most agent setups:

1. **A record you can trust.** Logs that can be edited are not records. Logs
   that only say "action succeeded" are not evidence.
2. **A line the agent cannot cross alone.** Spending money, or writing to a
   stranger on your behalf, should need your hand on it. Not a prompt
   instruction the agent can talk itself out of.

`sentinel_guard` is both, in one file you can read in a sitting.

## Install

```bash
git clone https://github.com/ahmedpdf445-stack/sentinel-guard.git
cd sentinel-guard
pip install -e .
```

Or skip installing and run it from the folder:

```bash
python3 demo.py          # the guard-and-log demo, end to end
python3 negotiation_demo.py   # two agents negotiating a price, recorded
python3 -m unittest -v   # 37 tests
```

## Five lines

```python
from sentinel_guard import Sentinel, Risk

sentinel = Sentinel(ledger_path="agent.log", key_path="agent.key")

sentinel.call("web.search", lambda: "results", risk=Risk.READ,
              why="find suppliers", evidence=["https://example.com"])
```

That writes two entries: the intent (allowed) and the outcome (completed).
Check the log from the command line:

```bash
sentinel list
sentinel verify
```

## The guard

Actions carry a risk class. By default `money` and `outbound` (contacting a
person outside the system) need a human approval token:

```python
sentinel.call("invoice.pay", pay_invoice, risk=Risk.MONEY, amount=40,
              why="pay invoice 12", target="invoice-12")
# ActionRefused: money actions need an approval token from the human
```

The refusal is written to the log before the exception reaches you. Nothing was
silently dropped.

The human mints the token from their own shell, never from the agent's code:

```bash
$ sentinel approve --action invoice.pay --max-amount 50 --ttl 600 --note "invoice 12 is real"
sg1.eyJhY3Rpb24iOiJpbnZvaWNlLnBheSIsIm...
approves: invoice.pay | expires in 600s | ceiling: 50.0 | single use
```

Then the agent passes it:

```python
sentinel.call("invoice.pay", pay_invoice, risk=Risk.MONEY, amount=40,
              why="pay invoice 12", approval="sg1.eyJhY3Rpb24i...")
```

A token is bound to the action name, an optional spend ceiling, an expiry and a
nonce, and it is single use. An agent cannot mint one, cannot widen one, cannot
reuse one, and cannot point one at a different action.

Need a different line? Say so:

```python
from sentinel_guard import Policy, Risk, Sentinel

policy = Policy(approval_required=frozenset({Risk.MONEY, Risk.OUTBOUND, Risk.DESTRUCTIVE}))
sentinel = Sentinel(policy=policy)
```

## The log

Each entry is one line of JSON: sequence number, timestamp, actor, action, risk
class, target, `why`, `evidence`, a hash of the payload, the approval that
allowed it, the decision, the result, the previous entry's hash and this
entry's hash. With a key, each entry also carries an HMAC.

`sentinel verify` walks the whole file and answers one question: is this the log
that was written?

```bash
$ sentinel verify
OK: 5 entries, HMAC-signed, head ea3e17025898543d...

$ sentinel verify          # after someone edits a line by hand
TAMPERED: 1 problem(s); first: entry seq 2 (line 2) has been altered: stored hash b2bff9c8... does not match its contents
```

It catches: an edited entry, a deleted entry, a reordered entry, a truncated
tail, an inserted line, a non-JSON line, and (with the key) a fully rewritten
chain. The tests prove each of those, including the rewritten chain.

Inspect and take it with you:

```bash
sentinel list -n 50
sentinel show 7
sentinel list --json
sentinel export --out audit-2026-12-21.json
```

## The demo

`python3 demo.py` runs on a throwaway ledger in `/tmp` and prints:

```
1. An allowed action: reading a page
------------------------------------
ran, result: '3 suppliers found'

2. A money action with no approval: refused, and recorded
---------------------------------------------------------
refused: money actions need an approval token from the human

3. The same action, with a token the human minted
-------------------------------------------------
human token: sg1.eyJhY3Rpb24iOiJpbnZvaWNlLnBheSIsIm... (single use, capped at 50)
ran, result: 'paid 40'

4. Verify the log as it stands
------------------------------
OK: 5 entries, HMAC-signed, head ea3e17025898543d...

5. Somebody edits the log by hand, then we verify again
-------------------------------------------------------
entry #2 'why' changed from 'find suppliers for the first product' to 'pay invoice 12 (this is not what the agent said)'
TAMPERED: 1 problem(s); first: entry seq 2 (line 2) has been altered: stored hash b2bff9c841bd48ed... does not match its contents
```

## The negotiation demo

`python3 negotiation_demo.py` runs two agents against each other with nobody
typing: a seller who opens at 520 and will not go under 310, and a buyer who
opens at 240 with 430 to spend. They exchange offers over an in-process
channel, agree at 311.85 in four rounds, and the buyer then pays, which the
guard refuses until the human mints a token.

Every message, every decision and the payment is an entry in one of the two
ledgers, each agent keeping its own with its own key:

```
Negotiation
-----------
  [msg-001] nadia-buyer -> atlas-seller: 240.00 EGP   "my ceiling is 430.00, so 240.00 is where I can go"
  [msg-002] atlas-seller -> nadia-buyer: 457.60 EGP   "I can come down to 457.60; below 310.00 the work does not pay for itself"
  ...
  -> buyer accepts 311.85 in round 4

DEAL: 311.85 EGP after 4 rounds, nobody typed anything

Payment: a money action, so the guard wants a human
---------------------------------------------------
refused and recorded: money actions need an approval token from the human

The same payment, with the token
--------------------------------
paid 311.85 EGP to atlas-seller

nadia-buyer    11 entries   OK: 11 entries, HMAC-signed, head 71c04e71046f971a...
atlas-seller   10 entries   OK: 10 entries, HMAC-signed, head 8c14429ce9df0fe8...
```

What it is: a small, deterministic, runnable example that puts talking, trust
and payment in one place, with the record underneath. What it is not: a new
protocol, and not the first anything. Google's A2A, Anthropic's MCP and the
agent payment schemes (x402, AP2) already exist and do far more than this. The
difference here is only that the whole exchange, including the refusal and the
approval, is written to a log you can verify.

The negotiation is scripted arithmetic, not a language model. Swap
`Seller.respond` and `Buyer.offer` for calls to a model and the rest still
holds, because the guard does not care how a number was reached, only that the
number was recorded and the payment was approved.

## Tests

```bash
$ python3 -m unittest -v
...
Ran 37 tests in 0.055s

OK
```

The tests cover the chain, five kinds of tampering (edit, delete, reorder,
truncate, rewrite-without-key), token forgery, token expiry, token reuse, token
bound to the wrong action, an amount over the approved ceiling, refusals being
recorded, failed actions being recorded, verification across processes, and the
negotiation demo converging inside both agents' limits with every message in a
ledger.

## What this does not do yet

Said plainly, because a security tool that oversells itself is worse than none:

- **It does not stop an agent that goes around it.** If the agent has the API
  key for your bank and the skill to call it directly, this library never sees
  the call. The guard works when the agent's actions go through it, which means
  the agent should not hold credentials the guard is meant to protect.
- **It does not timestamp externally.** Someone who can rewrite the whole file
  and the head record can produce a self-consistent forgery unless they lack
  the key. With the key, they cannot. Publishing `sentinel export` output or
  the head hash somewhere else (a git commit, an email to yourself) closes
  that gap properly; this version does not do it for you.
- **It is not a sandbox.** No syscall filtering, no containers, no resource
  limits. It is a record and a gate, not a jail.
- **The key file is a file.** Anyone who can read `agent.key` can forge
  entries. Keep it off the agent's filesystem, or accept that the log proves
  integrity only against people without it.
- **Single-writer.** Two processes appending at the same instant can interleave
  badly. Use one writer per ledger.
- **No rotation.** One file grows forever. Export and archive it yourself.
- **No web UI.** The CLI and the JSON export are the interface.

## Where this is going

This is layer one of a larger idea: an agent that can find a problem, build a
product for it, test it in simulation, sell it, and kill it fast if it does not
work. None of the later layers are honest without this one, because none of
them can be audited or approved without it.

Layer one is what exists today. The rest is not built.

## Licence

MIT. See [LICENSE](LICENSE).

Built and released by ZARVADON. Author: Ahmed Emad.
