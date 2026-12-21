# Design note: the hash chain and the approval token

One page on how `sentinel_guard` works and why it is built this way. If you only
read one section, read the threat model at the end, because that is where a
security tool earns or loses trust.

## 1. The log

A ledger is a JSON-lines file. One line per entry. Every entry has the same
shape:

| field | meaning |
| --- | --- |
| `seq` | 1, 2, 3 ... in order, no gaps |
| `ts` | UTC timestamp, second precision |
| `actor` | who acted (`agent` by default) |
| `action` | a stable name like `invoice.pay` |
| `risk` | `read`, `write`, `money`, `outbound`, `destructive` |
| `target` | the object acted on, if there is one |
| `why` | one line on why the action was taken. Required. |
| `evidence` | list of sources the decision rested on (URLs, message ids, file paths) |
| `payload_hash` | SHA-256 of the exact payload, so a later copy can be proven identical |
| `approval` | the token's claims, if one was used |
| `decision` | `allowed`, `refused`, `completed`, `failed` |
| `reason` | why it was refused or failed |
| `result` | short summary of what came back |
| `ref` | the `seq` of the intent entry this one completes |
| `prev_hash` | the `hash` of the entry before it |
| `hash` | SHA-256 over every field above, canonical JSON |
| `mac` | HMAC-SHA256 over the same fields plus `hash`, keyed |

Canonical JSON means `sort_keys=True`, no whitespace, UTF-8. Hashing anything
less deterministic would make verification fragile for reasons that have
nothing to do with tampering.

### Why a chain

`hash` covers `prev_hash`. Change any field of entry 2 and its hash no longer
matches its contents. Leave the old hash in place and verification stops there.
Recompute entry 2's hash and entry 3's `prev_hash` no longer points at it, so
verification stops at 3. To hide an edit you must rewrite every entry after it,
which is exactly the kind of work the MAC then blocks.

### Why the MAC

A hash chain alone is tamper-*evident* only against someone who does not bother
to recompute it. A script that rewrites the whole chain produces a clean,
self-consistent forgery. The HMAC key changes that: without `agent.key`, the
attacker can produce correct hashes but not correct MACs. The test
`test_rewriting_the_whole_chain_without_the_key_is_detected` does precisely
this attack and asserts that it fails.

### Why a head record

A valid prefix is still a valid chain, so deleting the last entries would
verify clean. The ledger therefore keeps `<ledger>.head`, holding the last
`seq` and `hash`, and `verify` compares the file's tail against it. Deleting the
tail is reported as truncation. Deleting the head file too is reported, because
the ledger is keyed and the head file's absence is itself a discrepancy worth
seeing.

### Why two entries per action

The intent entry is written *before* the action runs, the completion entry
*after* it. If the process dies mid-action, the log still shows what was about
to happen, which is the case where an audit matters most. The pair is linked by
`ref`.

## 2. The approval token

A token looks like `sg1.<base64url(claims)>.<base64url(HMAC)>`.

Claims: `action`, `max_amount`, `exp`, `iat`, `nonce`, `note`.

Verification, in order:

1. Signature matches the key, compared in constant time.
2. Not expired.
3. `action` equals the action being attempted. A token for `invoice.pay` cannot
   approve `wallet.transfer`.
4. The `nonce` has not already appeared on an `allowed` entry. Single use is
   enforced by the log itself, not by a separate state file.
5. If the token carries a ceiling, the action must declare an amount and stay
   under it. A capped token cannot approve an uncapped action.

The human mints tokens with `sentinel approve`, from their own shell, using the
same key file the guard uses. The agent has no path to mint one: `Sentinel`
exposes `approve()` for tests and for embedding, but in production the agent
never holds a shell on the machine where the key lives, or the distinction is
gone anyway.

A refusal is not an exception thrown into the void: it is appended as a
`refused` entry with the reason before the exception is raised. Refused
attempts are the most interesting entries in the log.

## 3. Threat model

**Detects**

- Any edit to an existing entry (hash mismatch at that entry).
- Deletion or reordering of entries (broken `prev_hash` link, seq gap).
- Truncation of the tail (head record mismatch).
- Rewriting the chain without the key (MAC mismatch).
- Replay of an approval token (nonce already used).
- An approval used for the wrong action, or over its ceiling, or after expiry.

**Does not detect or prevent**

- An agent that performs the action outside the library entirely. The guard is
  a gate on the path through it, not a sandbox.
- Someone who holds the key. The key is the root of trust; protect it, or the
  log proves nothing against that person.
- A full replacement of both the ledger and its head by someone with the key.
  External timestamping (committing the head hash to a repo, emailing it to
  yourself, publishing it) is the real fix and is not in this version.
- Concurrent writers to one ledger.
- Anything about the truth of what the agent wrote in `why` or `evidence`. The
  log proves what was recorded, not that the record is honest.

## 4. Why one file, standard library only

The point of this layer is to be auditable. A dependency tree is a second thing
to trust. One module with no imports beyond `hashlib`, `hmac`, `json`, `os`,
`secrets`, `argparse` and friends can be read end to end, copied into any
project, and run on a machine with nothing installed. That is worth more here
than a plugin architecture.

## 5. The negotiation demo

`negotiation_demo.py` is not a protocol. It is a forty-line negotiation loop
with two agents, a seller with a floor and a buyer with a budget, run against
the guard so the exchange has a record.

What it is there to show:

- Each agent keeps its own ledger and its own key. Neither can write to the
  other's record.
- Messages between agents inside the system are `write` actions. The `outbound`
  class is for people outside the system, which is why two agents talking does
  not trip the approval gate on every line.
- The payment is a `money` action, so it is refused until the human mints a
  token, and the refusal is in the log next to the payment that followed it.
- The buyer's approval is capped at 400 while the deal is 311.85, so a bug in
  the negotiation that produced a price over the ceiling would be refused
  rather than paid.

What it deliberately does not do: no network, no message signing, no agent
identity documents, no discovery, no escrow, no model in the loop. The
concessions are arithmetic so the output is reproducible. Google's A2A,
Anthropic's MCP and the agent payment schemes already cover most of that ground
and this does not claim otherwise.

The honest claim is narrow: the whole exchange, including the refusal and the
approval, lands in a tamper-evident log that a stranger can verify with one
command.
