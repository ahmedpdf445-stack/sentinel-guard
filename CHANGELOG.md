# Changelog

All notable changes to this project are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-21

First release. The guard and the log.

### Added

- `Ledger`: append-only JSON-lines record with a SHA-256 hash chain, an
  optional HMAC per entry, and a sidecar head record that catches truncation.
- `Ledger.verify()`: walks the chain and reports the first problem with its
  sequence number and line, covering edits, deletions, reordering, truncation,
  invalid lines and keyless chain rewrites.
- `Ledger.export()`: whole ledger as one JSON document, verification included.
- `Sentinel`: the guard. Risk classes (`read`, `write`, `money`, `outbound`,
  `destructive`), a policy that decides which classes need a human, intent and
  completion entries around every action, and refusals recorded rather than
  dropped.
- `mint_approval` / `read_approval`: HMAC-signed, single-use approval tokens
  bound to an action name, an optional spend ceiling and an expiry.
- `Sentinel.action()`: decorator form for wrapping a function.
- CLI: `init`, `list`, `show`, `verify`, `export`, `approve`.
- `demo.py`: an allowed action, a refused money action, an approved one, a
  clean verification and a tampered one.
- `negotiation_demo.py`: two agents, a seller and a buyer, negotiating a price
  over an in-process channel until they agree, each keeping its own ledger,
  with the payment refused until the human mints a token.
- 37 unit tests on the standard library's `unittest`, including five tampering
  cases, the full-chain rewrite attack, and the negotiation demo's limits.

### Known limits

- No external timestamping, no log rotation, no multi-writer support, no
  sandboxing. See the "What this does not do yet" section of the README.
