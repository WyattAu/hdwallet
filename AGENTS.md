# AGENTS.md; hdwallet

<!-- gen-agents-md v1 managed: begin (regenerate with scripts/gen-agents-md.py) -->
Generated 2026-12-09 from engineering-standards/estate.yml.

**What this is**: Publishes multi-chain-wallet; Tier A.

| Registry | |
|---|---|
| area | auth |
| status | support |
| crates.io | `multi-chain-wallet` |
| site | https://hdwallet.wyattau.com/ |
| docs tier | k |

**Canon**: validation ladder and invariants live in engineering-standards/
AGENTS.md; fleet rules in ~/.config/opencode/instructions/; key pattern
in the estate-keys skill. Dogfood before writing: `gh search code --owner WyattAu`.
<!-- gen-agents-md v1 managed: end -->

<!-- hand-authored: preserved on regeneration -->
## Hard rules

- (repo-specific rules; what would break if an agent ignored them?)

## Known traps

- (lessons that cost real debugging time)
<!-- end hand-authored -->

## Where the truth lives

| Concern | File |
|---|---|
| Contract, hard rules, known traps | `AGENTS.md` |
| Requirements | `REQUIREMENTS.md` |
| Crate entry point | `src/lib.rs` |
| BIP32 derivation and extended keys | `src/derivation.rs`, `src/extended_key.rs` |
| Chains (BTC, ETH, SOL, Tron) and signing | `src/btc.rs`, `src/eth.rs`, `src/sol.rs`, `src/tron.rs`, `src/signing.rs` |
| BIP32 conformance vectors | `tests/bip32_conformance.rs`, `src/bip32_vectors.rs` |
| Transaction-signing suite | `tests/transaction_signing.rs` |
| Threat model | `THREAT-MODEL.md` |
