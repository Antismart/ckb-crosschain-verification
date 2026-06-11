# ckb-crosschain-verification

An SDK and relayer infrastructure that ports CKB's FlyClient-based light client protocol (RFC 44/45) into other chains' execution environments — EVM, Solana, CosmWasm, and Move — so contracts there can verify CKB headers, transaction inclusion, and cell state without trusting any oracle, committee, or multisig.

The first target is EVM via a ZK-wrapped verifier (SP1 + Groth16); subsequent targets reuse the same proof pipeline through chain-specific verifier shims.

## Status

Draft design under review. See [`docs/design.md`](docs/design.md) for the full engineering design document, including:

- Problem statement and asset trust taxonomy (§1)
- Background on CKB's header chain, chain root MMR, and FlyClient sampling (§2)
- Threat model (§3) and system architecture (§4)
- Core protocol design for tip updates and inclusion proofs (§5)
- The ZK layer and zkVM choice (§6)
- Per-chain verifier implementations (§7)
- Relayer infrastructure (§8) and security analysis (§9)
- SDK developer experience (§10)
- Cost estimates (§11) and build plan (§12)
- Open questions (§13), alternatives considered (§14), and relationship to prior work (§15)

## Scope

- **In scope:** trustless verification of CKB state (headers, tx inclusion, cell state) inside other chains' execution environments.
- **Out of scope:** the reverse direction (verifying other chains on CKB), native BTC custody, and asset bridge/wrapping products — those are downstream consumers of this verification layer.
