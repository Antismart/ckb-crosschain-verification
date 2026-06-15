# CKB Cross-Chain Verification SDK — Engineering Design Document

**Status:** Draft for review
**Author:** Antismart
**Last updated:** June 2026

---

## 0. One-paragraph summary

CKB has a FlyClient-based light client protocol (RFC 44/45) whose proofs are verifiable on resource-constrained devices. Nothing today verifies those proofs *inside another blockchain's execution environment*. This document designs an SDK and relayer infrastructure that ports CKB light client verification into EVM, Solana, CosmWasm and Move runtimes, so contracts on those chains can verify CKB headers, transaction inclusion, and cell state without trusting any oracle, committee, or multisig. The first target is EVM via a ZK-wrapped verifier; subsequent targets reuse the same proof pipeline with chain-specific verifier shims.

---

## 1. Problem statement

### 1.1 The gap

A contract on Ethereum cannot answer "did transaction T happen on CKB?" today without trusting an external party. Every existing path is trust-based:

- Bridge multisigs / MPC committees (Bool Network, Meson, etc.)
- Oracle attestations
- Centralized API providers

The CKB light client (RFC 44/45) solves trustless verification for *devices* — phones, browsers via WASM. It does not solve it for *other chains*, because its verification logic has never been compiled to or re-implemented in another chain's execution environment with that environment's cost constraints in mind.

### 1.2 Why this matters now

- RGB++ provides trustless BTC↔CKB binding for issued assets, but the moment CKB-side assets (xUDT stablecoins, RGB++ issued tokens, DOBs — and custodial wrappers like ccBTC, whose upstream trust profile differs; see §1.5) leave the UTXO world for EVM/Solana/Move ecosystems, any trustless property they had is severed at the bridge.
- The BTCFi narrative CKB is positioned for requires assets to be *composable in other DeFi ecosystems* with their security story intact.
- Precedent: every major ecosystem is converging on light-client bridges (IBC for Cosmos, Succinct/Polyhedra ZK light clients for Ethereum consensus). CKB has no equivalent, and its PoW + MMR design is actually unusually amenable to one.

### 1.3 Goals

1. A contract on a destination chain can verify, trustlessly:
   - **G1:** that a given CKB block header is part of the canonical (heaviest) CKB chain
   - **G2:** that a transaction is included in a verified block
   - **G3:** that a cell (live or consumed, with its lock/type/data) is an output of a verified transaction
2. Verification cost on the destination chain must be commercially viable (target: < 500k gas on EVM per verified message, amortizable across batches).
3. No trusted setup beyond what the proving system requires; no committee, no multisig, no governance keys in the verification path.
4. Liveness depends on at least one honest relayer existing; safety depends on no one.

### 1.4 Non-goals

- **Not a messaging protocol.** We verify CKB state on other chains. Generalized message passing (calling contracts, callbacks) can be layered above by others.
- **Not the reverse direction.** Verifying Ethereum/Solana state *on CKB* is a separate project with separate primitives.
- **Not native BTC.** RGB++ isomorphic binding handles BTC↔CKB for issued assets. Native BTC custody is out of scope (this was an early framing error, corrected: the SDK's value is CKB↔everything-else, not the Bitcoin leg).
- **Not an asset bridge product.** We ship the verification layer and reference contracts. Token wrapping/minting products are downstream consumers.

### 1.5 Asset trust taxonomy — what the SDK does and does not fix

A correction from early review (credit: Neon) that materially shapes the product claims. RGB++ isomorphic binding is trustless for assets *issued on Bitcoin*, but native BTC itself is not an RGB++ asset — getting BTC onto CKB requires a custodial wrapper. The SDK removes bridge trust on the CKB→destination leg; it does nothing about custody trust upstream of CKB. The end-to-end story therefore differs per asset class:

| Asset class | Example | Upstream leg (→ CKB) | CKB → destination leg (with SDK) | End-to-end trustless? |
|---|---|---|---|---|
| CKB-native xUDT | USDPP (Stable++) | n/a — issued on CKB | Trustless | **Yes** |
| RGB++ asset issued on Bitcoin | SEAL, issued tokens | Trustless (isomorphic binding) | Trustless | **Yes** |
| Custodially wrapped native BTC | ccBTC (Matrixport) | **Custodial** | Trustless | **No — custody trust remains** |

Consequences this document commits to:

1. **Flagship demo uses a row-1 or row-2 asset.** USDPP or a pure RGB++ issued asset is trustless end-to-end with the SDK in place; that is the demo that makes the strongest true claim. ccBTC remains a strong integration target, but it is not the headline.
2. **Claim discipline.** For row-3 assets the accurate claim is "the SDK removes the bridge trust, not the custody trust." Marketing, GTM materials, and partner pitches must not state or imply that ccBTC (or any custodial wrapper) becomes trustless on the destination chain.
3. **Verifier metadata.** The reference contracts expose what was verified (CKB-side state) and make no claim about upstream asset backing. Whether an asset's upstream legs are trustless is a property of the asset, not of this protocol, and consumers must evaluate it per-asset. The SDK surfaces asset provenance documentation hooks but does not adjudicate.

---

## 2. Background: the primitives we build on

### 2.1 CKB header chain and Eaglesong

CKB is PoW (NC-Max consensus) with Eaglesong as the hash function. A header commits to:

- `parent_hash`, `number`, `timestamp`
- `transactions_root` — CBMT (Complete Binary Merkle Tree) root over the block's transaction hashes
- `compact_target` — difficulty target
- `nonce`
- `extension` field (post-Mirana hard fork): arbitrary bytes; **the light client soft fork prescribes the first 32 bytes commit to the chain root MMR of all previous headers**

Header validity check = Eaglesong(header) satisfies `compact_target`, plus structural rules.

### 2.2 The chain root MMR (RFC 44)

Every block's extension field carries a hash of the MMR root accumulated over all headers up to the parent. Properties we exploit:

- **Append-only:** MMR root at height N can be computed incrementally from root at N-1 plus header N. Our relayer maintains this incrementally; verifiers never recompute history.
- **Logarithmic inclusion proofs:** "header at height k is an ancestor of the chain whose tip MMR root is R" is provable in O(log N) hashes.
- **Difficulty-weighted:** the MMR in RFC 44 accumulates total difficulty, which is what makes FlyClient sampling sound — the verifier samples blocks weighted by accumulated work, not block count.

### 2.3 FlyClient sampling (RFC 45)

To verify a claimed tip is the heaviest chain without downloading all headers, the verifier samples O(log²N) historical headers at randomness-determined heights, checks each header's PoW, and checks each header's MMR inclusion against the tip's MMR root. An adversary who forged any prefix of the chain gets caught with overwhelming probability because they cannot produce valid PoW + MMR inclusion for the sampled heights on a fake chain with claimed total difficulty.

**The critical adaptation:** RFC 45 is specified for an interactive setting (client picks the random heights). On-chain verifiers cannot interact. We must make sampling non-interactive via Fiat–Shamir: derive sample heights deterministically from the tip header hash (or tip MMR root + epoch salt). This is the standard NIPoPoW/FlyClient transformation, but the parameterization (number of samples, security level vs proof size) is a real design decision documented in §6.3.

### 2.4 Transaction and cell commitment path

The full inclusion path from a cell to a trusted tip:

```
cell (outpoint = tx_hash + index)
  └─ is an output of transaction T
       └─ T's hash is a leaf in block B's transactions_root (CBMT proof)
            └─ B's header is in the chain MMR (MMR inclusion proof)
                 └─ chain MMR root is committed in tip header's extension field
                      └─ tip header verified canonical via FlyClient sampling
```

Every link is a hash-path verification. No signatures, no committees. `get_transaction_proof` RPC on the full node already produces the CBMT branch; the light client protocol messages produce the MMR branches.

---

## 3. Threat model

| Actor | Capability | Mitigation |
|---|---|---|
| Malicious relayer | Submits headers from a fork or fabricated chain | FlyClient verification rejects chains that don't carry claimed cumulative work; PoW forgery requires out-mining the network |
| Eclipsed relayer | Honestly relays a minority fork it believes is canonical | Confirmation depth requirement (§9.1) + any other relayer can submit the heavier chain, which supersedes |
| 51% attacker on CKB | Can produce a competing heavy chain | Out of scope: identical to the trust assumption of CKB itself. Confirmation depth makes short-range attacks expensive |
| Destination-chain censor | Blocks relayer transactions | Liveness degradation only, never safety. Anyone can run a relayer |
| Malicious prover (ZK path) | Tries to prove a false statement | Soundness of the proving system (SP1/RISC Zero STARK→SNARK pipeline); circuit correctness is our audit burden |
| Stale state consumer | DApp acts on a verified-but-since-reorged block | Confirmation depth + explicit `finality_depth` parameter exposed in the SDK; consumers choose their tolerance |

**Trust base after this SDK:** CKB's PoW security + the destination chain's execution integrity + soundness of the ZK proving system (for ZK-wrapped targets). No new parties.

---

## 4. System architecture

```
┌─────────────────────────── CKB side ───────────────────────────┐
│  CKB full node(s)  ──RPC──▶  Header Tailer  ──▶  MMR Maintainer │
│                                    │                  │         │
│                                    ▼                  ▼         │
│                              Proof Builder  ◀──  Local MMR DB   │
└──────────────────────────────────┬─────────────────────────────┘
                                   │ (header batches, sampling proofs,
                                   │  inclusion proofs)
                                   ▼
                     ┌─────────────────────────┐
                     │   ZK Proving Service     │   (EVM path only;
                     │  SP1 / RISC Zero guest   │    Solana/CosmWasm can
                     │  program: verify batch    │    verify natively)
                     └────────────┬─────────────┘
                                  │ SNARK + public inputs
                                  ▼
┌────────────────────────── Destination chains ───────────────────┐
│  EVM:    LightClientStore.sol + Groth16/Plonk verifier           │
│  Solana: light_client program (native Rust verification)         │
│  Cosmos: CosmWasm contract (native Rust verification)            │
│  Move:   Aptos/Sui modules                                       │
│                                                                  │
│  Each maintains: latest verified tip, MMR root, header ring      │
│  Each exposes:   verify_inclusion(tx_proof) → bool               │
│                  get_verified_header(height) → header            │
└──────────────────────────────────────────────────────────────────┘
                                  ▲
                                  │ reads
                     ┌────────────┴─────────────┐
                     │      Client SDK           │
                     │  TS + Rust: proof fetch,   │
                     │  submission, subscription  │
                     └───────────────────────────┘
```

### 4.1 Components

1. **Relayer** (Rust daemon)
   - *Header tailer:* follows CKB tip via full node RPC, handles CKB-side reorgs locally
   - *MMR maintainer:* incrementally maintains the chain root MMR; this is the same structure the node commits to in the extension field, kept locally so we can generate inclusion proofs for arbitrary heights without round-trips
   - *Proof builder:* assembles (a) tip update proofs — header batch + non-interactive sampling proof; (b) inclusion proofs — CBMT branch + MMR branch for requested transactions
   - *Submitter:* per-chain adapters that format and send transactions

2. **ZK proving service** (EVM path)
   - Guest program (RISC-V, runs under SP1 or RISC Zero zkVM) that verifies: Eaglesong PoW for each header in the update, header chain linkage, MMR root transition, and the FlyClient sampling checks
   - Output: succinct proof + public inputs `(old_tip_commitment, new_tip_commitment, new_mmr_root)`
   - The on-chain verifier only checks the SNARK — Eaglesong never executes in EVM

3. **On-chain verifier contracts/programs** (one per destination chain)
   - Store: rolling window of verified tips + MMR roots, parameterized retention
   - Entry points: `update_tip(proof)`, `verify_tx_inclusion(proof) → TxRecord`, `verify_cell(proof) → CellRecord`
   - Reorg rule: accept a competing update only if it proves strictly greater cumulative difficulty; emit supersession events

4. **Client SDK** (TypeScript + Rust)
   - `proveTransaction(tx_hash) → Proof` — talks to relayer/full node, assembles the full proof object
   - `submitAndVerify(chain, proof)` — chain-specific submission
   - `watchCell(lock_hash, callback)` — subscription helper for downstream consumers

---

## 5. Core protocol design

### 5.1 Tip update flow (the heavy operation)

Destination chain holds verified tip `T_old` (height h₀, MMR root R₀). Relayer wants to advance to `T_new` (height h₁, MMR root R₁).

**Proof obligation:**
1. Header chain from a checkpoint to `T_new` carries valid PoW (sampled, not exhaustive — see 5.2)
2. `T_new`'s extension field commits to R₁, and R₁ is the correct MMR extension of R₀ by headers (h₀, h₁]
3. Cumulative difficulty of the new chain > cumulative difficulty stored for `T_old` (reorg-safety: heavier chain always wins)

**On EVM:** all three obligations are checked inside the zkVM guest; the contract verifies one SNARK and updates storage. Calldata is public inputs only (~hundreds of bytes).

**On Solana/CosmWasm:** native verification is plausible without ZK because compute is cheaper — Eaglesong in BPF / Wasm is a few hundred µs per header. We still batch: verify the sampled headers, not every header. Decision per chain in §7.

### 5.2 Sampling: how many headers per update

FlyClient soundness: to detect a chain with fraction c of honest cumulative work forged, sample count scales with log of chain length and desired soundness ε. For CKB mainnet (≈18M+ blocks, ~10s average block interval — confirm exact figures at implementation time):

- λ = 50 samples → forging probability < 2⁻⁵⁰ against an adversary with ≤ 0.5 of claimed work
- Each sample = 1 header (~250 bytes) + MMR branch (~log₂(18M) ≈ 25 hashes ≈ 800 bytes)
- Update proof payload ≈ 50 × ~1KB ≈ 50KB into the zkVM — fine; zkVM cost scales with execution, not calldata

Tunable per deployment: high-value deployments (Ethereum mainnet) use λ=64; cheap chains can afford more frequent, smaller updates.

### 5.3 Inclusion proof flow (the cheap, frequent operation)

Given verified tip with MMR root R₁, prove transaction T in block B at height k ≤ h₁:

```
proof = {
  header_B,                  // ~250 bytes
  mmr_branch(B → R₁),        // ~25 × 32 bytes
  cbmt_branch(T → header_B.transactions_root),  // ~log₂(txs) × 32 bytes
  tx_payload or tx_hash      // depending on what the consumer needs
}
```

Verification = pure hashing: ~30–40 keccak/blake2b invocations. **On EVM this is directly affordable without ZK** (~60–100k gas). This asymmetry is the key cost insight: *make tip updates expensive-but-rare (ZK, batched), make inclusion checks cheap-and-frequent (native hashing)*.

Cell verification extends this: the cell's outpoint is (tx_hash, index); we verify the tx, then check the output at `index` hashes to the claimed cell content. Proving a cell is *live* (unspent) at tip is harder — see Open Questions §13.2.

### 5.4 Proof format

Canonical serialization: Molecule (CKB's native schema language) for everything CKB-side, so byte representations match the chain exactly and no re-serialization ambiguity exists. Each destination chain gets a thin codec shim (Solidity ABI, Borsh for Solana, etc.) generated from the same schema definitions. **One schema repo, generated codecs — never hand-write the same struct four times.**

---

## 6. The ZK layer (EVM path)

### 6.1 Why ZK at all

Eaglesong has no EVM precompile. A Solidity implementation costs millions of gas per header. With 50 sampled headers per update, native verification is economically impossible on Ethereum. A zkVM proof compresses arbitrary verification work into one pairing check (~280k gas via Groth16, ~450k via Plonk-based universal verifiers).

### 6.2 zkVM choice: SP1 vs RISC Zero vs custom circuit

| | SP1 | RISC Zero | Custom (Halo2/Plonky3) |
|---|---|---|---|
| Guest language | Rust | Rust | Circuit DSL |
| Reuse of existing CKB Rust code | High — can adapt ckb-light-client verification crates nearly verbatim | High | None — full rewrite |
| Proving cost | Moderate, falling fast | Moderate | Lowest at runtime, highest to build |
| Eaglesong cost in guest | Pure-Rust eaglesong, ~fine | Same | Hand-optimized gates, fastest |
| Audit surface | Guest program (small) + zkVM (theirs) | Same | Entire circuit (ours) |
| Recommendation | **Start here** | Fallback / second source | Only if proving costs dominate at scale |

**Decision: SP1 first.** The guest program is essentially a `no_std` Rust crate that runs the same verification logic as `ckb-light-client` — meaning the consensus-critical code can be shared, reviewed once, and proven inside the zkVM. Keep the guest zkVM-agnostic behind a trait so a RISC Zero backend is a recompile, not a rewrite.

### 6.3 Guest program specification

```rust
// Public inputs (committed in the proof)
struct PublicValues {
    old_tip_hash: [u8; 32],
    old_mmr_root: [u8; 32],
    old_cumulative_difficulty: U256,
    new_tip_hash: [u8; 32],
    new_mmr_root: [u8; 32],
    new_cumulative_difficulty: U256,
}

// Private inputs (witness)
struct Witness {
    new_tip_header: Header,
    sampled_headers: Vec<(Header, MmrProof)>,  // λ samples
    mmr_extension_path: MmrExtensionProof,      // R₀ → R₁ transition
}

fn main() {
    // 1. Eaglesong PoW check on new tip + every sampled header
    // 2. Sample heights re-derived via Fiat–Shamir from new_tip_hash —
    //    the prover cannot choose which heights to prove
    // 3. Each sampled header's MMR inclusion verified against new_mmr_root
    // 4. MMR extension proof: new_mmr_root is old_mmr_root correctly
    //    extended (binds the two tips to one chain)
    // 5. Difficulty accumulation recomputed and committed
}
```

The Fiat–Shamir derivation in step 2 is the linchpin: sample heights = PRF(new_tip_hash, i) mapped to the difficulty-weighted distribution per FlyClient. Because the tip hash isn't predictable before mining it, the prover can't grind samples. (Grinding resistance bound: the adversary gets one fresh sample-set per candidate tip they mine — folded into the λ security calculation.)

### 6.4 Proving infrastructure

- Proving time target: < 5 min per update on a GPU prover (acceptable: updates are periodic, not per-message)
- Update cadence: configurable; e.g. hourly on Ethereum mainnet (≈360 CKB blocks per update), faster on L2s where verification gas is cheap
- Decentralization path: proof generation is permissionless — anyone with the relayer + prover can submit. First mover per epoch wins; no proposer election needed because correctness is enforced by the verifier, not the prover's identity

---

## 7. Per-chain verifier implementations

### 7.1 EVM (first target)

- `LightClientStore.sol`: tip ring buffer (last K verified tips + MMR roots), update via SNARK verification, supersession by cumulative difficulty
- `CkbVerifier.sol`: stateless library — `verifyTxInclusion(bytes proof) returns (TxRecord)`, `verifyCell(bytes proof) returns (CellRecord)` — pure hashing against a stored root, ~60–100k gas
- Deploy targets in order: an L2 (Base or Arbitrum — cheap iteration, real users), then Ethereum mainnet once audited
- Blake2b note: CKB uses blake2b-256 with a personalization string for tx/MMR hashing. EVM has a blake2 *compression* precompile (EIP-152), not full blake2b — a thin Solidity wrapper around the precompile keeps inclusion verification cheap. Validate gas early; this is a silent cost driver.

### 7.2 Solana

- Native Rust program; Eaglesong and blake2b run fine in BPF within compute unit limits if headers are verified in small batches across transactions
- No ZK needed initially — state in PDAs, tip updates as a multi-transaction state machine (init → verify samples in chunks → finalize)
- Anchor for the program scaffolding, but verification core is the same shared `no_std` crate as the zkVM guest. **One verification crate, four consumers** — this is the central code-reuse bet of the whole project

### 7.3 CosmWasm

- Same shared crate compiled to Wasm; CosmWasm gas limits comfortably allow native verification in batches
- Bonus path: a future native IBC client spec ("ICS-08-style CKB client") would make CKB a first-class IBC counterparty — significant strategic value, parked as phase 4

### 7.4 Move (Aptos / Sui)

- Hardest port: no shared Rust crate — Move is its own language, hashing primitives differ (Aptos has blake2b natively? verify; Sui differs again)
- Realistic options: (a) hand-port verification to Move (audit-heavy), (b) wait for Move-chain zkVM verifier support and reuse the SNARK path
- **Defer to phase 4.** Don't let the hardest target distort the core design.

---

## 8. Relayer infrastructure

### 8.1 Design principles

- **Permissionless:** anyone can run one; the contracts accept valid proofs from any sender
- **Stateless restart:** all relayer state (local MMR, last submitted tips) reconstructable from the CKB node + destination chain reads
- **Multi-destination:** one relayer process fans out to N chains with per-chain submitters

### 8.2 Economics (honest version)

Relaying costs real money (proving compute + destination gas). Options, in order of viability:

1. **Consumer-pays:** DApps needing fresh tips pay per update via a fee hook on the contract; relayer claims the bounty with the update. Clean, but cold-start: no consumers → no bounties → no relayers
2. **Protocol-subsidized bootstrap:** ecosystem fund / grant subsidizes updates for the first year (this is exactly what CKB Eco Fund grants are for)
3. **Managed-service tier:** we run the canonical relayer with an SLA, charge teams for guaranteed freshness + dedicated support — the open network is the floor, the service is the product

Plan: 2 to bootstrap, 1 as the protocol-native mechanism, 3 as the business.

### 8.3 Failure modes

| Failure | Effect | Recovery |
|---|---|---|
| All relayers offline | Tips go stale; inclusion proofs against old tips still verify | Anyone spins up a relayer; no state loss |
| CKB-side reorg below last submitted tip | Destination contract holds a superseded tip | Next update proves heavier chain; contract supersedes and emits event; consumers respect `finality_depth` |
| Proving service outage | EVM updates stall; Solana/CosmWasm unaffected (native path) | Second prover backend (RISC Zero) as warm standby |

---

## 9. Security analysis

### 9.1 Confirmation depth / finality window

PoW has no finality. The contract exposes `finality_depth` (default: 24 blocks ≈ 4 min of CKB at ~10s blocks; conservative deployments use more — eval-exec's 12-block observation from the Cellora thread is informative for typical reorg depth, then add margin). `verify_tx_inclusion` takes a `min_confirmations` parameter; the contract checks `verified_tip_height - block_height ≥ min_confirmations`. Consumers choose their own risk.

### 9.2 The grinding bound on Fiat–Shamir sampling

Non-interactive sampling lets a miner-adversary retry tips to fish for favorable sample sets. Each retry costs a full valid PoW at current difficulty. The effective security is λ_effective = λ − log₂(grinding budget in blocks). With λ=64 and an absurd grinding budget of 2³⁰ mined-and-discarded valid blocks, 34 bits of soundness remain against that adversary — who could more profitably just 51% the chain. Documented so auditors don't rediscover it.

### 9.3 Audit surface, smallest-first

1. The shared `no_std` verification crate (consensus logic — highest stakes, ~2–3k LOC target)
2. The zkVM guest wrapper (thin)
3. Per-chain verifier contracts (mechanical, but EVM blake2b wrapper and Solana state machine need care)
4. The relayer is *not* consensus-critical — bugs there are liveness bugs only. This is the payoff of the design: the trusted computing base is the verification crate + proving system, nothing else.

### 9.4 Checkpoint binding and the height bound (soundness class flagged by Chiral)

The Chiral author articulated a soundness class that *any* checkpoint-amortized light client shares, EVM or Cardano, and this design's defenses against it are worth stating explicitly rather than leaving implicit in the reorg rule. The problem is not in PoW verification. Proving full-history membership per event is too deep, so membership is proven against a relayer-maintained checkpoint (here, a verified tip's MMR root) rather than against genesis. Membership *alone* is then insufficient: a header that was valid under an earlier checkpoint can be replayed after the checkpoint has advanced — for a fixed-size rolling window the old slot is overwritten and the stale header passes a bare membership check. The fix is a height bound: the checkpoint commits its current tip, and each inclusion proof must show the proven header sits within the last W blocks of that committed tip.

How this design must enforce it (binding requirements on §5.3 and §7.1):

1. **Verify only against the live canonical root.** Inclusion proofs verify against the *current* canonical MMR root, never a superseded one. A root whose tip was later out-weighted by a heavier chain (supersession, §4.1.3 / §8.3) must be rejected for new inclusion checks, not merely shadowed in the ring buffer. The ring buffer is a reorg-tolerance convenience, not a license to verify against any historical root.
2. **The height bound is the finality window, made two-sided and mandatory.** `verify_tx_inclusion` enforces `verified_tip_height − block_height ≥ min_confirmations` *and* `verified_tip_height − block_height ≤ W`, binding the proven header to a bounded distance below the live tip. §9.1 framed the lower bound (reorg safety); the upper bound (replay safety) is the Chiral-flagged half, and W must be no larger than the store's root-retention window.
3. **Canonical-genesis anchoring + cumulative-work-only advancement.** The checkpoint is anchored to one genesis and advances only on strictly greater cumulative difficulty (already the supersession rule), so a shallow reorg cannot advance or fork it. This is the second shared defense the author named.

This design's full-history append-only MMR (§2.2) removes the *sharpest* form of the attack — old slots are never overwritten, so membership of header-at-`k` against a given root stays sound for that root — but it does **not** remove the need for (1)–(3). The replay surface lives in *which* root the contract will verify against and *how* the proven header is bound to the live tip, not in the MMR's internal consistency. Credit to the Chiral author for the precise articulation.

---

## 10. SDK surface (developer experience)

```typescript
import { CkbProver, EvmSubmitter } from "@lumenbridge/sdk";

const prover = new CkbProver({ ckbRpc: "https://..." });

// Prove a CKB transaction to an EVM chain
const proof = await prover.proveTransaction("0xabc...", {
  minConfirmations: 24,
});

const receipt = await new EvmSubmitter(baseProvider, STORE_ADDR)
  .verifyInclusion(proof);
// receipt.txRecord → { blockNumber, txHash, outputs: [...] }
```

Solidity consumer side:

```solidity
ICkbVerifier verifier = ICkbVerifier(STORE_ADDR);
CkbTxRecord memory rec = verifier.verifyTxInclusion(proof);
require(rec.confirmed(24), "insufficient confirmations");
// act on rec.outputs — e.g. credit a deposit, release escrow
```

Design rule: **the consumer never sees MMRs, sampling, or SNARKs.** They see "prove this tx, get a verified record." Everything in this document exists so that those two calls can be boring.

---

## 11. Cost estimates (to validate in week 1 of build)

| Operation | Path | Estimated cost |
|---|---|---|
| Tip update, Ethereum L1 | Groth16 verify + storage | ~320k gas |
| Tip update, Base/Arbitrum | Same | < $0.50 |
| Tx inclusion verify, EVM | Native hashing | 60–100k gas |
| Tip update, Solana | Native, multi-tx | < $0.05 |
| Proving, per update | GPU, SP1 | $0.50–3.00 (falling) |
| Relayer infra, monthly | Node + prover + submitters | $500–1500 |

These numbers decide the business model viability — validating them with a spike benchmark (Eaglesong in SP1, blake2b gas in Solidity) is **the literal first week of engineering work**, before any architecture is committed to code.

---

## 12. Build plan

**Phase 0 — De-risk (2–3 weeks)**
- Spike: Eaglesong in SP1 guest — cycles per header, proving time for 64 headers
- Spike: blake2b-via-EIP-152 inclusion verification in Solidity — real gas number
- Spike: incremental MMR maintenance against mainnet — confirm extension-field commitment matches local computation block-by-block
- Kill criteria, written down before starting: if proving a 64-header update costs > $20 or > 30 min, the EVM path needs a custom circuit and the plan changes
- *Update (June 2026):* two external developments may collapse the Eaglesong spike from weeks to days of reading: (a) the Chiral project (§15) has working Eaglesong proving from its CKB→Cardano leg; (b) active ZK-on-CKB research is being published in the ecosystem (see §15), including a deployed Groth16 verifier on CKB-VM with measured cycle costs. Dialogue with the Chiral author is now open: they confirmed the shared-infrastructure split (CKB-side proving shared, verifiers per target chain/topology), articulated the checkpoint-binding soundness gap now captured in §9.4, and flagged a chain-accumulator proving-cost trade to compare. First action of Phase 0 is therefore: walk through the accumulator design and Eaglesong proving with them before committing original benchmarking, and treat shared Eaglesong infra as the default rather than reimplementing

**Phase 1 — Vertical slice on one L2 (6–8 weeks)**
- Shared verification crate (`no_std`, the crown jewel)
- SP1 guest + Groth16 on-chain verifier on Base testnet
- Minimal relayer (tail, prove, submit; no economics)
- Demo: prove a CKB testnet xUDT transfer inside a Base contract

**Phase 2 — Production hardening (6–8 weeks)**
- Reorg supersession, finality windows, tip ring buffer
- Relayer: restart-safety, metrics, multi-destination
- TS SDK with the two-call developer experience
- Audit of the verification crate
- Mainnet CKB → Base mainnet

**Phase 3 — Second runtime (4–6 weeks)**
- Solana native verifier from the shared crate (proves the code-reuse bet)
- Design-partner integration: one real consumer. Per §1.5, prefer a trustless-end-to-end asset for the flagship (Stable++/USDPP or an RGB++ issued asset); ccBTC integration follows with the bridge-trust-only claim

**Phase 4 — Breadth + sustainability**
- CosmWasm; IBC client spec exploration; Move evaluation
- Relayer fee hooks; managed-service tier; grant applications (CKB Eco Fund maps exactly to phase 1–2 scope)

---

## 13. Open questions (genuinely unresolved)

1. **Sampling parameterization sign-off.** λ and the difficulty-weighting distribution should be reviewed by someone who has worked on RFC 45 — this is the one place where a subtle error is catastrophic and silent. Concrete ask for Matt/Retric/Quake.
2. **Proving cell liveness.** Inclusion proves a cell *was created*. Proving it is *currently unspent* requires proving the absence of a consuming transaction — a non-inclusion proof, which the CBMT/MMR stack doesn't natively give. Options: (a) consumers accept creation-proof + CKB-side covenant patterns (the cell's lock enforces what matters), (b) a ZK-built commitment to the live cell set ("state root"), enabling direct liveness proofs, (c) optimistic claims with fraud-proof windows. Option (b) is the cleanest resolution and does not require consensus changes: a live-set commitment could itself be maintained by a proven off-chain computation, which is exactly the pattern emerging in current ZK-on-CKB research (§15). If such a commitment materializes from that direction, this SDK consumes it directly: liveness proofs become "cell ∈ live-set commitment at verified tip," and the SDK's serviceable DApp patterns expand from deposit-style flows to the full range of DeFi patterns. Watch that space before building anything parallel. This remains the question that most shapes the SDK's scope and deserves its own design doc once the direction firms up.
3. **The extension-field commitment is to the *parent's* chain root.** Off-by-one in the MMR binding (root commits to headers up to N-1) must be handled identically in the maintainer and the guest. Trivial but a classic consensus-bug shape.
4. **Header field stability.** A future CKB hard fork that alters header layout breaks every deployed verifier. Mitigation: version byte in the proof format + upgradable-with-timelock store contracts. Governance of those upgrades is a product decision (timelock + escape hatch vs immutable + redeploy).
5. **Does anyone need this at today's volumes?** The honest product question. The GTM analysis says yes (ccBTC/Stable++/UTXOSwap), but LOIs before Phase 1 completes are the real validation. If no design partner commits by end of Phase 1, that is signal to stop.

---

## 14. Alternatives considered

| Alternative | Why not |
|---|---|
| Trusted multisig bridge (status quo) | The entire point is removing this |
| Optimistic verification (fraud proofs) | Needs watchers + challenge games on every destination chain; latency (challenge window) worse than ZK proving time; complexity lands on consumers |
| Wait for a generalist (Succinct/Polyhedra) to add CKB | They have no CKB expertise or incentive; Eaglesong + MMR + NC-Max specifics are exactly the moat; being the team that ships this is the opportunity |
| Join/extend Chiral rather than build separately | Genuinely considered, and partially adopted: the right split is shared primitives (Eaglesong proving), separate products. Chiral is symmetric CKB↔Cardano research; this is one-directional CKB→EVM-first production infrastructure. Different destination ecosystems, different soundness obligations (one leg vs two), different consumers. Merging the *products* would burden each with the other's hardest problems; sharing the *circuit work* captures the collaboration value. The conversation has since happened: the author confirmed the same split (shared CKB-side proving, separate per-topology verifiers and protocols) and surfaced a *shared soundness obligation* (the checkpoint height bound, §9.4) rather than a reason to merge products. Collaboration is converging on shared Eaglesong infrastructure, not a merged protocol |
| CKB-side changes to make verification easier (e.g. switch to a SNARK-friendly hash) | Multi-year governance horizon; design must work with the chain as it exists |

---

## 15. Relationship to prior work (context for reviewers)

- `nervosnetwork/ckb-light-client` — the verification logic this SDK ports; target: share/adapt its crates inside the zkVM guest rather than reimplementing
- RFC 44/45 — protocol basis; this project adds the non-interactive transformation + foreign-runtime implementations
- **Chiral (talk.nervos.org, light paper June 2026)** — the closest prior art, and now an active correspondent. A research-stage, committee-free protocol where CKB and Cardano each verify the other via succinct on-chain light clients ("symmetric isomorphic binding"). Ran a full lifecycle on public testnets (Cardano preview ↔ CKB Pudge); status confirmed by the author as **testnet, unaudited**. Overlapping primitives (succinct CKB header verification, Eaglesong PoW proving, header-chain following, membership), different shape — Chiral is symmetric and Cardano-targeted; this SDK is one-directional (CKB → destination) and EVM-first, targeting where RGB++ asset liquidity would actually be consumed. The author confirmed the split this document proposed: **CKB-side proving (Eaglesong PoW, header-chain following, membership) is shared infrastructure; the verifier differs by target chain and topology** (their symmetric Cardano vs this one-directional EVM). The soundness gap is now understood and folded into §9.4: it is **not** in the PoW verification but in binding a checkpoint-amortized membership proof to the *live* checkpoint tip. Full-history membership is too deep to prove per event, so membership is proven against a relayer-maintained checkpoint; without a height bound, a header that was valid under an earlier checkpoint can be replayed once a fixed-size rolling checkpoint advances and overwrites the old slot. The fix — a height bound (each event proves its header sits within the last W blocks of the committed checkpoint tip), plus anchoring the checkpoint to one canonical genesis and advancing it only on strictly greater cumulative work so a shallow reorg cannot advance it — is the **same class of defense for either topology**. The author also flagged a proving-cost trade in the chain accumulator where they made a specific choice, to compare once designs are walked through properly, and is in on shared Eaglesong infrastructure. Surfaced by Matt — credit to him for the pointer.
- **ZK verification on CKB (Mulandi Cecilia, June 2026)** — published research notes ("Research Notes: What Zero-Knowledge Proofs Enable on CKB", talk.nervos.org) and `groth16-ckb`, a deployed Groth16/BN254 verifier on CKB-VM with measured costs: ~102M cycles per verification, ~2.9% of a block's cycle limit. This runs in the *opposite* direction to this SDK — verifying proofs *on* CKB versus proving CKB *to* other chains — and the two are complementary: if both mature, CKB verifies the world and the world verifies CKB, with no committee in either direction. Her work also demonstrates the SP1 toolchain operating against CKB primitives (via the DAO voting PoC analysis), which partially de-risks this design's zkVM path. Strategy: compare notes, share this document as a concrete consumer of Eaglesong proving work, and treat shared circuit infrastructure as the preferred ecosystem outcome over multiple parties independently grinding the same problems.
- The Cellora verifiable-data thread (talk.nervos.org) — the application-layer version of the same trust problem; tier-3 of that roadmap (MMR/Flyclient bundles) consumes exactly the proof formats specified here. The two projects share the proof-builder component.

### 15.1 Positioning summary (June 2026 landscape)

| Layer | Occupants | This project's stance |
|---|---|---|
| Primitives: Eaglesong proving, ZK verification toolchains, live-set commitments | Chiral (working code, research-stage), published ZK-on-CKB research (groth16-ckb, SP1 against CKB primitives) | Consume, don't compete. Shared upstream is the best outcome |
| Infrastructure: destination-chain verifiers, relayer network, SDK | **Unoccupied — this project's layer** | Build. EVM-first, one-directional, production-grade |
| Products: bridges, asset integrations | Bool, Meson, etc. (all trusted today) | Downstream consumers and design partners |
