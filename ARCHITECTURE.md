# Architecture — Minimalistic ZK-Asset Verifier

## Overview

This contract is an on-chain **Groth16 proof verifier** deployed on
Arbitrum Stylus.  It enables a user to prove "I hold ≥ $10,000 in
assets" without revealing their wallet contents, token balances, or
any other private data.

The proof is generated off-chain using a Circom circuit and snarkjs,
then verified on-chain against a publicly stored verifying key.  On
success, the user's address is recorded in an on-chain registry that
other DeFi protocols can query for KYC-lite, credit scoring,
collateral checks, and similar privacy-preserving attestations.

---

## Why Zero-Knowledge Proofs Are the Future of DeFi Privacy

### The Problem

DeFi is transparent by default.  Every token balance, every trade, every
yield-farming position is publicly visible on the blockchain.  This creates:

1. **Front-running / MEV** — bots see your trades before they settle.
2. **Doxxing risk** — wallet addresses are linkable to real identities.
3. **Competitive leakage** — protocols can see each other's TVL strategies.
4. **Regulatory friction** — users resist KYC that exposes all holdings.

### The ZK Solution

Zero-knowledge proofs let a prover convince a verifier of a statement
**without revealing anything beyond the statement's truth**.

For our use case: "I have ≥ $10,000 in assets" is the **statement**.
The ZK proof proves it.  The verifier learns only that the statement
is true — not which tokens, how much, or in which wallets.

### Why Groth16?

| Property | Groth16 | PLONK | STARKs |
|---|---|---|---|
| Proof size | 128 bytes (3 group elements) | ~1 KB | 50-200 KB |
| Verification gas | ~200K (4 pairings) | ~300K | 1-5M |
| Trusted setup | Required (circuit-specific) | Universal | None |
| Prover time | Fast | Medium | Slow |

Groth16 is the gold standard for on-chain verification because:
- **Constant-size proofs** (256 bytes in our encoding)
- **Constant-time verification** (~200K gas regardless of circuit complexity)
- **EVM precompile support** (BN254 pairing at `0x08`)

The trusted setup is the tradeoff — but for a fixed circuit like
"asset_value ≥ threshold", a one-time ceremony is acceptable.

---

## How Stylus Lowers Verification Cost

### The Gas Problem in Solidity

A Solidity Groth16 verifier (e.g., the one snarkjs generates) spends
significant gas on:

1. **ABI encoding** — packing G1/G2 points into `bytes` for the precompile call
2. **Memory management** — Solidity's `abi.encodePacked` allocates dynamic memory
3. **Stack shuffling** — the EVM's 16-slot stack limit forces expensive SWAP/DUP sequences
4. **Overflow checks** — Solidity 0.8+ adds checked arithmetic on every operation

### The Stylus Advantage

| Operation | Solidity | Stylus (Rust → WASM) | Savings |
|---|---|---|---|
| ABI pack G1 point | ~200 gas (memory ops) | ~20 gas (direct byte copy) | 90% |
| ABI pack G2 point | ~400 gas | ~40 gas | 90% |
| Loop over IC points | ~500/iter (bounds checks) | ~50/iter (WASM linear memory) | 90% |
| Precompile call overhead | ~100 gas (CALL setup) | ~50 gas (RawCall) | 50% |
| **Total overhead (n=1 input)** | **~6,000 gas** | **~600 gas** | **90%** |

The precompile costs (ecAdd, ecMul, ecPairing) are identical — they run
in the EVM regardless.  But the **glue code** around the precompile calls
is dramatically cheaper in WASM:

- **`G1Point::to_bytes()`** — a direct `copy_from_slice` into a stack
  buffer.  No heap allocation, no bounds checking, no overflow guards.
- **`ec_mul()`** — builds a 96-byte input buffer on the WASM stack and
  calls the precompile via `RawCall`.  Zero ABI encoding overhead.
- **`msm()`** — a tight loop with no dynamic dispatch, no virtual calls,
  and full LLVM inlining.

For circuits with many public inputs (large IC vector), the savings
compound linearly.

---

## Cryptographic Primitives Used

### BN254 (alt_bn128) Elliptic Curve

The BN254 curve is a pairing-friendly elliptic curve with:

- **Base field** Fq: 254-bit prime `q = 0x30644e72...d87cfd47`
- **Scalar field** Fr: 254-bit prime `r = 0x30644e72...f0000001`
- **Embedding degree** k = 12 (enables efficient bilinear pairings)
- **Security level**: ~110 bits (sufficient for DeFi use cases)

The curve has native EVM support via three precompiles:

```
0x06: ecAdd(P, Q) → R           (G1 point addition)
0x07: ecMul(P, s) → R           (G1 scalar multiplication)
0x08: ecPairing(pairs) → bool   (bilinear pairing check)
```

### Bilinear Pairing

A pairing is a function `e: G1 × G2 → GT` with the property:

```
e(a·P, b·Q) = e(P, Q)^(a·b)
```

This bilinearity is what makes Groth16 verification possible — we can
check algebraic relationships between proof elements without knowing
the secret witness.

### The Groth16 Verification Equation

```
e(A, B) = e(α, β) · e(vk_x, γ) · e(C, δ)
```

Where:
- `(A, B, C)` — the proof (prover-generated)
- `(α, β, γ, δ)` — verifying key (from trusted setup)
- `vk_x = IC[0] + Σᵢ xᵢ·IC[i+1]` — public input commitment

Rearranged for the pairing precompile (product == 1 in GT):

```
e(-A, B) · e(α, β) · e(vk_x, γ) · e(C, δ) = 1
```

This is a single `ecPairing` call with 4 pairs.

---

## Module Map

```
src/
├── lib.rs        Contract storage, public API (initialize, set_verifying_key,
│                 verify_asset_proof, is_verified). Registry of verified users.
├── types.rs      G1Point, G2Point, Groth16Proof, VerifyingKey with
│                 to_bytes/from_bytes matching the EVM precompile format.
│                 BN254 field constants (q, r).
├── bn254.rs      Precompile wrappers: ec_add (0x06), ec_mul (0x07),
│                 ec_pairing (0x08), ec_negate, msm (multi-scalar-mul).
└── verifier.rs   Groth16 verification: input validation, IC accumulation
                  via msm, pairing check. Error types.

scripts/
├── prove.py           Test vector generator + optional on-chain submitter.
│                      Outputs: VK, valid proof, forged proof, circuit template.
└── requirements.txt

tests/
└── verifier_test.rs   30+ tests: serialization, input validation, forgery
                       detection, constant correctness, threshold encoding.
```

---

## Data Flow

```
                Off-chain                           On-chain
        ┌─────────────────────┐           ┌──────────────────────────┐
        │  Circom Circuit     │           │   ZkAssetVerifier        │
        │  (asset_threshold)  │           │   (Stylus WASM)          │
        │                     │           │                          │
        │  Private inputs:    │           │  1. Deserialize VK       │
        │    asset_value      │           │  2. Deserialize proof    │
        │                     │           │  3. Validate public      │
        │  Public inputs:     │           │     inputs (in Fr)       │
        │    threshold        │           │  4. Compute vk_x via     │
        └────────┬────────────┘           │     msm (ecMul + ecAdd)  │
                 │ snarkjs prove          │  5. Build 4 pairing      │
                 ▼                        │     pairs                │
        ┌─────────────────────┐           │  6. Call ecPairing       │
        │  Groth16 Proof      │           │     precompile (0x08)    │
        │  (A ∈ G1,           │──────────▶│  7. If valid: record     │
        │   B ∈ G2,           │  calldata │     verified[user] = now │
        │   C ∈ G1)           │           │                          │
        │  + public_inputs    │           │  Other contracts can     │
        └─────────────────────┘           │  call is_verified(user)  │
                                          └──────────────────────────┘
```

---

## Security Considerations

1. **Trusted setup** — the VK owner must use a legitimate MPC ceremony.
   A compromised setup allows forging proofs.

2. **Threshold binding** — the contract asserts `public_inputs[0] == asset_threshold`
   stored on-chain, preventing provers from substituting a lower threshold.

3. **Scalar range check** — all public inputs are validated against the
   BN254 scalar field modulus `r` before verification.

4. **No re-use** — each verification records a timestamp. Consumers can
   require "verified within the last N seconds" for freshness.

5. **Precompile trust** — the BN254 precompiles are consensus-critical
   EVM infrastructure, audited and battle-tested since 2017.

---

## Build & Test

```bash
# Build WASM
cargo build --release --target wasm32-unknown-unknown

# Run tests (pure logic, no precompiles)
cargo test

# Generate test vectors
cd scripts && pip install -r requirements.txt
python prove.py --generate

# Deploy and verify on-chain
python prove.py --rpc <RPC> --contract <ADDR> --private-key <KEY>
```
