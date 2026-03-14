# Stylus ZK-Asset Verifier

Minimalistic Groth16 proof verifier on **Arbitrum Stylus** — proves "I hold
≥ $10,000 in assets" without revealing wallet contents, built in Rust with
gas-optimized BN254 precompile calls.

## Features

- **Groth16 verification** — constant-size proofs (256 bytes), constant-time verification
- **BN254 precompile delegation** — ecAdd (0x06), ecMul (0x07), ecPairing (0x08)
- **90% cheaper glue code** — Rust/WASM eliminates Solidity's ABI encoding and memory overhead
- **On-chain registry** — verified users are recorded with timestamps for freshness checks
- **Threshold binding** — public input must match the on-chain threshold, preventing forgery
- **Circom-compatible** — works with standard snarkjs/Circom proof generation tooling

## Quick Start

```bash
# Build
cargo build --release --target wasm32-unknown-unknown

# Test
cargo test

# Generate test vectors
cd scripts && pip install -r requirements.txt
python prove.py --generate
```

## Project Structure

```
src/
├── lib.rs          Contract entrypoint, VK storage, proof verification, user registry
├── types.rs        G1Point, G2Point, Groth16Proof, VerifyingKey, BN254 constants
├── bn254.rs        EVM precompile wrappers: ec_add, ec_mul, ec_pairing, msm
└── verifier.rs     Groth16 algorithm: input validation, IC accumulation, pairing check

scripts/
├── prove.py            Test vector generator + on-chain submitter
└── requirements.txt

tests/
└── verifier_test.rs    30+ tests: serialization, validation, forgery detection
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full cryptographic deep-dive.

## License

MIT
