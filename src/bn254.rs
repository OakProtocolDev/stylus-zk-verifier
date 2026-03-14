//! BN254 elliptic-curve operations via EVM precompiles.
//!
//! Instead of implementing modular exponentiation and pairing
//! arithmetic in WASM (extremely expensive), we delegate to the
//! Ethereum precompiles at fixed addresses:
//!
//! | Address | EIP   | Operation              | Gas (Arbitrum) |
//! |---------|-------|------------------------|----------------|
//! | 0x06    | 196   | ecAdd  (G1 + G1)       | 150            |
//! | 0x07    | 196   | ecMul  (scalar · G1)   | 6 000          |
//! | 0x08    | 197   | ecPairing              | 45 000 + k·34 000 |
//!
//! These precompiles operate on the BN254 (alt_bn128) curve which is
//! the standard for Groth16 proofs in the Ethereum ecosystem.

use alloc::vec::Vec;
use alloy_primitives::{Address, U256};
use stylus_sdk::call::RawCall;

use crate::types::{G1Point, G2Point};

/// Precompile addresses.
const EC_ADD: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x06,
]);
const EC_MUL: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07,
]);
const EC_PAIRING: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08,
]);

// -----------------------------------------------------------------------
// G1 addition:  P + Q
// -----------------------------------------------------------------------

/// Add two G1 points via the ecAdd precompile (0x06).
///
/// Input:  128 bytes  = P.x(32) ‖ P.y(32) ‖ Q.x(32) ‖ Q.y(32)
/// Output:  64 bytes  = R.x(32) ‖ R.y(32)
pub fn ec_add(p: &G1Point, q: &G1Point) -> G1Point {
    let mut input = [0u8; 128];
    input[0..64].copy_from_slice(&p.to_bytes());
    input[64..128].copy_from_slice(&q.to_bytes());

    let result = RawCall::new()
        .call(EC_ADD, &input)
        .expect("bn254: ecAdd precompile failed");

    G1Point::from_bytes(&result)
}

// -----------------------------------------------------------------------
// G1 scalar multiplication:  s · P
// -----------------------------------------------------------------------

/// Multiply a G1 point by a scalar via the ecMul precompile (0x07).
///
/// Input:  96 bytes  = P.x(32) ‖ P.y(32) ‖ s(32)
/// Output: 64 bytes  = R.x(32) ‖ R.y(32)
pub fn ec_mul(p: &G1Point, s: U256) -> G1Point {
    let mut input = [0u8; 96];
    input[0..64].copy_from_slice(&p.to_bytes());
    input[64..96].copy_from_slice(&s.to_be_bytes::<32>());

    let result = RawCall::new()
        .call(EC_MUL, &input)
        .expect("bn254: ecMul precompile failed");

    G1Point::from_bytes(&result)
}

// -----------------------------------------------------------------------
// G1 negation:  -P  (flip y coordinate mod q)
// -----------------------------------------------------------------------

/// Negate a G1 point: -P = (x, q - y).
///
/// Pure arithmetic — no precompile needed.
pub fn ec_negate(p: &G1Point) -> G1Point {
    if p.is_zero() {
        return G1Point::ZERO;
    }
    let q = crate::types::BN254_Q;
    G1Point::new(p.x, q - p.y)
}

// -----------------------------------------------------------------------
// Pairing check:  e(a1, b1) · e(a2, b2) · ... == 1
// -----------------------------------------------------------------------

/// Verify a pairing equation via the ecPairing precompile (0x08).
///
/// Each pair is `(G1, G2)`.  The precompile returns `1` if
/// `∏ e(aᵢ, bᵢ) == 1` in GT, else `0`.
///
/// Input:  k × 192 bytes  (each pair: G1(64) ‖ G2(128))
/// Output: 32 bytes       (0x00..01 for success)
pub fn ec_pairing(pairs: &[(G1Point, G2Point)]) -> bool {
    let pair_size = 64 + 128; // 192 bytes per pair
    let mut input = Vec::with_capacity(pairs.len() * pair_size);

    for (g1, g2) in pairs {
        input.extend_from_slice(&g1.to_bytes());
        input.extend_from_slice(&g2.to_bytes());
    }

    let result = RawCall::new()
        .call(EC_PAIRING, &input)
        .expect("bn254: ecPairing precompile failed");

    if result.len() < 32 {
        return false;
    }

    U256::from_be_slice(&result[..32]) == U256::from(1u64)
}

// -----------------------------------------------------------------------
// Composite: multi-scalar-mul  ∑ sᵢ · Pᵢ  (used for IC accumulation)
// -----------------------------------------------------------------------

/// Compute `base + ∑ (scalars[i] · points[i])` using ecMul + ecAdd.
///
/// This is the inner loop of the Groth16 verifier that combines
/// the public inputs with the verification key's IC points.
pub fn msm(base: &G1Point, points: &[G1Point], scalars: &[U256]) -> G1Point {
    assert_eq!(points.len(), scalars.len(), "bn254: msm length mismatch");

    let mut acc = base.clone();
    for (p, s) in points.iter().zip(scalars.iter()) {
        let term = ec_mul(p, *s);
        acc = ec_add(&acc, &term);
    }
    acc
}
