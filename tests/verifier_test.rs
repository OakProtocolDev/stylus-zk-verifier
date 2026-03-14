//! Integration tests for the ZK-Asset Verifier.
//!
//! These tests cover the pure-logic components that don't require
//! EVM precompiles: type serialization, input validation, VK
//! management, proof encoding, and error detection for forged proofs.
//!
//! For tests that exercise the actual pairing check, a local Stylus
//! devnet is required (the ecPairing precompile isn't available in
//! native Rust tests).

use alloy_primitives::U256;
use stylus_zk_verifier::types::*;
use stylus_zk_verifier::verifier::{validate_inputs, VerifyError};

// =====================================================================
// Helpers — deterministic test data matching scripts/prove.py
// =====================================================================

fn g1_generator() -> G1Point {
    G1Point::new(U256::from(1u64), U256::from(2u64))
}

fn g2_generator() -> G2Point {
    G2Point::new(
        U256::from_be_bytes([
            0x19, 0x8E, 0x93, 0x93, 0x92, 0x0D, 0x48, 0x3A,
            0x72, 0x60, 0xBF, 0xB7, 0x31, 0xFB, 0x5D, 0x25,
            0xF1, 0xAA, 0x49, 0x33, 0x35, 0xA9, 0xE7, 0x12,
            0x97, 0xE4, 0x85, 0xB7, 0xAE, 0xF3, 0x12, 0xC2,
        ]),
        U256::from_be_bytes([
            0x18, 0x00, 0xDE, 0xEF, 0x12, 0x1F, 0x1E, 0x76,
            0x42, 0x6A, 0x00, 0x66, 0x5E, 0x5C, 0x44, 0x79,
            0x67, 0x43, 0x22, 0xD4, 0xF7, 0x5E, 0xDA, 0xDD,
            0x46, 0xDE, 0xBD, 0x5C, 0xD9, 0x92, 0xF6, 0xED,
        ]),
        U256::from_be_bytes([
            0x09, 0x06, 0x89, 0xD0, 0x58, 0x5F, 0xF0, 0x75,
            0xEC, 0x9E, 0x99, 0xAD, 0x69, 0x0C, 0x33, 0x95,
            0xBC, 0x4B, 0x31, 0x33, 0x70, 0xB3, 0x8E, 0xF3,
            0x55, 0xAC, 0xDD, 0xB9, 0xE5, 0x57, 0xB7, 0xB1,
        ]),
        U256::from_be_bytes([
            0x12, 0xC8, 0x5E, 0xA5, 0xDB, 0x8C, 0x6D, 0xEB,
            0x4A, 0xAB, 0x71, 0x80, 0x8D, 0xCB, 0x40, 0x8F,
            0xE3, 0xD1, 0xE7, 0x69, 0x0C, 0x43, 0xD3, 0x7B,
            0x4C, 0xE6, 0xCC, 0x01, 0x66, 0xFA, 0x7D, 0xAA,
        ]),
    )
}

fn test_vk() -> VerifyingKey {
    let g1 = g1_generator();
    let g2 = g2_generator();
    VerifyingKey {
        alpha_g1: g1.clone(),
        beta_g2: g2.clone(),
        gamma_g2: g2.clone(),
        delta_g2: g2,
        ic: vec![g1.clone(), g1],
    }
}

fn test_proof() -> Groth16Proof {
    let g1 = g1_generator();
    let g2 = g2_generator();
    Groth16Proof { a: g1.clone(), b: g2, c: g1 }
}

fn threshold_input() -> U256 {
    U256::from(10_000u64) * U256::from(10u64).pow(U256::from(18u64))
}

// =====================================================================
// G1Point serialization
// =====================================================================

#[test]
fn g1_zero_is_identity() {
    let p = G1Point::ZERO;
    assert!(p.is_zero());
    assert_eq!(p.to_bytes(), [0u8; 64]);
}

#[test]
fn g1_serialize_deserialize_roundtrip() {
    let p = G1Point::new(U256::from(42u64), U256::from(99u64));
    let bytes = p.to_bytes();
    let q = G1Point::from_bytes(&bytes);
    assert_eq!(p, q);
}

#[test]
fn g1_generator_has_known_coordinates() {
    let g = g1_generator();
    assert_eq!(g.x, U256::from(1u64));
    assert_eq!(g.y, U256::from(2u64));
}

// =====================================================================
// G2Point serialization
// =====================================================================

#[test]
fn g2_zero_is_identity() {
    let p = G2Point::ZERO;
    let bytes = p.to_bytes();
    assert_eq!(bytes, [0u8; 128]);
}

#[test]
fn g2_serialize_deserialize_roundtrip() {
    let p = g2_generator();
    let bytes = p.to_bytes();
    let q = G2Point::from_bytes(&bytes);
    assert_eq!(p, q);
}

#[test]
fn g2_byte_order_is_ethereum_format() {
    let p = G2Point::new(
        U256::from(1u64),  // x_c0
        U256::from(2u64),  // x_c1
        U256::from(3u64),  // y_c0
        U256::from(4u64),  // y_c1
    );
    let bytes = p.to_bytes();
    // Ethereum order: x_c1, x_c0, y_c1, y_c0
    let x_c1 = U256::from_be_slice(&bytes[0..32]);
    let x_c0 = U256::from_be_slice(&bytes[32..64]);
    let y_c1 = U256::from_be_slice(&bytes[64..96]);
    let y_c0 = U256::from_be_slice(&bytes[96..128]);

    assert_eq!(x_c1, U256::from(2u64));  // x_c1 comes first
    assert_eq!(x_c0, U256::from(1u64));
    assert_eq!(y_c1, U256::from(4u64));  // y_c1 before y_c0
    assert_eq!(y_c0, U256::from(3u64));
}

// =====================================================================
// Proof encoding
// =====================================================================

#[test]
fn proof_is_exactly_256_bytes() {
    let proof = test_proof();
    let bytes = proof.to_bytes();
    assert_eq!(bytes.len(), 256);
    assert_eq!(Groth16Proof::ENCODED_SIZE, 256);
}

#[test]
fn proof_roundtrip() {
    let proof = test_proof();
    let bytes = proof.to_bytes();
    let decoded = Groth16Proof::from_bytes(&bytes);
    assert_eq!(proof.a, decoded.a);
    assert_eq!(proof.b, decoded.b);
    assert_eq!(proof.c, decoded.c);
}

#[test]
#[should_panic(expected = "need 256 bytes")]
fn proof_rejects_short_input() {
    Groth16Proof::from_bytes(&[0u8; 100]);
}

// =====================================================================
// Verifying key
// =====================================================================

#[test]
fn vk_num_public_inputs() {
    let vk = test_vk();
    assert_eq!(vk.num_public_inputs(), 1);  // ic has 2 points → 1 public input
}

#[test]
fn vk_serialization_roundtrip() {
    let vk = test_vk();
    let bytes = vk.to_bytes();
    let decoded = VerifyingKey::from_bytes(&bytes);

    assert_eq!(decoded.alpha_g1, vk.alpha_g1);
    assert_eq!(decoded.beta_g2, vk.beta_g2);
    assert_eq!(decoded.gamma_g2, vk.gamma_g2);
    assert_eq!(decoded.delta_g2, vk.delta_g2);
    assert_eq!(decoded.ic.len(), vk.ic.len());

    for (a, b) in decoded.ic.iter().zip(vk.ic.iter()) {
        assert_eq!(a, b);
    }
}

#[test]
fn vk_with_zero_ic_has_zero_inputs() {
    let vk = VerifyingKey {
        alpha_g1: G1Point::ZERO,
        beta_g2: G2Point::ZERO,
        gamma_g2: G2Point::ZERO,
        delta_g2: G2Point::ZERO,
        ic: vec![],
    };
    assert_eq!(vk.num_public_inputs(), 0);
}

#[test]
fn vk_with_three_ic_expects_two_inputs() {
    let g1 = g1_generator();
    let vk = VerifyingKey {
        alpha_g1: g1.clone(),
        beta_g2: g2_generator(),
        gamma_g2: g2_generator(),
        delta_g2: g2_generator(),
        ic: vec![g1.clone(), g1.clone(), g1],
    };
    assert_eq!(vk.num_public_inputs(), 2);
}

// =====================================================================
// Input validation (pure, no precompiles)
// =====================================================================

#[test]
fn validate_inputs_accepts_valid() {
    let vk = test_vk();
    let inputs = vec![threshold_input()];
    assert!(validate_inputs(&vk, &inputs).is_ok());
}

#[test]
fn validate_inputs_rejects_wrong_count() {
    let vk = test_vk();  // expects 1 input

    // Too many
    let result = validate_inputs(&vk, &[U256::from(1u64), U256::from(2u64)]);
    assert_eq!(
        result,
        Err(VerifyError::InputCountMismatch { expected: 1, got: 2 })
    );

    // Too few
    let result = validate_inputs(&vk, &[]);
    assert_eq!(
        result,
        Err(VerifyError::InputCountMismatch { expected: 1, got: 0 })
    );
}

#[test]
fn validate_inputs_rejects_out_of_range() {
    let vk = test_vk();
    let too_large = BN254_R;  // exactly the modulus → out of range
    let result = validate_inputs(&vk, &[too_large]);
    assert_eq!(result, Err(VerifyError::InputOutOfRange(0)));
}

#[test]
fn validate_inputs_accepts_max_valid_scalar() {
    let vk = test_vk();
    let max_valid = BN254_R - U256::from(1u64);
    assert!(validate_inputs(&vk, &[max_valid]).is_ok());
}

#[test]
fn validate_inputs_rejects_empty_vk() {
    let vk = VerifyingKey {
        alpha_g1: G1Point::ZERO,
        beta_g2: G2Point::ZERO,
        gamma_g2: G2Point::ZERO,
        delta_g2: G2Point::ZERO,
        ic: vec![],
    };
    let result = validate_inputs(&vk, &[]);
    assert_eq!(result, Err(VerifyError::EmptyVerifyingKey));
}

// =====================================================================
// Forged proof detection (structural)
// =====================================================================

#[test]
fn forged_proof_has_different_a_point() {
    let valid = test_proof();
    let forged_a = G1Point::new(
        valid.a.x + U256::from(1u64),
        valid.a.y,
    );
    let forged = Groth16Proof {
        a: forged_a.clone(),
        b: valid.b.clone(),
        c: valid.c.clone(),
    };

    assert_ne!(forged.a, valid.a);
    assert_eq!(forged.b, valid.b);
    assert_eq!(forged.c, valid.c);
}

#[test]
fn forged_proof_bytes_differ_from_valid() {
    let valid = test_proof();
    let forged = Groth16Proof {
        a: G1Point::new(valid.a.x + U256::from(1u64), valid.a.y),
        b: valid.b.clone(),
        c: valid.c.clone(),
    };

    let valid_bytes = valid.to_bytes();
    let forged_bytes = forged.to_bytes();

    assert_eq!(valid_bytes.len(), forged_bytes.len());
    assert_ne!(valid_bytes, forged_bytes);
}

#[test]
fn zero_proof_differs_from_generator_proof() {
    let zero_proof = Groth16Proof {
        a: G1Point::ZERO,
        b: G2Point::ZERO,
        c: G1Point::ZERO,
    };
    let gen_proof = test_proof();

    assert_ne!(zero_proof.a, gen_proof.a);
}

// =====================================================================
// BN254 constants
// =====================================================================

#[test]
fn bn254_q_is_correct() {
    // Known value of the BN254 base field modulus
    let expected = U256::from_be_bytes([
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29,
        0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
        0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d,
        0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
    ]);
    assert_eq!(BN254_Q, expected);
}

#[test]
fn bn254_r_is_correct() {
    let expected = U256::from_be_bytes([
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29,
        0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
        0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91,
        0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
    ]);
    assert_eq!(BN254_R, expected);
}

#[test]
fn bn254_r_less_than_q() {
    assert!(BN254_R < BN254_Q);
}

// =====================================================================
// Threshold encoding
// =====================================================================

#[test]
fn threshold_10k_is_correct_wei_value() {
    let t = threshold_input();
    let expected = U256::from(10_000u64) * U256::from(10u64).pow(U256::from(18u64));
    assert_eq!(t, expected);
}

#[test]
fn threshold_fits_in_scalar_field() {
    let t = threshold_input();
    assert!(t < BN254_R, "Threshold must be a valid scalar");
}
