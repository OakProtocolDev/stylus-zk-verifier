//! Groth16 proof verification algorithm.
//!
//! ## The Verification Equation
//!
//! A Groth16 proof `(A, B, C)` is valid for public inputs `[x₁, …, xₙ]`
//! and verifying key `(α, β, γ, δ, IC)` if and only if:
//!
//! ```text
//! e(A, B) == e(α, β) · e(vk_x, γ) · e(C, δ)
//! ```
//!
//! where `vk_x = IC[0] + Σᵢ xᵢ · IC[i+1]` is the public-input
//! commitment (a multi-scalar multiplication in G1).
//!
//! By moving all terms to one side we get the **pairing product equation**:
//!
//! ```text
//! e(-A, B) · e(α, β) · e(vk_x, γ) · e(C, δ) == 1
//! ```
//!
//! which is exactly what the `ecPairing` precompile checks in a
//! single call with 4 G1/G2 pairs.
//!
//! ## Gas Breakdown (Arbitrum, k=4 pairs)
//!
//! | Step                   | Gas       |
//! |------------------------|-----------|
//! | n × ecMul (IC accum.)  | n × 6 000 |
//! | n × ecAdd (IC accum.)  | n × 150   |
//! | 1 × ecPairing (4 pairs)| 45 000 + 4 × 34 000 = 181 000 |
//! | **Total (n=1)**        | **~187 150** |
//!
//! In pure Solidity the pairing alone costs >200k gas because the ABI
//! encoding overhead is larger. In Stylus we skip ABI encoding and
//! pass raw bytes directly to the precompile.

use alloc::vec;
use alloy_primitives::U256;

use crate::bn254::{ec_negate, ec_pairing, msm};
use crate::types::{Groth16Proof, VerifyingKey};

/// Errors that can occur during verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Number of public inputs doesn't match the verifying key.
    InputCountMismatch { expected: usize, got: usize },
    /// A public input is not in the scalar field Fr.
    InputOutOfRange(usize),
    /// The pairing check failed — proof is invalid.
    PairingCheckFailed,
    /// The verifying key has no IC points.
    EmptyVerifyingKey,
}

/// Verify a Groth16 proof against a verifying key and public inputs.
///
/// Returns `Ok(true)` if the proof is valid, `Ok(false)` if the pairing
/// check fails cleanly, and `Err` on structural problems (wrong input
/// count, out-of-range scalars, etc.).
pub fn verify_proof(
    vk: &VerifyingKey,
    proof: &Groth16Proof,
    public_inputs: &[U256],
) -> Result<bool, VerifyError> {
    // --- Structural checks ---

    if vk.ic.is_empty() {
        return Err(VerifyError::EmptyVerifyingKey);
    }

    let expected = vk.num_public_inputs();
    if public_inputs.len() != expected {
        return Err(VerifyError::InputCountMismatch {
            expected,
            got: public_inputs.len(),
        });
    }

    let r = crate::types::BN254_R;
    for (i, inp) in public_inputs.iter().enumerate() {
        if *inp >= r {
            return Err(VerifyError::InputOutOfRange(i));
        }
    }

    // --- Compute vk_x = IC[0] + Σ (input[i] · IC[i+1]) ---

    let vk_x = msm(&vk.ic[0], &vk.ic[1..], public_inputs);

    // --- Build the 4-pair pairing input ---
    //
    //   e(-A, B) · e(α, β) · e(vk_x, γ) · e(C, δ) == 1

    let neg_a = ec_negate(&proof.a);

    let pairs = vec![
        (neg_a, proof.b.clone()),
        (vk.alpha_g1.clone(), vk.beta_g2.clone()),
        (vk_x, vk.gamma_g2.clone()),
        (proof.c.clone(), vk.delta_g2.clone()),
    ];

    let result = ec_pairing(&pairs);

    Ok(result)
}

/// Verify a proof and return a simple bool (panics on structural errors).
///
/// Convenience wrapper for contract-level calls where a revert on bad
/// structure is acceptable.
pub fn verify_proof_strict(
    vk: &VerifyingKey,
    proof: &Groth16Proof,
    public_inputs: &[U256],
) -> bool {
    match verify_proof(vk, proof, public_inputs) {
        Ok(valid) => valid,
        Err(e) => panic!("ZkVerifier: verification error: {:?}", e),
    }
}

// -----------------------------------------------------------------------
// Pure (non-precompile) helpers for testing
// -----------------------------------------------------------------------

/// Validate that public inputs are in-range without calling precompiles.
/// Useful for off-chain pre-checks.
pub fn validate_inputs(vk: &VerifyingKey, public_inputs: &[U256]) -> Result<(), VerifyError> {
    if vk.ic.is_empty() {
        return Err(VerifyError::EmptyVerifyingKey);
    }
    let expected = vk.num_public_inputs();
    if public_inputs.len() != expected {
        return Err(VerifyError::InputCountMismatch {
            expected,
            got: public_inputs.len(),
        });
    }
    let r = crate::types::BN254_R;
    for (i, inp) in public_inputs.iter().enumerate() {
        if *inp >= r {
            return Err(VerifyError::InputOutOfRange(i));
        }
    }
    Ok(())
}
