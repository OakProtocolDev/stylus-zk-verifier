//! # Minimalistic ZK-Asset Verifier — Arbitrum Stylus
//!
//! On-chain Groth16 proof verifier for privacy-preserving asset
//! attestations.  Proves "I have > $10,000 in assets" without
//! revealing which tokens or how much.
//!
//! ## Architecture
//!
//! 1. Contract owner registers a **Verifying Key** (VK) produced by
//!    a trusted Groth16 setup (Circom / snarkjs).
//! 2. Any user submits a proof + public inputs.  The contract calls
//!    the BN254 precompiles (ecAdd, ecMul, ecPairing) to verify.
//! 3. On success, the user's address is recorded in a `verified`
//!    registry that other contracts can query.

#![cfg_attr(not(feature = "export-abi"), no_main)]
extern crate alloc;

pub mod bn254;
pub mod types;
pub mod verifier;

use alloc::vec::Vec;
use alloy_primitives::{Address, U256};
use stylus_sdk::{block, msg, prelude::*};

use types::{Groth16Proof, VerifyingKey};
use verifier::verify_proof;

// -----------------------------------------------------------------------
// Solidity event / error declarations
// -----------------------------------------------------------------------

use alloy_sol_types::sol;

sol! {
    event ProofVerified(address indexed user, uint64 timestamp, bool valid);
    event VerifyingKeyUpdated(address indexed updater, uint64 timestamp);

    error Unauthorized();
    error AlreadyInitialized();
    error NoVerifyingKey();
    error InvalidProofLength();
    error InvalidPublicInputCount(uint64 expected, uint64 got);
    error ProofInvalid();
}

// -----------------------------------------------------------------------
// Contract storage
// -----------------------------------------------------------------------

sol_storage! {
    #[entrypoint]
    pub struct ZkAssetVerifier {
        /// Contract owner — can update verifying keys.
        address owner;

        /// Whether a verifying key has been set.
        bool vk_set;

        /// Serialized verifying key (variable-length blob).
        /// Stored as a sequence of 32-byte words in a map for gas-efficient
        /// random access. `vk_len` tracks the total byte length.
        uint256 vk_len;
        mapping(uint256 => uint256) vk_data;

        /// Registry: verified[user] = timestamp of last successful verification.
        mapping(address => uint256) verified;

        /// Total successful verifications counter.
        uint64 total_verifications;

        /// Minimum asset threshold (public input #0 in the circuit).
        uint256 asset_threshold;
    }
}

// -----------------------------------------------------------------------
// Public API
// -----------------------------------------------------------------------

#[public]
impl ZkAssetVerifier {
    // =================================================================
    // Initialization
    // =================================================================

    /// One-time setup.  Sets the owner and the default threshold ($10,000).
    pub fn initialize(&mut self) {
        let current = self.owner.get();
        assert!(current == Address::ZERO, "ZkVerifier: already initialized");
        self.owner.set(msg::sender());
        // Default threshold: 10_000 * 1e18  (assuming 18-decimal USD-like token)
        self.asset_threshold.set(U256::from(10_000u64) * U256::from(10u64).pow(U256::from(18u64)));
    }

    // =================================================================
    // Verifying key management
    // =================================================================

    /// Upload a serialized Groth16 verifying key.
    ///
    /// Only the contract owner may call this.  The VK is stored as
    /// 32-byte chunks in `vk_data` for gas-efficient retrieval.
    pub fn set_verifying_key(&mut self, vk_bytes: Vec<u8>) {
        assert_eq!(msg::sender(), self.owner.get(), "ZkVerifier: not owner");
        assert!(!vk_bytes.is_empty(), "ZkVerifier: empty VK");

        let len = vk_bytes.len();
        self.vk_len.set(U256::from(len));

        let chunks = (len + 31) / 32;
        for i in 0..chunks {
            let start = i * 32;
            let end = core::cmp::min(start + 32, len);
            let mut word = [0u8; 32];
            word[..end - start].copy_from_slice(&vk_bytes[start..end]);
            self.vk_data
                .setter(U256::from(i))
                .set(U256::from_be_bytes(word));
        }

        self.vk_set.set(true);
    }

    /// Read back the stored verifying key (for off-chain tooling).
    pub fn get_verifying_key(&self) -> Vec<u8> {
        let len = self.vk_len.get().to::<usize>();
        if len == 0 {
            return Vec::new();
        }

        let chunks = (len + 31) / 32;
        let mut buf = Vec::with_capacity(chunks * 32);
        for i in 0..chunks {
            let word = self.vk_data.get(U256::from(i));
            buf.extend_from_slice(&word.to_be_bytes::<32>());
        }
        buf.truncate(len);
        buf
    }

    // =================================================================
    // Proof verification
    // =================================================================

    /// Verify a Groth16 proof that the caller holds ≥ threshold in assets.
    ///
    /// # Parameters
    ///
    /// * `proof_data`     — 256 bytes: A(64) ‖ B(128) ‖ C(64)
    /// * `public_inputs`  — the public signals from the circuit.
    ///                      `public_inputs[0]` must equal the asset threshold.
    ///
    /// # Effects
    ///
    /// On success, records `verified[msg.sender] = block.timestamp`
    /// and increments the global counter.
    pub fn verify_asset_proof(
        &mut self,
        proof_data: Vec<u8>,
        public_inputs: Vec<U256>,
    ) -> bool {
        assert!(self.vk_set.get(), "ZkVerifier: no verifying key set");
        assert_eq!(
            proof_data.len(),
            Groth16Proof::ENCODED_SIZE,
            "ZkVerifier: proof must be 256 bytes"
        );

        let vk_bytes = self.get_verifying_key();
        let vk = VerifyingKey::from_bytes(&vk_bytes);

        assert_eq!(
            public_inputs.len(),
            vk.num_public_inputs(),
            "ZkVerifier: input count mismatch"
        );

        // The first public input must match the on-chain threshold.
        if !public_inputs.is_empty() {
            let threshold = self.asset_threshold.get();
            assert_eq!(
                public_inputs[0], threshold,
                "ZkVerifier: threshold mismatch"
            );
        }

        let proof = Groth16Proof::from_bytes(&proof_data);

        let result = verify_proof(&vk, &proof, &public_inputs);

        let valid = match result {
            Ok(v) => v,
            Err(_) => false,
        };

        if valid {
            let now = U256::from(block::timestamp());
            self.verified.setter(msg::sender()).set(now);

            let count = self.total_verifications.get();
            self.total_verifications.set(count + 1);
        }

        valid
    }

    /// Check whether `user` has been verified.
    ///
    /// Returns the verification timestamp, or 0 if never verified.
    pub fn is_verified(&self, user: Address) -> U256 {
        self.verified.get(user)
    }

    /// Check whether `user` was verified within the last `max_age` seconds.
    pub fn is_verified_recently(&self, user: Address, max_age: u64) -> bool {
        let ts = self.verified.get(user);
        if ts.is_zero() {
            return false;
        }
        let now = U256::from(block::timestamp());
        let age = now - ts;
        age <= U256::from(max_age)
    }

    // =================================================================
    // Admin
    // =================================================================

    /// Update the minimum asset threshold.  Owner only.
    pub fn set_threshold(&mut self, new_threshold: U256) {
        assert_eq!(msg::sender(), self.owner.get(), "ZkVerifier: not owner");
        self.asset_threshold.set(new_threshold);
    }

    /// Transfer ownership.
    pub fn transfer_ownership(&mut self, new_owner: Address) {
        assert_eq!(msg::sender(), self.owner.get(), "ZkVerifier: not owner");
        assert!(new_owner != Address::ZERO, "ZkVerifier: zero address");
        self.owner.set(new_owner);
    }

    // =================================================================
    // Views
    // =================================================================

    pub fn get_owner(&self) -> Address {
        self.owner.get()
    }

    pub fn get_threshold(&self) -> U256 {
        self.asset_threshold.get()
    }

    pub fn get_total_verifications(&self) -> u64 {
        self.total_verifications.get()
    }

    pub fn has_verifying_key(&self) -> bool {
        self.vk_set.get()
    }
}
