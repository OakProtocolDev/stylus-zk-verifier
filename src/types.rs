//! Cryptographic types for Groth16 verification over BN254.
//!
//! All points are stored in uncompressed affine form to match the
//! ABI layout expected by the EVM bn256 precompiles (EIP-196/197).

use alloc::vec::Vec;
use alloy_primitives::U256;

/// BN254 base field modulus `q`.
pub const BN254_Q: U256 = U256::from_be_bytes([
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29,
    0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d,
    0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
]);

/// BN254 scalar field modulus `r` (order of G1).
pub const BN254_R: U256 = U256::from_be_bytes([
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29,
    0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91,
    0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
]);

// -----------------------------------------------------------------------
// G1 Point (affine, uncompressed) — lives on the base field Fq
// -----------------------------------------------------------------------

/// A point on the BN254 G1 curve in affine coordinates.
///
/// The identity (point at infinity) is represented as `(0, 0)`.
/// Storage: 64 bytes — matches the precompile input format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct G1Point {
    pub x: U256,
    pub y: U256,
}

impl G1Point {
    pub const ZERO: Self = Self { x: U256::ZERO, y: U256::ZERO };

    #[inline]
    pub fn new(x: U256, y: U256) -> Self {
        Self { x, y }
    }

    /// Serialize to 64 bytes (big-endian x ‖ y) for precompile input.
    #[inline]
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0..32].copy_from_slice(&self.x.to_be_bytes::<32>());
        buf[32..64].copy_from_slice(&self.y.to_be_bytes::<32>());
        buf
    }

    /// Deserialize from 64 bytes (big-endian).
    #[inline]
    pub fn from_bytes(data: &[u8]) -> Self {
        assert!(data.len() >= 64, "G1Point: need 64 bytes");
        Self {
            x: U256::from_be_slice(&data[0..32]),
            y: U256::from_be_slice(&data[32..64]),
        }
    }

    /// True if this is the identity element.
    #[inline]
    pub fn is_zero(&self) -> bool {
        self.x.is_zero() && self.y.is_zero()
    }
}

// -----------------------------------------------------------------------
// G2 Point (affine, uncompressed) — extension field Fq2
// -----------------------------------------------------------------------

/// A point on the BN254 G2 curve (twist) in affine Fq2 coordinates.
///
/// Each coordinate is a pair `(c0, c1)` representing `c0 + c1·u`
/// where `u² = -1` in Fq2.
///
/// Storage: 128 bytes — matches the pairing precompile format
/// **in Ethereum byte order**: `x_c1 ‖ x_c0 ‖ y_c1 ‖ y_c0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct G2Point {
    pub x_c0: U256,
    pub x_c1: U256,
    pub y_c0: U256,
    pub y_c1: U256,
}

impl G2Point {
    pub const ZERO: Self = Self {
        x_c0: U256::ZERO, x_c1: U256::ZERO,
        y_c0: U256::ZERO, y_c1: U256::ZERO,
    };

    #[inline]
    pub fn new(x_c0: U256, x_c1: U256, y_c0: U256, y_c1: U256) -> Self {
        Self { x_c0, x_c1, y_c0, y_c1 }
    }

    /// Serialize to 128 bytes in the Ethereum pairing-precompile order:
    /// `x_c1(32) ‖ x_c0(32) ‖ y_c1(32) ‖ y_c0(32)`
    #[inline]
    pub fn to_bytes(&self) -> [u8; 128] {
        let mut buf = [0u8; 128];
        buf[0..32].copy_from_slice(&self.x_c1.to_be_bytes::<32>());
        buf[32..64].copy_from_slice(&self.x_c0.to_be_bytes::<32>());
        buf[64..96].copy_from_slice(&self.y_c1.to_be_bytes::<32>());
        buf[96..128].copy_from_slice(&self.y_c0.to_be_bytes::<32>());
        buf
    }

    /// Deserialize from 128 bytes (Ethereum byte order).
    #[inline]
    pub fn from_bytes(data: &[u8]) -> Self {
        assert!(data.len() >= 128, "G2Point: need 128 bytes");
        Self {
            x_c1: U256::from_be_slice(&data[0..32]),
            x_c0: U256::from_be_slice(&data[32..64]),
            y_c1: U256::from_be_slice(&data[64..96]),
            y_c0: U256::from_be_slice(&data[96..128]),
        }
    }
}

// -----------------------------------------------------------------------
// Groth16 proof  (3 group elements)
// -----------------------------------------------------------------------

/// A Groth16 proof consisting of three curve points.
///
/// - `a` ∈ G1
/// - `b` ∈ G2
/// - `c` ∈ G1
#[derive(Clone, Debug)]
pub struct Groth16Proof {
    pub a: G1Point,
    pub b: G2Point,
    pub c: G1Point,
}

impl Groth16Proof {
    /// Total ABI-encoded size: 64 (A) + 128 (B) + 64 (C) = 256 bytes.
    pub const ENCODED_SIZE: usize = 256;

    /// Decode from a flat 256-byte buffer.
    pub fn from_bytes(data: &[u8]) -> Self {
        assert!(data.len() >= Self::ENCODED_SIZE, "Proof: need 256 bytes");
        Self {
            a: G1Point::from_bytes(&data[0..64]),
            b: G2Point::from_bytes(&data[64..192]),
            c: G1Point::from_bytes(&data[192..256]),
        }
    }

    /// Encode to a flat 256-byte buffer.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(Self::ENCODED_SIZE);
        buf.extend_from_slice(&self.a.to_bytes());
        buf.extend_from_slice(&self.b.to_bytes());
        buf.extend_from_slice(&self.c.to_bytes());
        buf
    }
}

// -----------------------------------------------------------------------
// Verifying key  (generated by trusted setup)
// -----------------------------------------------------------------------

/// Groth16 verifying key for a specific circuit.
///
/// - `alpha_g1`, `beta_g2`, `gamma_g2`, `delta_g2` — fixed curve points
///   from the trusted setup.
/// - `ic` — "input commitments": one G1 point per public input + 1.
///   `ic[0]` is the constant term; `ic[1..n]` correspond to public inputs.
#[derive(Clone, Debug)]
pub struct VerifyingKey {
    pub alpha_g1: G1Point,
    pub beta_g2: G2Point,
    pub gamma_g2: G2Point,
    pub delta_g2: G2Point,
    pub ic: Vec<G1Point>,
}

impl VerifyingKey {
    /// Number of public inputs this VK expects.
    pub fn num_public_inputs(&self) -> usize {
        if self.ic.is_empty() { 0 } else { self.ic.len() - 1 }
    }

    /// Serialize: alpha(64) + beta(128) + gamma(128) + delta(128) + ic_len(32) + ic_data.
    pub fn to_bytes(&self) -> Vec<u8> {
        let ic_count = self.ic.len();
        let size = 64 + 128 + 128 + 128 + 32 + ic_count * 64;
        let mut buf = Vec::with_capacity(size);

        buf.extend_from_slice(&self.alpha_g1.to_bytes());
        buf.extend_from_slice(&self.beta_g2.to_bytes());
        buf.extend_from_slice(&self.gamma_g2.to_bytes());
        buf.extend_from_slice(&self.delta_g2.to_bytes());
        buf.extend_from_slice(&U256::from(ic_count).to_be_bytes::<32>());

        for pt in &self.ic {
            buf.extend_from_slice(&pt.to_bytes());
        }

        buf
    }

    /// Deserialize.
    pub fn from_bytes(data: &[u8]) -> Self {
        let mut offset = 0;

        let alpha_g1 = G1Point::from_bytes(&data[offset..]);
        offset += 64;

        let beta_g2 = G2Point::from_bytes(&data[offset..]);
        offset += 128;

        let gamma_g2 = G2Point::from_bytes(&data[offset..]);
        offset += 128;

        let delta_g2 = G2Point::from_bytes(&data[offset..]);
        offset += 128;

        let ic_count = U256::from_be_slice(&data[offset..offset + 32]).to::<usize>();
        offset += 32;

        let mut ic = Vec::with_capacity(ic_count);
        for _ in 0..ic_count {
            ic.push(G1Point::from_bytes(&data[offset..]));
            offset += 64;
        }

        Self { alpha_g1, beta_g2, gamma_g2, delta_g2, ic }
    }
}

// -----------------------------------------------------------------------
// Verification result emitted as event data
// -----------------------------------------------------------------------

/// Outcome of a proof verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VerificationResult {
    Valid = 1,
    Invalid = 0,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn g1_roundtrip() {
        let p = G1Point::new(U256::from(42u64), U256::from(99u64));
        let bytes = p.to_bytes();
        let q = G1Point::from_bytes(&bytes);
        assert_eq!(p, q);
    }

    #[test]
    fn g2_roundtrip() {
        let p = G2Point::new(
            U256::from(1u64), U256::from(2u64),
            U256::from(3u64), U256::from(4u64),
        );
        let bytes = p.to_bytes();
        let q = G2Point::from_bytes(&bytes);
        assert_eq!(p, q);
    }

    #[test]
    fn proof_roundtrip() {
        let proof = Groth16Proof {
            a: G1Point::new(U256::from(10u64), U256::from(20u64)),
            b: G2Point::new(U256::from(1u64), U256::from(2u64), U256::from(3u64), U256::from(4u64)),
            c: G1Point::new(U256::from(30u64), U256::from(40u64)),
        };
        let bytes = proof.to_bytes();
        assert_eq!(bytes.len(), 256);
        let decoded = Groth16Proof::from_bytes(&bytes);
        assert_eq!(decoded.a, proof.a);
        assert_eq!(decoded.b, proof.b);
        assert_eq!(decoded.c, proof.c);
    }

    #[test]
    fn vk_roundtrip() {
        let vk = VerifyingKey {
            alpha_g1: G1Point::new(U256::from(1u64), U256::from(2u64)),
            beta_g2: G2Point::new(U256::from(3u64), U256::from(4u64), U256::from(5u64), U256::from(6u64)),
            gamma_g2: G2Point::new(U256::from(7u64), U256::from(8u64), U256::from(9u64), U256::from(10u64)),
            delta_g2: G2Point::new(U256::from(11u64), U256::from(12u64), U256::from(13u64), U256::from(14u64)),
            ic: vec![
                G1Point::new(U256::from(100u64), U256::from(200u64)),
                G1Point::new(U256::from(300u64), U256::from(400u64)),
            ],
        };
        let bytes = vk.to_bytes();
        let decoded = VerifyingKey::from_bytes(&bytes);
        assert_eq!(decoded.alpha_g1, vk.alpha_g1);
        assert_eq!(decoded.ic.len(), 2);
        assert_eq!(decoded.num_public_inputs(), 1);
    }
}
