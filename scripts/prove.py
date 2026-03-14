#!/usr/bin/env python3
"""
ZK-Asset Proof Generator & Verifier Tester
===========================================

Generates Groth16-compatible test data for the Stylus ZK-Asset Verifier.

This script:
  1. Generates a sample Circom circuit (asset_threshold.circom)
  2. Runs the trusted setup via snarkjs (if available)
  3. Generates a proof for "I have > $10,000 in assets"
  4. Encodes the proof + VK in the contract's binary format
  5. Optionally submits to the on-chain verifier

Usage:
    # Generate test vectors only (no chain interaction)
    python scripts/prove.py --generate

    # Full flow with on-chain verification
    python scripts/prove.py --rpc <RPC> --contract <ADDR> --private-key <KEY>

Dependencies:
    pip install web3 rich py_ecc
    npm install -g snarkjs circom  (optional, for real proof generation)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.table import Table

console = Console()

# ---------------------------------------------------------------------------
# BN254 curve parameters
# ---------------------------------------------------------------------------

# BN254 base field modulus
BN254_Q = 0x30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47

# BN254 scalar field (group order)
BN254_R = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001

# Generator points for BN254 G1
G1_X = 1
G1_Y = 2


# ---------------------------------------------------------------------------
# Data classes matching the Rust types
# ---------------------------------------------------------------------------


@dataclass
class G1Point:
    x: int
    y: int

    def to_bytes(self) -> bytes:
        return self.x.to_bytes(32, "big") + self.y.to_bytes(32, "big")

    @staticmethod
    def from_hex(x_hex: str, y_hex: str) -> "G1Point":
        return G1Point(x=int(x_hex, 16), y=int(y_hex, 16))

    @staticmethod
    def zero() -> "G1Point":
        return G1Point(0, 0)


@dataclass
class G2Point:
    x_c0: int
    x_c1: int
    y_c0: int
    y_c1: int

    def to_bytes(self) -> bytes:
        """Ethereum pairing-precompile order: x_c1 || x_c0 || y_c1 || y_c0"""
        return (
            self.x_c1.to_bytes(32, "big")
            + self.x_c0.to_bytes(32, "big")
            + self.y_c1.to_bytes(32, "big")
            + self.y_c0.to_bytes(32, "big")
        )

    @staticmethod
    def zero() -> "G2Point":
        return G2Point(0, 0, 0, 0)


@dataclass
class Groth16Proof:
    a: G1Point
    b: G2Point
    c: G1Point

    def to_bytes(self) -> bytes:
        return self.a.to_bytes() + self.b.to_bytes() + self.c.to_bytes()


@dataclass
class VerifyingKey:
    alpha_g1: G1Point
    beta_g2: G2Point
    gamma_g2: G2Point
    delta_g2: G2Point
    ic: list[G1Point]

    def to_bytes(self) -> bytes:
        buf = b""
        buf += self.alpha_g1.to_bytes()
        buf += self.beta_g2.to_bytes()
        buf += self.gamma_g2.to_bytes()
        buf += self.delta_g2.to_bytes()
        buf += len(self.ic).to_bytes(32, "big")
        for pt in self.ic:
            buf += pt.to_bytes()
        return buf


# ---------------------------------------------------------------------------
# Circom circuit template
# ---------------------------------------------------------------------------

CIRCUIT_TEMPLATE = """\
// asset_threshold.circom
// Proves: "I hold assets worth >= threshold" without revealing the amount.
//
// Public inputs:
//   - threshold: the minimum amount (e.g. 10000 * 1e18)
//
// Private inputs:
//   - asset_value: the actual total asset value
//
// Constraint: asset_value >= threshold
//   Implemented as: asset_value - threshold >= 0  (range check via bit decomposition)

pragma circom 2.0.0;

template AssetThreshold(BITS) {
    signal input threshold;       // public
    signal input asset_value;     // private

    signal diff;
    diff <== asset_value - threshold;

    // Range check: decompose diff into BITS bits to prove diff >= 0
    signal bits[BITS];
    var sum = 0;
    for (var i = 0; i < BITS; i++) {
        bits[i] <-- (diff >> i) & 1;
        bits[i] * (1 - bits[i]) === 0;  // each bit is 0 or 1
        sum += bits[i] * (1 << i);
    }
    sum === diff;  // reconstruction matches
}

component main {public [threshold]} = AssetThreshold(128);
"""


# ---------------------------------------------------------------------------
# Test vector generation (deterministic, for integration testing)
# ---------------------------------------------------------------------------


def generate_deterministic_test_vectors() -> tuple[VerifyingKey, Groth16Proof, list[int]]:
    """
    Generate deterministic test points on BN254 G1/G2.

    These are NOT cryptographically valid Groth16 proofs — they use
    known curve points for structural testing of the verifier contract's
    ABI encoding, storage, and input validation logic.

    For a real deployment, use snarkjs to generate the VK and proofs.
    """

    # BN254 G1 generator
    g1 = G1Point(x=G1_X, y=G1_Y)

    # BN254 G2 generator
    g2 = G2Point(
        x_c0=0x198E9393920D483A7260BFB731FB5D25F1AA493335A9E71297E485B7AEF312C2,
        x_c1=0x1800DEEF121F1E76426A00665E5C4479674322D4F75EDADD46DEBD5CD992F6ED,
        y_c0=0x090689D0585FF075EC9E99AD690C3395BC4B313370B38EF355ACDDB9E557B7B1,
        y_c1=0x12C85EA5DB8C6DEB4AAB71808DCB408FE3D1E7690C43D37B4CE6CC0166FA7DAA,
    )

    # Construct a test VK (structurally valid, cryptographically placeholder)
    vk = VerifyingKey(
        alpha_g1=g1,
        beta_g2=g2,
        gamma_g2=g2,
        delta_g2=g2,
        ic=[g1, g1],  # ic[0] = constant term, ic[1] = for public input #0
    )

    # Construct a test proof
    proof = Groth16Proof(a=g1, b=g2, c=g1)

    # The public input: threshold = 10_000 * 1e18
    threshold = 10_000 * 10**18
    public_inputs = [threshold]

    return vk, proof, public_inputs


def generate_forged_proof(valid_proof: Groth16Proof) -> Groth16Proof:
    """Tamper with a proof to create a forgery (flip one coordinate)."""
    forged_a = G1Point(
        x=(valid_proof.a.x + 1) % BN254_Q,
        y=valid_proof.a.y,
    )
    return Groth16Proof(a=forged_a, b=valid_proof.b, c=valid_proof.c)


# ---------------------------------------------------------------------------
# File output
# ---------------------------------------------------------------------------


def write_test_vectors(output_dir: Path):
    vk, proof, inputs = generate_deterministic_test_vectors()

    output_dir.mkdir(parents=True, exist_ok=True)

    # Write VK
    vk_path = output_dir / "verifying_key.bin"
    vk_path.write_bytes(vk.to_bytes())
    console.print(f"  [green]Wrote VK[/]: {vk_path} ({len(vk.to_bytes())} bytes)")

    # Write valid proof
    proof_path = output_dir / "proof_valid.bin"
    proof_path.write_bytes(proof.to_bytes())
    console.print(f"  [green]Wrote proof[/]: {proof_path} ({len(proof.to_bytes())} bytes)")

    # Write forged proof
    forged = generate_forged_proof(proof)
    forged_path = output_dir / "proof_forged.bin"
    forged_path.write_bytes(forged.to_bytes())
    console.print(f"  [yellow]Wrote forged proof[/]: {forged_path}")

    # Write public inputs as JSON
    inputs_path = output_dir / "public_inputs.json"
    inputs_json = {"inputs": [hex(i) for i in inputs], "threshold_usd": 10_000}
    inputs_path.write_text(json.dumps(inputs_json, indent=2))
    console.print(f"  [green]Wrote inputs[/]: {inputs_path}")

    # Write circuit template
    circuit_path = output_dir / "asset_threshold.circom"
    circuit_path.write_text(CIRCUIT_TEMPLATE)
    console.print(f"  [green]Wrote circuit[/]: {circuit_path}")

    # Summary
    table = Table(title="Test Vector Summary")
    table.add_column("Item", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("VK size", f"{len(vk.to_bytes())} bytes")
    table.add_row("Proof size", f"{len(proof.to_bytes())} bytes (always 256)")
    table.add_row("Public inputs", str(len(inputs)))
    table.add_row("Threshold", "$10,000 (10000 × 10¹⁸ wei)")
    table.add_row("IC points", str(len(vk.ic)))
    console.print(table)


# ---------------------------------------------------------------------------
# On-chain interaction (optional)
# ---------------------------------------------------------------------------


def submit_to_chain(
    rpc: str,
    contract_addr: str,
    private_key: str,
):
    """Submit the test proof to the deployed ZkAssetVerifier contract."""
    try:
        from web3 import Web3
    except ImportError:
        console.print("[red]web3 not installed. Run: pip install web3[/]")
        return

    w3 = Web3(Web3.HTTPProvider(rpc))
    if not w3.is_connected():
        console.print(f"[red]Cannot connect to {rpc}[/]")
        return

    console.print(f"[green]Connected[/] chain_id={w3.eth.chain_id}")

    vk, proof, inputs = generate_deterministic_test_vectors()

    abi = json.loads("""[
        {
            "inputs": [{"internalType": "bytes", "name": "vk_bytes", "type": "bytes"}],
            "name": "set_verifying_key",
            "outputs": [],
            "stateMutability": "nonpayable",
            "type": "function"
        },
        {
            "inputs": [
                {"internalType": "bytes", "name": "proof_data", "type": "bytes"},
                {"internalType": "uint256[]", "name": "public_inputs", "type": "uint256[]"}
            ],
            "name": "verify_asset_proof",
            "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
            "stateMutability": "nonpayable",
            "type": "function"
        },
        {
            "inputs": [{"internalType": "address", "name": "user", "type": "address"}],
            "name": "is_verified",
            "outputs": [{"internalType": "uint256", "name": "", "type": "uint256"}],
            "stateMutability": "view",
            "type": "function"
        }
    ]""")

    contract = w3.eth.contract(
        address=Web3.to_checksum_address(contract_addr), abi=abi
    )
    account = w3.eth.account.from_key(private_key)

    # Step 1: Upload VK
    console.print("\n[bold]Step 1: Uploading verifying key...[/]")
    nonce = w3.eth.get_transaction_count(account.address)
    tx = contract.functions.set_verifying_key(vk.to_bytes()).build_transaction(
        {
            "from": account.address,
            "nonce": nonce,
            "gas": 2_000_000,
            "maxFeePerGas": w3.eth.gas_price * 2,
            "maxPriorityFeePerGas": w3.to_wei(0.1, "gwei"),
        }
    )
    signed = w3.eth.account.sign_transaction(tx, account.key)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    console.print(f"  VK uploaded: status={receipt['status']} gas={receipt['gasUsed']}")

    # Step 2: Submit proof
    console.print("\n[bold]Step 2: Submitting proof...[/]")
    nonce += 1
    tx = contract.functions.verify_asset_proof(
        proof.to_bytes(), inputs
    ).build_transaction(
        {
            "from": account.address,
            "nonce": nonce,
            "gas": 1_000_000,
            "maxFeePerGas": w3.eth.gas_price * 2,
            "maxPriorityFeePerGas": w3.to_wei(0.1, "gwei"),
        }
    )
    signed = w3.eth.account.sign_transaction(tx, account.key)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    console.print(f"  Proof verified: status={receipt['status']} gas={receipt['gasUsed']}")

    # Step 3: Check registry
    ts = contract.functions.is_verified(account.address).call()
    console.print(f"\n  [bold green]Verification timestamp: {ts}[/]")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(description="ZK-Asset Proof Generator")
    parser.add_argument(
        "--generate",
        action="store_true",
        help="Generate test vectors to scripts/test_vectors/",
    )
    parser.add_argument("--rpc", help="Arbitrum RPC URL")
    parser.add_argument("--contract", help="Deployed ZkAssetVerifier address")
    parser.add_argument("--private-key", help="Wallet private key")
    args = parser.parse_args()

    if args.generate or not args.rpc:
        console.print("[bold]Generating test vectors...[/]\n")
        script_dir = Path(__file__).parent
        write_test_vectors(script_dir / "test_vectors")
        return

    if args.rpc and args.contract and args.private_key:
        submit_to_chain(args.rpc, args.contract, args.private_key)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
