#!/usr/bin/env python3
"""
================================================================================
SLH-DSA FAULT INJECTION FUZZER & FORGERY DEMONSTRATION
================================================================================

This script is a comprehensive, heavily-commented educational tool designed to 
simulate and demonstrate the Fault Injection Attack (FIA) vulnerabilities of 
the FIPS 205 SLH-DSA (Stateless Hash-Based Digital Signature Standard) algorithm.

It directly builds upon the findings presented in the SLotH paper 
("Accelerating SLH-DSA by Two Orders of Magnitude with a Single Hash Unit" by 
Markku-Juhani O. Saarinen), specifically Section 6.5, which notes that SLH-DSA 
signing is highly fragile to fault attacks and that post-signing verification 
is ineffective because faulted signatures often still pass verification while 
leaking secret material.

The script implements a toy version of the SLH-DSA stack (FORS + WOTS+ + XMSS)
and includes:
1. A cryptographic core implementing the hash functions and tree structures.
2. A fault injection engine that simulates hardware glitches (voltage/clock).
3. An attacker module that harvests leaked secret material from faulted signatures.
4. A forgery engine that creates existential forgeries using the leaked material.
5. Countermeasure benchmarks (redundancy, shuffling) to show mitigation strategies.

================================================================================
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# =========================================================================
# SECTION 1: PARAMETERS & CONSTANTS
# =========================================================================
# In SLH-DSA, the security and performance are dictated by a set of parameters.
# These parameters define the size of the keys, signatures, and the computational
# cost (number of hash calls). We define them here in a dataclass for easy access.

# ADRS (Address) Types:
# SLH-DSA uses a 32-byte "Address" structure for domain separation. This ensures
# that a hash output from one part of the algorithm (e.g., FORS) cannot be 
# accidentally or maliciously reused in another part (e.g., WOTS or XMSS).
T_WOTS_PRF = 1      # Used when generating WOTS secret keys
T_WOTS_HASH = 2     # Used inside the Winternitz chain iterations
T_WOTS_PK = 3       # Used when hashing the WOTS public key components together
T_TREE = 4          # Used for Merkle tree node hashing (XMSS and FORS)
T_FORS_PRF = 5      # Used when generating FORS secret leaves
T_FORS_ROOTS = 6    # Used when hashing the FORS tree roots together


@dataclass(frozen=True)
class Params:
    """
    Holds the cryptographic parameters for the SLH-DSA instance.
    These map directly to the parameters defined in FIPS 205 / the SLotH paper.
    """
    n: int = 16          # Security parameter / hash output length in bytes.
                         # Determines the size of seeds, keys, and hash outputs.
    w: int = 16          # Winternitz parameter. Defines the base for WOTS chains.
                         # A larger 'w' means shorter chains but larger signatures.
    h: int = 2           # Height of the XMSS hypertree. 
                         # Total leaves = 2^h. Determines how many messages can be signed.
    a: int = 4           # Height of each FORS tree. 
                         # Number of leaves per FORS tree = 2^a = 16.
    k: int = 4           # Number of FORS trees. 
                         # The message digest is split into 'k' chunks to select leaves.

    @property
    def lg_w(self) -> int:
        """Log base 2 of the Winternitz parameter 'w'. Used for bit-shifting."""
        return self.w.bit_length() - 1  # For w=16, lg_w = 4 bits.

    @property
    def t(self) -> int:
        """Number of leaves in a single FORS tree (2^a)."""
        return 1 << self.a  # 2^4 = 16 leaves.

    @property
    def len1(self) -> int:
        """
        Number of Winternitz chain digits needed to represent the message hash.
        Calculated as (8 * n) / lg_w. For n=16, lg_w=4 -> 128 / 4 = 32 digits.
        """
        return (8 * self.n) // self.lg_w

    @property
    def len2(self) -> int:
        """
        Number of Winternitz chain digits needed for the checksum.
        The checksum prevents an attacker from simply increasing the chain indices
        to forge a signature (which would otherwise require fewer hash iterations).
        """
        return int(math.log2(self.len1 * (self.w - 1)) // self.lg_w) + 1

    @property
    def wots_len(self) -> int:
        """Total number of chains in a single WOTS signature (len1 + len2)."""
        return self.len1 + self.len2

    @property
    def m(self) -> int:
        """
        Length of the message digest in bytes.
        The digest is split to select FORS leaves and the XMSS tree index.
        Total bits needed = (k * a) + h. We round up to the nearest byte.
        """
        return (self.k * self.a + self.h + 7) // 8

    @property
    def sig_len(self) -> int:
        """Total byte length of the final SLH-DSA signature."""
        # R (n bytes) + FORS (k trees * (1 leaf + a path nodes) * n bytes) 
        # + WOTS (wots_len * n bytes) + HT path (h * n bytes)
        return self.n + self.k * (self.n + self.a * self.n) + (self.wots_len + self.h) * self.n

    def describe(self) -> str:
        """Returns a human-readable string of the parameters."""
        return (f"n={self.n} w={self.w} h={self.h} a={self.a} k={self.k} "
                f"| FORS {self.k}x{self.t} leaves | WOTS len={self.wots_len} "
                f"| |SIG|={self.sig_len}B")


# Predefined parameter sets for testing.
# 'toy' is used for fast demonstration. 'micro' is even smaller.
PRESETS = {
    "toy": Params(),
    "micro": Params(n=8, w=16, h=2, a=3, k=3),
}


# =========================================================================
# SECTION 2: HASH INSTANTIATIONS & DOMAIN SEPARATION
# =========================================================================
# SLH-DSA relies entirely on the security of underlying hash functions.
# In the real standard, these are SHAKE256 or SHA2-256/512. Here, we use 
# Python's hashlib.shake_256 for simplicity, truncated to 'n' bytes.
# Crucially, every hash call MUST include the ADRS (Address) structure to 
# ensure domain separation (preventing cross-protocol attacks).

def _shake(data: bytes, n: int) -> bytes:
    """Helper to compute SHAKE256 and truncate to 'n' bytes."""
    return hashlib.shake_256(data).digest(n)


def PRF(pk_seed: bytes, sk_seed: bytes, adrs: "ADRS", n: int) -> bytes:
    """
    Pseudorandom Function (PRF). 
    Used to generate secret keys deterministically from the master secret (sk_seed).
    Format: SHAKE(PK.seed || ADRS || SK.seed)
    """
    return _shake(pk_seed + adrs.pack() + sk_seed, n)


def PRF_MSG(sk_prf: bytes, opt: bytes, msg: bytes, n: int) -> bytes:
    """
    Message Randomizer PRF.
    Generates the randomizer 'R' to ensure signature uniqueness (preventing replay).
    Format: SHAKE(SK.prf || opt_rand || M)
    """
    return _shake(sk_prf + opt + msg, n)


def F(pk_seed: bytes, adrs: "ADRS", m1: bytes, n: int) -> bytes:
    """
    Core hash function 'F'. 
    Used for Winternitz chain iterations and binding FORS leaves to indices.
    Format: SHAKE(PK.seed || ADRS || M1)
    """
    return _shake(pk_seed + adrs.pack() + m1, n)


def H(pk_seed: bytes, adrs: "ADRS", m2: bytes, n: int) -> bytes:
    """
    Core hash function 'H'. 
    Used for hashing pairs of nodes in Merkle trees (FORS and XMSS).
    Format: SHAKE(PK.seed || ADRS || M2)
    """
    return _shake(pk_seed + adrs.pack() + m2, n)


def T_L(pk_seed: bytes, adrs: "ADRS", ml: bytes, n: int) -> bytes:
    """
    Core hash function 'T_l'. 
    Used for compressing a list of values (e.g., WOTS chain ends or FORS roots)
    into a single public key.
    Format: SHAKE(PK.seed || ADRS || M_l)
    """
    return _shake(pk_seed + adrs.pack() + ml, n)


def H_MSG(R: bytes, pk: bytes, msg: bytes, m: int) -> bytes:
    """
    Message Digest Hash.
    Combines the randomizer, public key, and message into a single digest.
    This digest is then split to select FORS leaves and the XMSS tree index.
    Format: SHAKE(R || PK || M)
    """
    return _shake(R + pk + msg, m)


@dataclass
class ADRS:
    """
    The 32-byte Address structure for domain separation.
    It ensures that hash outputs from different trees, layers, or chain indices
    are cryptographically isolated from each other.
    """
    layer: int = 0    # Hypertree layer (0 to d-1)
    tree: int = 0     # Tree index within the layer
    type: int = 0     # Operation type (T_WOTS_PRF, T_TREE, etc.)
    kp: int = 0       # Key pair index (which WOTS key or FORS tree)
    chain: int = 0    # Chain index (which WOTS chain) or tree height
    hash: int = 0     # Hash index (step in the Winternitz chain or leaf index)

    def copy(self) -> "ADRS":
        """Creates a deep copy of the ADRS structure."""
        return ADRS(self.layer, self.tree, self.type, self.kp, self.chain, self.hash)

    def pack(self) -> bytes:
        """
        Serializes the ADRS into a 32-byte byte string.
        This is concatenated with the message before hashing.
        """
        return (self.layer.to_bytes(4, "big") + self.tree.to_bytes(8, "big")
                + self.type.to_bytes(4, "big") + self.kp.to_bytes(4, "big")
                + self.chain.to_bytes(4, "big") + self.hash.to_bytes(4, "big")
                + b"\x00" * 4)  # Padding to reach exactly 32 bytes


def bits_to_digits(data: bytes, count: int, lg_w: int) -> List[int]:
    """
    Converts a byte string into a list of base-w digits (integers).
    This is used to parse the message hash into Winternitz chain indices.
    """
    out, acc, nbits = [], 0, 0
    # Iterate through each byte of the input data
    for byte in data:
        acc = (acc << 8) | byte  # Append byte to accumulator
        nbits += 8
        # Extract digits as long as we have enough bits
        while nbits >= lg_w and len(out) < count:
            nbits -= lg_w
            out.append((acc >> nbits) & ((1 << lg_w) - 1))
    # Pad with zeros if we didn't get enough digits
    while len(out) < count:
        out.append(0)
    return out


def split_digest(digest: bytes, p: Params) -> Tuple[List[int], int]:
    """
    Splits the message digest into two parts:
    1. 'k' indices for selecting leaves in the 'k' FORS trees.
    2. One index for selecting the XMSS hypertree leaf (WOTS key pair).
    """
    total_bits_needed = p.k * p.a + p.h
    # Convert digest to a large integer and shift to get the relevant bits
    acc = int.from_bytes(digest, "big") >> (len(digest) * 8 - total_bits_needed)
    
    # Extract the hypertree index (lowest 'h' bits)
    idx = acc & ((1 << p.h) - 1)
    acc >>= p.h
    
    # Extract the 'k' FORS tree indices (each 'a' bits)
    indices = [(acc >> (p.a * (p.k - 1 - i))) & ((1 << p.a) - 1) for i in range(p.k)]
    
    return indices, idx


# =========================================================================
# SECTION 3: FAULT INJECTION ENGINE
# =========================================================================
# This section simulates hardware faults (e.g., voltage glitches, clock skips).
# In a real attack, an attacker manipulates the physical environment to cause
# the CPU or hardware accelerator to compute incorrect intermediate values.
# We model this by intercepting data at specific algorithmic "hook points"
# and modifying it before the cryptographic operation proceeds.

FAULT_MODELS = ("bitflip", "zero_word", "random_word", "skip_iter", "index_shift")


def inject_fault(data: bytes, model: str, rng: random.Random) -> bytes:
    """
    Applies a specific fault model to a byte string.
    - bitflip: Flips a single random bit (simulates cosmic ray or voltage spike).
    - zero_word: Sets a random byte to 0x00 (simulates register clearing).
    - random_word: Sets a random byte to a random value (simulates bus noise).
    """
    if not data:
        return data
    if model == "bitflip":
        i = rng.randrange(len(data))
        return data[:i] + bytes([data[i] ^ (1 << rng.randrange(8))]) + data[i + 1:]
    if model == "zero_word":
        i = rng.randrange(len(data))
        return data[:i] + b"\x00" + data[i + 1:]
    if model == "random_word":
        i = rng.randrange(len(data))
        return data[:i] + bytes([rng.randrange(256)]) + data[i + 1:]
    return data  # skip_iter / index_shift are handled by specific hooks


@dataclass
class FaultEvent:
    """Records the details of a single fault injection for later analysis."""
    point: str      # The algorithmic hook point (e.g., "fors.index")
    model: str      # The fault model used (e.g., "bitflip")
    meta: dict      # Additional context (e.g., which tree, which iteration)
    before: str     # Hex representation of the data before the fault
    after: str      # Hex representation of the data after the fault


class Injector:
    """
    The core fault injection controller.
    It decides WHEN and HOW to inject faults during the signing process.
    """

    def __init__(self, seed: int = 0, mode: str = "none", rate: float = 0.0,
                 target: Optional[Tuple[str, int]] = None, model: str = "bitflip"):
        self.rng = random.Random(seed)
        self.mode = mode          # 'none', 'random', or 'targeted'
        self.rate = rate          # Probability of fault in 'random' mode
        self.target = target      # Specific (point, occurrence) for 'targeted' mode
        self.model = model        # Default fault model to apply
        self.counts: Counter = Counter()  # Tracks how many times each point is hit
        self.events: List[FaultEvent] = [] # Logs all injected faults
        self.fired = False        # Ensures 'targeted' mode only fires once

    def _fires(self, point: str) -> bool:
        """Determines if a fault should be injected at the current hook point."""
        if self.mode == "none":
            return False
        
        occ = self.counts[point]
        self.counts[point] += 1
        
        if self.mode == "targeted":
            # In targeted mode, we only fire if this is the exact occurrence we want
            if self.fired or self.target is None:
                return False
            if (point, occ) == self.target:
                self.fired = True
                return True
            return False
            
        # In random mode, we fire based on the probability rate
        return self.rng.random() < self.rate

    def _log(self, point: str, model: str, meta: dict, before, after):
        """Logs a fault event for post-mortem analysis."""
        self.events.append(FaultEvent(point, model, meta, str(before)[:24], str(after)[:24]))

    def bytes_fault(self, point: str, data: bytes, **meta) -> bytes:
        """Hook for intercepting and faulting byte strings (e.g., hash outputs)."""
        if not self._fires(point):
            return data
        model = self.model if self.model in ("bitflip", "zero_word", "random_word") else "bitflip"
        out = inject_fault(data, model, self.rng)
        self._log(point, model, meta, data.hex(), out.hex())
        return out

    def index_fault(self, point: str, value: int, nbits: int, **meta) -> int:
        """Hook for intercepting and faulting integer indices (e.g., tree selectors)."""
        if not self._fires(point):
            return value
        span = 1 << nbits
        # Add a random non-zero delta to shift the index
        delta = self.rng.randrange(1, span)
        out = (value + delta) % span
        self._log(point, "index_shift", meta, value, out)
        return out

    def skip_fault(self, point: str, **meta) -> bool:
        """Hook for simulating a skipped computation (e.g., loop iteration bypass)."""
        if not self._fires(point):
            return False
        self._log(point, "skip_iter", meta, "F()", "skipped")
        return True


# Global constant for a clean, fault-free run
NO_FAULT = Injector(mode="none")


# =========================================================================
# SECTION 4: WOTS+ (WINTERNITZ ONE-TIME SIGNATURE)
# =========================================================================
# WOTS+ is the core one-time signature scheme used in the XMSS hypertree.
# It signs a message by hashing a secret value 's' a certain number of times.
# The number of iterations is determined by the message digits.
# Verification completes the chain to the public key (which is 'w-1' iterations).

def wots_checksum(digits: List[int], p: Params) -> List[int]:
    """
    Computes the Winternitz checksum.
    The checksum ensures that an attacker cannot simply increase the chain indices
    of a valid signature to forge a new one (which would require fewer hash steps).
    """
    # Sum of (w - 1 - digit) for all message digits
    csum = sum(p.w - 1 - d for d in digits)
    shift = (8 - ((p.len2 * p.lg_w) % 8)) % 8
    # Convert checksum to base-w digits
    blob = (csum << shift).to_bytes((p.len2 * p.lg_w + 7) // 8, "big")
    return bits_to_digits(blob, p.len2, p.lg_w)


def message_digits(msg: bytes, p: Params) -> List[int]:
    """Converts a message hash into Winternitz base-w digits + checksum."""
    d = bits_to_digits(msg, p.len1, p.lg_w)
    return d + wots_checksum(d, p)


def wots_chain(x: bytes, start: int, steps: int, pk_seed: bytes, adrs: ADRS,
               p: Params, inj: Injector = NO_FAULT, tag: str = "") -> bytes:
    """
    The core Winternitz chain iteration: X_j = F(PK.seed, ADRS(j), X_{j-1}).
    This is the most computationally expensive part of SLH-DSA (as noted in SLotH).
    Faults can be injected here to skip iterations or corrupt intermediate values.
    """
    for i in range(start, start + steps):
        # Fault hook: Skip this iteration entirely (simulates clock glitch)
        if inj.skip_fault("wots.skip", chain=tag, i=i):
            continue                                    
        
        # Update ADRS for this specific step in the chain
        a = adrs.copy()
        a.type, a.hash = T_WOTS_HASH, i
        
        # Perform the hash iteration
        x = F(pk_seed, a, x, p.n)
        
        # Fault hook: Corrupt the intermediate hash output
        x = inj.bytes_fault("wots.chain", x, chain=tag, i=i)
    return x


def wots_pk_gen(pk_seed: bytes, sk_seed: bytes, adrs: ADRS, p: Params) -> bytes:
    """Generates the WOTS public key from the secret key (runs all chains to w-1)."""
    ends = []
    for i in range(p.wots_len):
        a = adrs.copy()
        a.type, a.chain, a.hash = T_WOTS_PRF, i, 0
        # Generate the secret starting value for this chain
        sk = PRF(pk_seed, sk_seed, a, p.n)
        # Run the chain to the end (w-1 iterations)
        ends.append(wots_chain(sk, 0, p.w - 1, pk_seed, adrs, p, tag=f"kg{i}"))
    
    # Hash all chain ends together to form the final public key
    a = adrs.copy()
    a.type = T_WOTS_PK
    return T_L(pk_seed, a, b"".join(ends), p.n)


def wots_sign(msg: bytes, pk_seed: bytes, sk_seed: bytes, adrs: ADRS,
              p: Params, inj: Injector = NO_FAULT) -> List[bytes]:
    """
    Signs a message using WOTS+.
    The signature consists of the intermediate chain values.
    """
    digits = message_digits(msg, p)
    sig = []
    for i, d in enumerate(digits):
        # Fault hook: Shift the index (sign at a wrong depth)
        d = inj.index_fault("wots.digit", d, p.lg_w, chain=i)   
        
        a = adrs.copy()
        a.type, a.chain, a.hash = T_WOTS_PRF, i, 0
        sk = PRF(pk_seed, sk_seed, a, p.n)
        
        # Fault hook: Corrupt the secret key before starting the chain
        sk = inj.bytes_fault("wots.secret", sk, chain=i)
        
        # Run the chain for 'd' iterations
        sig.append(wots_chain(sk, 0, d, pk_seed, adrs, p, inj, tag=f"s{i}"))
    return sig


def wots_pk_from_sig(sig: List[bytes], msg: bytes, pk_seed: bytes, adrs: ADRS,
                     p: Params) -> bytes:
    """
    Recovers the WOTS public key from a signature and message.
    It completes the chains from the signature values to the public key ends.
    """
    digits = message_digits(msg, p)
    ends = []
    for i, (s, d) in enumerate(zip(sig, digits)):
        # Complete the chain: from 'd' to 'w-1'
        ends.append(wots_chain(s, d, p.w - 1 - d, pk_seed, adrs, p, tag=f"v{i}"))
    
    a = adrs.copy()
    a.type = T_WOTS_PK
    return T_L(pk_seed, a, b"".join(ends), p.n)


# =========================================================================
# SECTION 5: MERKLE TREE HELPERS
# =========================================================================
# SLH-DSA uses Merkle trees to aggregate one-time public keys into a single
# root public key. Authentication paths allow verifying a single leaf without
# needing the entire tree.

def merkle_root_and_path(leaves: List[bytes], leaf_idx: int, pk_seed: bytes,
                         base_adrs: ADRS, p: Params) -> Tuple[bytes, List[bytes]]:
    """
    Builds a Merkle tree from a list of leaves and returns the root and the
    authentication path for a specific leaf index.
    """
    level = leaves
    path: List[bytes] = []
    idx = leaf_idx
    height = 0
    
    # Build the tree level by level until we reach the root
    while len(level) > 1:
        # The sibling node is added to the authentication path
        path.append(level[idx ^ 1])
        nxt = []
        # Hash pairs of nodes to create the next level
        for j in range(0, len(level), 2):
            a = base_adrs.copy()
            a.type, a.kp, a.chain = T_TREE, height, j // 2
            nxt.append(H(pk_seed, a, level[j] + level[j + 1], p.n))
        level = nxt
        idx >>= 1  # Move to the parent index
        height += 1
        
    return level[0], path


def fold_path(leaf_pk: bytes, leaf_idx: int, path: List[bytes], pk_seed: bytes,
              base_adrs: ADRS, p: Params) -> bytes:
    """
    Recomputes the Merkle root from a leaf and its authentication path.
    This is used by the verifier to check if the leaf belongs to the tree.
    """
    node, idx = leaf_pk, leaf_idx
    for height, sib in enumerate(path):
        a = base_adrs.copy()
        a.type, a.kp, a.chain = T_TREE, height, idx >> 1
        # Order of concatenation depends on whether the current node is left or right child
        node = H(pk_seed, a, (sib + node) if idx & 1 else (node + sib), p.n)
        idx >>= 1
    return node


# =========================================================================
# SECTION 6: FORS (FEW-TIME SIGNATURE)
# =========================================================================
# FORS is a "few-time" signature scheme. It signs the message digest by 
# selecting 'k' leaves from 'k' different Merkle trees.
# CRITICAL VULNERABILITY: If a fault causes the signer to reveal a leaf for
# the WRONG index, the signature will still verify (because the verifier uses
# the faulted index), but the attacker now knows the secret for that leaf!

def fors_adrs(idx: int, tree: int) -> ADRS:
    """Creates an ADRS structure specific to a FORS tree."""
    a = ADRS()
    a.type, a.tree, a.kp = T_FORS_PRF, idx, tree
    return a


def fors_leaves(pk_seed: bytes, sk_seed: bytes, idx: int, tree: int,
                p: Params) -> Tuple[List[bytes], List[bytes]]:
    """Generates all secret and public leaves for a single FORS tree."""
    sks, pks = [], []
    for j in range(p.t):
        a = fors_adrs(idx, tree)
        a.hash = j
        sk = PRF(pk_seed, sk_seed, a, p.n)
        sks.append(sk)
        pks.append(F(pk_seed, a, sk, p.n))
    return sks, pks


@dataclass
class ForsPart:
    """Holds the signature components for one FORS tree (the secret leaf + auth path)."""
    leaf: bytes                 
    path: List[bytes]


def fors_sign(indices: List[int], pk_seed: bytes, sk_seed: bytes, idx: int,
              p: Params, inj: Injector = NO_FAULT,
              order: Optional[List[int]] = None) -> List[ForsPart]:
    """
    Signs the message digest using FORS.
    THIS IS THE PRIMARY TARGET FOR FAULT INJECTION.
    """
    out: Dict[int, ForsPart] = {}
    for tree in (order if order is not None else range(p.k)):
        # FAULT HOOK: Shift the leaf selection index.
        # If this fires, the signer will reveal the leaf for 'sel' instead of 'indices[tree]'.
        sel = inj.index_fault("fors.index", indices[tree], p.a, tree=tree)
        
        sks, pks = fors_leaves(pk_seed, sk_seed, idx, tree, p)
        
        # FAULT HOOK: Corrupt the leaf value itself before including it in the signature.
        leaf = inj.bytes_fault("fors.leaf", sks[sel], tree=tree, index=sel)
        
        base = fors_adrs(idx, tree)
        # Generate the authentication path for the (possibly faulted) index 'sel'
        _, path = merkle_root_and_path(pks, sel, pk_seed, base, p)
        
        # FAULT HOOK: Corrupt nodes in the authentication path
        path = [inj.bytes_fault("fors.path", node, tree=tree, h=h)
                for h, node in enumerate(path)]
        
        out[tree] = ForsPart(leaf, path)
    return [out[t] for t in range(p.k)]


def fors_pk_from_sig(parts: List[ForsPart], indices: List[int], pk_seed: bytes,
                     idx: int, p: Params) -> bytes:
    """
    Recovers the FORS public key from the signature.
    CRITICAL: This function uses the 'indices' provided by the verifier.
    If the signer was faulted to use a different index, the signature contains
    the leaf for the faulted index, but the verifier will use the ORIGINAL index
    to compute the public key. Wait, no! In SLH-DSA, the signer DERIVES the 
    FORS public key using the SAME logic as the verifier. If the signature 
    contains a faulted leaf, the signer's derived PK_FORS will match the 
    faulted leaf, and the XMSS layer will authenticate this faulted PK_FORS.
    Thus, the final signature VERIFIES, but leaks the faulted leaf!
    """
    roots = []
    for tree, part in enumerate(parts):
        a = fors_adrs(idx, tree)
        a.hash = indices[tree]
        # Bind the secret leaf to the declared index
        leaf_pk = F(pk_seed, a, part.leaf, p.n)          
        # Fold the path to get the tree root
        roots.append(fold_path(leaf_pk, indices[tree], part.path, pk_seed,
                               fors_adrs(idx, tree), p))
    
    # Hash all tree roots together to get the final FORS public key
    a = ADRS()
    a.type, a.tree = T_FORS_ROOTS, idx
    return T_L(pk_seed, a, b"".join(roots), p.n)


# =========================================================================
# SECTION 7: SIGNATURE CONTAINER & SLH-DSA CORE
# =========================================================================

@dataclass
class Signature:
    """Container for the complete SLH-DSA signature."""
    R: bytes                  # Randomizer
    fors: List[ForsPart]      # FORS signature components
    wots: List[bytes]         # WOTS signature components
    ht_path: List[bytes]      # XMSS hypertree authentication path

    def to_bytes(self) -> bytes:
        """Serializes the signature into a byte string."""
        blob = self.R
        for part in self.fors:
            blob += part.leaf + b"".join(part.path)
        return blob + b"".join(self.wots) + b"".join(self.ht_path)

    @staticmethod
    def from_bytes(blob: bytes, p: Params) -> "Signature":
        """Deserializes a byte string back into a Signature object."""
        n, off = p.n, 0
        R = blob[off:off + n]; off += n
        fors = []
        for _ in range(p.k):
            leaf = blob[off:off + n]; off += n
            path = [blob[off + i * n: off + (i + 1) * n] for i in range(p.a)]
            off += p.a * n
            fors.append(ForsPart(leaf, path))
        wots = [blob[off + i * n: off + (i + 1) * n] for i in range(p.wots_len)]
        off += p.wots_len * n
        ht_path = [blob[off + i * n: off + (i + 1) * n] for i in range(p.h)]
        return Signature(R, fors, wots, ht_path)


class SLH:
    """
    The main SLH-DSA class. Handles key generation, signing, and verification.
    """
    def __init__(self, p: Params, seed: Optional[bytes] = None):
        self.p = p
        # Initialize master secrets deterministically for reproducibility
        rng = random.Random(int.from_bytes(seed, "big")) if seed else random.Random(0xC0FFEE)
        self.pk_seed = bytes(rng.randrange(256) for _ in range(p.n))
        self.sk_seed = bytes(rng.randrange(256) for _ in range(p.n))   # Master secret!
        self.sk_prf = bytes(rng.randrange(256) for _ in range(p.n))
        # Generate the XMSS hypertree
        self.ht_leaves, self.ht_nodes = self._keygen()
        self.pk_root = self.ht_nodes[-1][0]

    def _keygen(self) -> Tuple[List[bytes], List[List[bytes]]]:
        """Generates the XMSS hypertree (WOTS public keys and Merkle tree)."""
        p = self.p
        leaves = []
        # Generate all WOTS public keys for the bottom layer
        for kp in range(1 << p.h):
            a = ADRS()
            a.type, a.kp = T_WOTS_PRF, kp
            leaves.append(wots_pk_gen(self.pk_seed, self.sk_seed, a, p))
        
        # Build the Merkle tree layers on top
        nodes = [leaves]
        while len(nodes[-1]) > 1:
            lvl = nodes[-1]
            nxt = []
            for j in range(0, len(lvl), 2):
                a = ADRS()
                a.type, a.kp, a.chain = T_TREE, len(nodes) - 1, j // 2
                nxt.append(H(self.pk_seed, a, lvl[j] + lvl[j + 1], p.n))
            nodes.append(nxt)
        return leaves, nodes

    @property
    def pk(self) -> bytes:
        """The full public key (PK.seed || PK.root)."""
        return self.pk_seed + self.pk_root

    def ht_path_for(self, idx: int) -> List[bytes]:
        """Extracts the authentication path for a specific XMSS leaf index."""
        return [self.ht_nodes[h][(idx >> h) ^ 1] for h in range(self.p.h)]

    def sign(self, msg: bytes, inj: Injector = NO_FAULT,
             opt: Optional[bytes] = None, shuffle: bool = False,
             rng: Optional[random.Random] = None) -> Signature:
        """
        Generates an SLH-DSA signature for a message.
        This is where fault injection hooks are placed throughout the algorithm.
        """
        p = self.p
        opt = opt if opt is not None else os.urandom(p.n)
        
        # Step 1: Generate randomizer R
        R = PRF_MSG(self.sk_prf, opt, msg, p.n)
        R = inj.bytes_fault("msg.R", R)  # Fault hook
        
        # Step 2: Compute message digest
        digest = H_MSG(R, self.pk, msg, p.m)
        digest = inj.bytes_fault("msg.digest", digest)  # Fault hook
        
        # Step 3: Split digest into FORS indices and XMSS index
        indices, idx = split_digest(digest, p)
        idx = inj.index_fault("ht.idx", idx, p.h)  # Fault hook

        # Optional: Randomize FORS tree execution order (countermeasure)
        order = list(range(p.k))
        if shuffle and rng:
            rng.shuffle(order)                          

        # Step 4: Generate FORS signature
        fors = fors_sign(indices, self.pk_seed, self.sk_seed, idx, p, inj, order)

        # Step 5: Derive FORS public key (Crucial for the vulnerability!)
        # The signer derives PK_FORS using the exact same logic as the verifier.
        # If FORS was faulted, this PK_FORS will be "wrong" but self-consistent.
        pk_fors = fors_pk_from_sig(fors, indices, self.pk_seed, idx, p)
        pk_fors = inj.bytes_fault("ht.pk_fors", pk_fors)  # Fault hook

        # Step 6: Sign the PK_FORS with WOTS (XMSS layer)
        a = ADRS()
        a.type, a.tree, a.kp = T_WOTS_PRF, idx, idx
        wots = wots_sign(pk_fors, self.pk_seed, self.sk_seed, a, p, inj)
        
        # Step 7: Get XMSS authentication path
        path = [inj.bytes_fault("ht.path", node, h=h)
                for h, node in enumerate(self.ht_path_for(idx))]
                
        return Signature(R, fors, wots, path)

    def verify(self, msg: bytes, sig: Signature) -> bool:
        """
        Verifies an SLH-DSA signature.
        Recomputes PK_FORS from the signature and checks if it chains to PK.root.
        """
        p = self.p
        if len(sig.to_bytes()) != p.sig_len:
            return False
            
        # Recompute digest
        digest = H_MSG(sig.R, self.pk, msg, p.m)
        indices, idx = split_digest(digest, p)
        
        # Recompute FORS public key from the signature
        pk_fors = fors_pk_from_sig(sig.fors, indices, self.pk_seed, idx, p)
        
        # Recover WOTS public key from the WOTS signature
        a = ADRS()
        a.type, a.tree, a.kp = T_WOTS_PK, idx, idx
        leaf = wots_pk_from_sig(sig.wots, pk_fors, self.pk_seed, a, p)
        
        # Fold the XMSS path to get the root
        root = fold_path(leaf, idx, sig.ht_path, self.pk_seed, ADRS(), p)
        
        # Check if it matches the true public key root
        return root == self.pk_root


# =========================================================================
# SECTION 8: ATTACKER & FORGERY ENGINE
# =========================================================================
# The attacker collects secret FORS leaves from faulted signatures.
# Once enough leaves are collected for a specific XMSS index, the attacker
# can forge signatures for ANY message that hashes to those same indices.

class Attacker:
    """Simulates an attacker harvesting leaked FORS leaves to forge signatures."""

    def __init__(self, slh: SLH):
        self.s = slh
        self.p = slh.p
        # Dictionary mapping (xmss_idx, fors_tree) -> {leaf_idx: ForsPart}
        self.known: Dict[Tuple[int, int], Dict[int, ForsPart]] = defaultdict(dict)
        self.ht_anchor: Dict[int, Signature] = {}   # Stores a valid signature for the XMSS index
        self.messages: List[bytes] = []

    def _tree_roots(self, sig: Signature, idx: int, indices: List[int]) -> List[bytes]:
        """Helper to compute the true roots of the FORS trees from a signature."""
        roots = []
        for t, part in enumerate(sig.fors):
            a = fors_adrs(idx, t)
            a.hash = indices[t]
            leaf_pk = F(self.s.pk_seed, a, part.leaf, self.p.n)
            roots.append(fold_path(leaf_pk, indices[t], part.path,
                                   self.s.pk_seed, fors_adrs(idx, t), p))
        return roots

    def harvest(self, msg: bytes, sig: Signature, trusted: bool = False) -> int:
        """
        Processes a signature to extract secret FORS leaves.
        If 'trusted' is True, it's an honest signature (gives us the true roots).
        If False, it's a faulted signature (we try to match the leaked leaf to a root).
        """
        p = self.p
        digest = H_MSG(sig.R, self.s.pk, msg, p.m)
        indices, idx = split_digest(digest, p)
        gained = 0

        if trusted:
            # Honest signature: we know exactly which leaf was used
            roots = self._tree_roots(sig, idx, indices)
            self.ht_anchor[idx] = sig
            self.messages.append(msg)
            for t, part in enumerate(sig.fors):
                self.known[(idx, t)][indices[t]] = part
                gained += 1
            self._roots = getattr(self, "_roots", {})
            self._roots[idx] = roots
            return gained

        # Faulted signature: we need to figure out which leaf index was actually leaked
        roots = getattr(self, "_roots", {}).get(idx)
        if roots is None:
            return 0
            
        for t, part in enumerate(sig.fors):
            # Brute-force the leaf index by checking which one produces the true root
            for cand in range(p.t):
                if cand in self.known[(idx, t)]:
                    continue
                # Check if this candidate leaf + the provided path = the true root
                if fold_path(F(self.s.pk_seed, _fors_leaf_adrs(idx, t, cand),
                               part.leaf, p.n), cand, part.path,
                             self.s.pk_seed, fors_adrs(idx, t), p) == roots[t]:
                    self.known[(idx, t)][cand] = part
                    gained += 1
                    break
        return gained

    def forge(self, tries: int = 400_000) -> Optional[Tuple[bytes, Signature]]:
        """
        Searches for a new message that only uses the FORS leaves we already own.
        If found, we can construct a valid signature without the master secret key!
        """
        p = self.p
        if not self.ht_anchor:
            return None
            
        # Pick an XMSS index we have a valid anchor for
        idx0, anchor = next(iter(self.ht_anchor.items()))
        known = [self.known.get((idx0, t), {}) for t in range(p.k)]
        
        # We need at least one leaf for every FORS tree
        if any(not kn for kn in known):
            return None
            
        # Search for a message whose digest maps to our known leaves
        for c in range(tries):
            m2 = b"FORGED-" + c.to_bytes(4, "big")
            if m2 in self.messages:
                continue
                
            digest = H_MSG(anchor.R, self.s.pk, m2, p.m)
            indices, idx = split_digest(digest, p)
            
            # Check if the message uses the same XMSS index and only known leaves
            if idx != idx0 or any(indices[t] not in known[t] for t in range(p.k)):
                continue
                
            # Construct the forgery using the harvested parts
            parts = [known[t][indices[t]] for t in range(p.k)]
            forged = Signature(anchor.R, parts, anchor.wots, anchor.ht_path)
            return m2, forged
            
        return None


def _fors_leaf_adrs(idx: int, tree: int, leaf: int) -> ADRS:
    """Helper to create ADRS for a specific FORS leaf."""
    a = fors_adrs(idx, tree)
    a.hash = leaf
    return a


# =========================================================================
# SECTION 9: FUZZER & COUNTERMEASURES
# =========================================================================

CATEGORIES = ("rejected", "benign", "silent_valid", "silent_leaky")


@dataclass
class FuzzResult:
    """Collects statistics from the fuzzing campaign."""
    trials: int
    counts: Counter = field(default_factory=Counter)
    points: Counter = field(default_factory=Counter)
    models: Counter = field(default_factory=Counter)
    examples: List[dict] = field(default_factory=list)
    seconds: float = 0.0

    def as_dict(self) -> dict:
        return {"trials": self.trials, "counts": dict(self.counts),
                "fault_points": dict(self.points), "models": dict(self.models),
                "seconds": round(self.seconds, 3), "examples": self.examples[:10]}


def run_fuzzer(slh: SLH, msg: bytes, trials: int = 300, seed: int = 1,
               rate: float = 0.02, model: str = "bitflip",
               target: Optional[Tuple[str, int]] = None) -> FuzzResult:
    """
    The main fuzzing loop. Injects faults, signs, verifies, and checks for leaks.
    """
    p = slh.p
    # Get a clean baseline signature
    golden = slh.sign(msg, opt=b"\x00" * p.n)
    
    # Initialize attacker with the clean signature
    attacker = Attacker(slh)
    attacker.harvest(msg, golden, trusted=True)
    
    res = FuzzResult(trials)
    t0 = time.perf_counter()
    
    for i in range(trials):
        # Create an injector for this trial
        inj = Injector(seed=seed + i,
                       mode="targeted" if target else "random",
                       rate=rate, target=target,
                       model=model if model != "random" else
                             random.Random(seed + i).choice(FAULT_MODELS))
                             
        # Sign with faults
        sig = slh.sign(msg, inj, opt=b"\x00" * p.n)
        
        if not inj.events:
            res.counts["no_fault"] += 1
            continue

        # Check if the faulted signature verifies
        ok = slh.verify(msg, sig)
        same = sig.to_bytes() == golden.to_bytes()
        
        # If it verifies, check if it leaked any new secret material
        leaked = attacker.harvest(msg, sig) if ok else 0

        # Categorize the outcome
        if not ok:
            cat = "rejected"      # Fault detected by verification
        elif same:
            cat = "benign"        # Fault had no effect
        elif leaked:
            cat = "silent_leaky"  # DANGER: Verifies AND leaks secrets!
        else:
            cat = "silent_valid"  # Verifies but doesn't leak useful info

        res.counts[cat] += 1
        for ev in inj.events:
            res.points[ev.point] += 1
            res.models[ev.model] += 1
            if cat == "silent_leaky" and len(res.examples) < 10:
                res.examples.append({"trial": i, "point": ev.point,
                                     "model": ev.model, "meta": ev.meta})
                                     
    res.seconds = time.perf_counter() - t0
    return res


def verify_before_release(slh: SLH, msg: bytes, sig: Signature) -> bool:
    """
    Countermeasure 1: Post-signing verification.
    As noted in the SLotH paper, this is INEFFECTIVE for FORS faults because
    the faulted signature is self-consistent and will pass verification!
    """
    return slh.verify(msg, sig)


def redundant_sign(slh: SLH, msg: bytes, inj_factory, runs: int = 2,
                   shuffle: bool = False, seed: int = 0) -> Tuple[Optional[Signature], bool]:
    """
    Countermeasure 2: Redundant signing.
    Sign the message multiple times and compare the results.
    Shuffling the execution order helps prevent common-mode faults.
    """
    p = slh.p
    opt = b"\x11" * p.n
    outs = []
    for r in range(runs):
        rng = random.Random(seed + r) if shuffle else None
        outs.append(slh.sign(msg, inj_factory(r), opt=opt, shuffle=shuffle, rng=rng))
        
    ref = outs[0].to_bytes()
    # If any signature differs, a fault occurred
    if any(o.to_bytes() != ref for o in outs[1:]):
        return None, True
    return outs[0], False


def bench_defenses(slh: SLH, msg: bytes, trials: int = 120, seed: int = 7) -> dict:
    """Benchmarks the effectiveness and overhead of different countermeasures."""
    p = slh.p
    stats = {k: {"detected": 0, "missed": 0, "time": 0.0}
             for k in ("none", "verify_after_sign", "redundant_x2", "redundant_x3_shuffled")}

    # Factory to create targeted injectors for benchmarking
    def mk(i, run=0):
        return Injector(seed=seed * 1000 + i * 10 + run, mode="targeted",
                        target=("fors.index", i % p.k), model="index_shift")

    for i in range(trials):
        # Baseline: No protection
        t = time.perf_counter()
        sig = slh.sign(msg, mk(i))
        stats["none"]["time"] += time.perf_counter() - t
        stats["none"]["missed"] += 1  # Always misses because it doesn't check

        # Countermeasure 1: Verify after sign
        t = time.perf_counter()
        sig = slh.sign(msg, mk(i))
        caught = not verify_before_release(slh, msg, sig)
        stats["verify_after_sign"]["time"] += time.perf_counter() - t
        stats["verify_after_sign"]["detected" if caught else "missed"] += 1

        # Countermeasure 2a: Dual signing, same order
        t = time.perf_counter()
        _, caught = redundant_sign(slh, msg, lambda r, i=i: mk(i, r), runs=2)
        stats["redundant_x2"]["time"] += time.perf_counter() - t
        stats["redundant_x2"]["detected" if caught else "missed"] += 1

        # Countermeasure 2b: Triple signing, shuffled order
        t = time.perf_counter()
        _, caught = redundant_sign(slh, msg, lambda r, i=i: mk(i, r), runs=3,
                                   shuffle=True, seed=seed + i)
        stats["redundant_x3_shuffled"]["time"] += time.perf_counter() - t
        stats["redundant_x3_shuffled"]["detected" if caught else "missed"] += 1

    # Calculate overhead relative to baseline
    base = stats["none"]["time"] or 1e-9
    for k, v in stats.items():
        v["overhead"] = f"{v['time'] / base:.2f}x"
        v["detection_rate"] = f"{100 * v['detected'] / max(1, trials):.1f}%"
        v["time"] = round(v["time"], 3)
    return stats


# =========================================================================
# SECTION 10: REPORTING & CLI
# =========================================================================

def bar(label: str, value: int, total: int, width: int = 34) -> str:
    """Creates a simple ASCII progress bar for terminal output."""
    filled = int(width * value / total) if total else 0
    pct = 100 * value / total if total else 0
    return f"  {label:<14} {'█' * filled}{'░' * (width - filled)} {value:>5} ({pct:5.1f}%)"


def print_fuzz(res: FuzzResult):
    """Prints a summary of the fuzzing campaign results."""
    fired = sum(res.counts[c] for c in CATEGORIES)
    print(f"\nFault campaign: {res.trials} trials, {fired} faults landed, {res.seconds:.2f}s")
    for c in CATEGORIES:
        print(bar(c, res.counts[c], fired))
    if res.counts["no_fault"]:
        print(f"  (no fault triggered in {res.counts['no_fault']} trials)")
        
    silent = res.counts["silent_valid"] + res.counts["silent_leaky"]
    print(f"\n  Faulted signatures that STILL VERIFY: {silent}/{fired}"
          f" ({100 * silent / max(1, fired):.1f}%)")
    print(f"  ...of those, ones leaking usable secret material: {res.counts['silent_leaky']}")
    
    if res.points:
        print("\n  Fault points hit:")
        for pt, n in res.points.most_common():
            print(f"    {pt:<16} {n}")
            
    print("\n  Interpretation: 'rejected' is the safe outcome. 'silent_*' is the")
    print("  SLH-DSA failure mode -- XMSS authenticates whatever FORS produced.")


def print_defenses(stats: dict):
    """Prints the benchmark results for the countermeasures."""
    print("\nCountermeasure benchmark (targeted FORS index faults)")
    print(f"  {'strategy':<26}{'detected':>10}{'missed':>9}{'overhead':>11}")
    for k, v in stats.items():
        print(f"  {k:<26}{v['detection_rate']:>10}{v['missed']:>9}{v['overhead']:>11}")
    print("\n  verify_after_sign catches ~nothing: the faulted signature is valid.")
    print("  Redundancy catches it; shuffling tree order defeats common-mode faults.")


def demo(p: Params, seed: int):
    """
    Runs a step-by-step demonstration of the attack and forgery.
    """
    slh = SLH(p, seed=b"demo-seed")
    msg = b"firmware image v1.0 -- boot payload"
    print(f"Params: {p.describe()}")
    print(f"PK.root = {slh.pk_root.hex()[:32]}...")

    # Step 1: Honest signature
    sig = slh.sign(msg)
    print(f"\n[1] Honest signature ({len(sig.to_bytes())}B) verifies: {slh.verify(msg, sig)}")
    tampered = bytearray(sig.to_bytes())
    tampered[-1] ^= 0x01
    print(f"    Tampered signature verifies: "
          f"{slh.verify(msg, Signature.from_bytes(bytes(tampered), p))}   <- integrity works")

    # Step 2: Inject a fault
    print("\n[2] Glitch the FORS leaf-selection index during signing...")
    idx0 = split_digest(H_MSG(sig.R, slh.pk, msg, p.m), p)[1]
    inj = Injector(seed=seed, mode="targeted", target=("fors.index", 0), model="index_shift")
    bad = slh.sign(msg, inj, opt=sig.R)  # same R so the digest is comparable
    for ev in inj.events:
        print(f"    fault: {ev.point} {ev.model} {ev.meta} {ev.before} -> {ev.after}")
    print(f"    Faulted signature verifies: {slh.verify(msg, bad)}   <- THE PROBLEM")
    print(f"    Byte-identical to honest sig: {bad.to_bytes() == sig.to_bytes()}")

    # Step 3: Harvest secrets
    print("\n[3] Harvest secret FORS leaves from faulted signatures...")
    atk = Attacker(slh)
    honest = slh.sign(msg, opt=b"\x00" * p.n)
    atk.harvest(msg, honest, trusted=True)
    idx = split_digest(H_MSG(honest.R, slh.pk, msg, p.m), p)[1]
    print(f"    from honest sig: {[len(atk.known[(idx, t)]) for t in range(p.k)]} leaves/tree")
    
    # Generate multiple faulted signatures to collect more leaves
    for t in range(p.k):
        for s in range(40):
            inj = Injector(seed=1000 * t + s, mode="targeted",
                           target=("fors.index", t), model="index_shift")
            fs = slh.sign(msg, inj, opt=b"\x00" * p.n)
            if slh.verify(msg, fs):
                atk.harvest(msg, fs)
        print(f"    tree {t}: {sorted(atk.known[(idx, t)])}")

    # Step 4: Forge a signature
    print("\n[4] Search a different message that only uses leaves we own...")
    forged = atk.forge()
    if forged:
        m2, fsig = forged
        print(f"    FORGED message: {m2!r}")
        print(f"    Forgery verifies under the victim's real public key: {slh.verify(m2, fsig)}")
        print("    No secret key was ever recovered -- FORS few-timeness was broken.")
    else:
        print("    No forgery found in the search budget; raise --tries or collect more faults.")

    # Step 5: Countermeasures
    print("\n[5] Countermeasures")
    print_defenses(bench_defenses(slh, msg, trials=40, seed=seed))


def main():
    """CLI entry point."""
    ap = argparse.ArgumentParser(description="SLH-DSA fault-injection fuzzer")
    ap.add_argument("cmd", choices=["demo", "fuzz", "attack", "defense", "all"])
    ap.add_argument("--params", default="toy", choices=list(PRESETS))
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("-n", "--trials", type=int, default=300)
    ap.add_argument("--rate", type=float, default=0.02)
    ap.add_argument("--model", default="bitflip", choices=list(FAULT_MODELS) + ["random"])
    ap.add_argument("--target", default=None, help="point:occurrence, e.g. fors.index:0")
    ap.add_argument("--tries", type=int, default=400_000)
    ap.add_argument("--json", default=None)
    args = ap.parse_args()

    p = PRESETS[args.params]
    slh = SLH(p, seed=b"fuzzer-seed")
    msg = b"firmware image v1.0 -- boot payload"
    out = {}

    if args.cmd in ("demo", "all"):
        demo(p, args.seed)

    if args.cmd in ("fuzz", "all"):
        tgt = None
        if args.target:
            pt, occ = args.target.split(":")
            tgt = (pt, int(occ))
        res = run_fuzzer(slh, msg, args.trials, args.seed, args.rate, args.model, tgt)
        print_fuzz(res)
        out["fuzz"] = res.as_dict()

    if args.cmd in ("attack", "all"):
        atk = Attacker(slh)
        honest = slh.sign(msg, opt=b"\x00" * p.n)
        atk.harvest(msg, honest, trusted=True)
        idx = split_digest(H_MSG(honest.R, slh.pk, msg, p.m), p)[1]
        faults = 0
        for t in range(p.k):
            for s in range(60):
                inj = Injector(seed=args.seed + 97 * t + s, mode="targeted",
                               target=("fors.index", t), model="index_shift")
                fs = slh.sign(msg, inj, opt=b"\x00" * p.n)
                faults += 1
                if slh.verify(msg, fs):
                    atk.harvest(msg, fs)
        print(f"\nAttack: {faults} faulted signings, "
              f"leaves owned per tree = {[len(atk.known[(idx, t)]) for t in range(p.k)]}")
        found = atk.forge(args.tries)
        if found:
            m2, fsig = found
            print(f"  Existential forgery on {m2!r}: verifies = {slh.verify(m2, fsig)}")
            out["attack"] = {"forged_message": m2.decode(errors="replace"),
                             "verifies": True, "faulted_signings": faults}
        else:
            print("  No forgery within budget.")
            out["attack"] = {"forged": False, "faulted_signings": faults}

    if args.cmd in ("defense", "all"):
        stats = bench_defenses(slh, msg, trials=min(args.trials, 150), seed=args.seed)
        print_defenses(stats)
        out["defense"] = stats

    if args.json:
        with open(args.json, "w") as fh:
            json.dump(out, fh, indent=2)
        print(f"\nWrote {args.json}")


if __name__ == "__main__":
    main()
