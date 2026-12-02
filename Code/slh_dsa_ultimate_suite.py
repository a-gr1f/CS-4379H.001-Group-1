#!/usr/bin/env python3
"""
================================================================================
SLH-DSA ULTIMATE SECURITY SUITE
================================================================================
Course : CS4379H - Cryptography (Fall 2026), Group 1
Paper  : Saarinen, "Accelerating SLH-DSA by Two Orders of Magnitude with a
         Single Hash Unit" (SLotH), Cryptology ePrint 2024/367 [3].

PURPOSE
    This is the unified, ultimate reference implementation of our project. It
    combines both the Side-Channel Analysis (SCA) TVLA simulator and the 
    Fault Injection Attack (FIA) fuzzer/forgery engine into a single script.
    
    It is a LOGICAL fault simulator for a toy FIPS-205 (SLH-DSA) stack. We do 
    NOT simulate transistor-level voltage; we simulate the algorithmic 
    consequence of a physical glitch by injecting faults at named hook points.

WHAT'S IN THE FILE
    1. Directory & JSON Export Utilities
    2. SCA / TVLA Simulation Engine (Hamming Weight, Welch's t-test)
    3. FIA Parameters & ADRS Domain-Separation Constants
    4. FIA Hash Instantiations (PRF, F, H, T_l, H_msg)
    5. FIA Fault-Injection Engine (Injector + 5 fault models)
    6. FIA WOTS+ One-Time Signature + Checksum
    7. FIA Merkle Tree Helpers
    8. FIA FORS Few-Time Signature (The fault target)
    9. FIA Signature Container + SLH Sign/Verify Core
    10. FIA Attacker: Harvest Leaked Leaves + Forge
    11. FIA Fuzzer + Countermeasure Benchmarks
    12. Reporting, CLI, and Extensive Help Documentation

RUN
    python3 slh_dsa_ultimate_suite.py --help
    python3 slh_dsa_ultimate_suite.py sca --traces 1000
    python3 slh_dsa_ultimate_suite.py fia demo
    python3 slh_dsa_ultimate_suite.py all --json final_data.json

STD-LIB ONLY. Python 3.9+.
================================================================================
"""

# =========================================================================
# STANDARD LIBRARY IMPORTS
# =========================================================================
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
# 1. DIRECTORY & JSON EXPORT UTILITIES
# =========================================================================
# This function ensures that all simulation outputs are saved in a dedicated
# folder within the current working directory, keeping the workspace clean.
def ensure_results_dir() -> str:
    """
    Creates a 'Results' directory in the current working directory if it 
    doesn't exist, and returns its absolute path.
    """
    dir_name = "Results"
    os.makedirs(dir_name, exist_ok=True)
    return os.path.abspath(dir_name)

def save_json_to_results(data: dict, filename_prefix: str) -> str:
    """
    Serializes a dictionary to a JSON file with a timestamped filename 
    inside the Results/ directory.
    """
    results_dir = ensure_results_dir()
    timestamp_str = time.strftime("%Y%m%d_%H%M%S")
    filename = f"{filename_prefix}_{timestamp_str}.json"
    filepath = os.path.join(results_dir, filename)
    with open(filepath, 'w') as f:
        json.dump(data, f, indent=4)
    return filepath

# =========================================================================
# 2. SCA / TVLA SIMULATION ENGINE
# =========================================================================
# This section models the passive power leakage of SLH-DSA in three modes:
#   CPU            Hamming weight of each 32-bit key word (8 leakage points)
#   SLotH unmasked Hamming distance of a single-cycle 1600-bit Keccak load
#   SLotH masked   the same load split into 3 refreshed Boolean shares (TI)
# Welch's t-test (fixed-vs-random TVLA) then statistically detects leakage.

def hamming_weight(x: int) -> int:
    """
    Calculates the Hamming Weight (number of 1s in binary representation).
    In hardware, dynamic power consumption is highly correlated to HW.
    """
    return bin(x).count('1')

def simulate_cpu_leakage(SK_seed: bytes) -> List[int]:
    """
    CPU Mode: Processes SK.seed word-by-word (32-bit chunks).
    Creates multiple leakage points (Hamming Weight spikes) over 8 cycles.
    """
    trace = []
    for i in range(0, len(SK_seed), 4):
        chunk = int.from_bytes(SK_seed[i:i+4], 'big')
        trace.append(hamming_weight(chunk))
    return trace

# --- SLotH hardware leakage models (paper [3], Sections 6.2 and 6.4) --------
# In SLotH the key is never processed word-by-word. The whole PRF input block
# (PK.seed || ADRS || SK.seed || padding) is loaded into the 1600-bit Keccak
# state register in a single cycle. Per [3] 6.4, the dominant power draw is the
# register "toggling": the Hamming DISTANCE between the final state of the
# previous hash and the new input block.
#
# A pure Hamming-distance model leaks NOTHING about the key when the previous
# state is random (prev XOR key is uniformly random whatever the key is). Real
# CMOS also leaks a little of the new value itself (coupling, glitches), so we
# add a small Hamming-weight term scaled by SLOTH_HW_WEIGHT. This is a
# SANDBOX ASSUMPTION, not a number from the paper: set it to 0.0 for an ideal
# register, raise it to model a leakier circuit (CLI: --hw-weight).
KECCAK_STATE_BYTES = 200   # 1600-bit Keccak-f[1600] state
SLOTH_HW_WEIGHT = 0.1      # residual leakage of the new register value

def _hd(a: bytes, b: bytes) -> int:
    """Hamming distance between two equal-length byte strings."""
    return hamming_weight(int.from_bytes(a, "big") ^ int.from_bytes(b, "big"))

def _xor(a: bytes, b: bytes) -> bytes:
    """Byte-wise XOR of two equal-length byte strings."""
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")

def _prf_input_block(SK_seed: bytes) -> bytes:
    """
    The 1600-bit state loaded for a PRF call: PK.seed || ADRS || SK.seed,
    zero-padded. PK.seed and ADRS are randomized per trace, as in the paper's
    fixed-vs-random setup ([3] 6.2: only SK.seed is fixed).
    """
    block = os.urandom(32) + os.urandom(32) + SK_seed
    return block + b"\x00" * (KECCAK_STATE_BYTES - len(block))

def simulate_sloth_unmasked_leakage(SK_seed: bytes, hw_weight: float = SLOTH_HW_WEIGHT) -> List[float]:
    """
    SLotH Mode (no masking): the whole PRF input block is loaded in ONE cycle.
    Leakage = HD(previous Keccak state, new block) + hw_weight * HW(new block).
    The previous state is the output of an earlier hash, i.e. pseudorandom.
    """
    prev_state = os.urandom(KECCAK_STATE_BYTES)
    new_state = _prf_input_block(SK_seed)
    return [_hd(prev_state, new_state) + hw_weight * sum(hamming_weight(b) for b in new_state)]

def simulate_sloth_masked_leakage(SK_seed: bytes, hw_weight: float = SLOTH_HW_WEIGHT) -> List[float]:
    """
    SLotH Mode (Threshold Implementation, [3] 3.1 and 6.2): the state is split
    into THREE Boolean shares, A ^ B ^ C = block, with fresh random A and B on
    every call. Each share has its own register and is loaded in the same cycle,
    so the sample is the sum over the three share registers. Every single share
    is uniformly random, so a first-order t-test should find no leakage.
    """
    block = _prf_input_block(SK_seed)
    share_a = os.urandom(KECCAK_STATE_BYTES)
    share_b = os.urandom(KECCAK_STATE_BYTES)
    share_c = _xor(_xor(block, share_a), share_b)
    total = 0.0
    for share in (share_a, share_b, share_c):
        prev_share = os.urandom(KECCAK_STATE_BYTES)
        total += _hd(prev_share, share) + hw_weight * sum(hamming_weight(b) for b in share)
    return [total]

def generate_power_traces(leakage_model_func, key: Optional[bytes], num_traces: int,
                          noise_std: float = 2.0, key_len: int = 32) -> List[List[float]]:
    """
    Generates a matrix of power traces by adding Gaussian noise to the
    logical leakage model to simulate real-world oscilloscope measurements.
    key=None draws a FRESH random key for every trace (the "random" set in a
    fixed-vs-random TVLA); otherwise the same key is used for all traces.
    """
    traces = []
    for _ in range(num_traces):
        k = key if key is not None else os.urandom(key_len)
        base_leakage = leakage_model_func(k)
        noisy_trace = [val + random.gauss(0, noise_std) for val in base_leakage]
        traces.append(noisy_trace)
    return traces

def run_tvla(fixed_traces: List[List[float]], random_traces: List[List[float]]) -> List[float]:
    """
    Computes the TVLA (Welch's t-test) across all time points.
    A t-value > 4.5 indicates a statistically significant leakage.
    """
    t_values = []
    time_points = min(len(fixed_traces[0]), len(random_traces[0]))
    for t in range(time_points):
        fixed_col = [traces[t] for traces in fixed_traces]
        random_col = [traces[t] for traces in random_traces]
        # Simplified Welch's t-test calculation for std-lib only
        n1, n2 = len(fixed_col), len(random_col)
        m1, m2 = sum(fixed_col)/n1, sum(random_col)/n2
        v1 = sum((x - m1)**2 for x in fixed_col) / (n1 - 1)
        v2 = sum((x - m2)**2 for x in random_col) / (n2 - 1)
        t_stat = (m1 - m2) / math.sqrt(v1/n1 + v2/n2)
        t_values.append(abs(t_stat))
    return t_values

# =========================================================================
# 3. FIA PARAMETERS & ADRS DOMAIN-SEPARATION CONSTANTS
# =========================================================================
# In SLH-DSA, every hash call is tagged with a 32-byte "Address" (ADRS) so 
# that a hash produced in one context (e.g. a FORS leaf) can never be reused 
# in another (e.g. a WOTS chain). This is domain separation.

# T_WOTS_PRF: Used when generating WOTS secret keys via PRF.
T_WOTS_PRF = 1
# T_WOTS_HASH: Used inside the Winternitz chain iterations.
T_WOTS_HASH = 2
# T_WOTS_PK: Used when hashing the WOTS public key components together.
T_WOTS_PK = 3
# T_TREE: Used for Merkle tree node hashing (XMSS and FORS).
T_TREE = 4
# T_FORS_PRF: Used when generating FORS secret leaves.
T_FORS_PRF = 5
# T_FORS_ROOTS: Used when hashing the FORS tree roots together.
T_FORS_ROOTS = 6

@dataclass(frozen=True)
class Params:
    """
    Toy SLH-DSA parameters; map directly onto FIPS 205 / paper Table 1 [3].
    Attributes:
        n (int): hash/seed length in bytes (16 -> 128-bit, Category-1-like).
        w (int): Winternitz base; lg2(w)=4 bits per chain digit.
        h (int): XMSS hypertree height -> 2^h one-time WOTS keys.
        a (int): FORS tree height -> 2^a = 16 leaves per FORS tree.
        k (int): number of FORS trees.
    """
    n: int = 16
    w: int = 16
    h: int = 2
    a: int = 4
    k: int = 4
    
    @property
    def lg_w(self) -> int: 
        """Log base 2 of the Winternitz parameter 'w'."""
        return self.w.bit_length() - 1
        
    @property
    def t(self) -> int: 
        """Number of leaves in a single FORS tree (2^a)."""
        return 1 << self.a
        
    @property
    def len1(self) -> int: 
        """Number of Winternitz chain digits needed to represent the message hash."""
        return (8 * self.n) // self.lg_w
        
    @property
    def len2(self) -> int: 
        """Number of Winternitz chain digits needed for the checksum."""
        return int(math.log2(self.len1 * (self.w - 1)) // self.lg_w) + 1
        
    @property
    def wots_len(self) -> int: 
        """Total number of chains in a single WOTS signature (len1 + len2)."""
        return self.len1 + self.len2
        
    @property
    def m(self) -> int: 
        """Length of the message digest in bytes."""
        return (self.k * self.a + self.h + 7) // 8
        
    @property
    def sig_len(self) -> int:
        """Total byte length of the final SLH-DSA signature."""
        return self.n + self.k * (self.n + self.a * self.n) + (self.wots_len + self.h) * self.n
        
    def describe(self) -> str:
        """Returns a human-readable string of the parameter set."""
        return (f"n={self.n} w={self.w} h={self.h} a={self.a} k={self.k} "
                f"| FORS {self.k}x{self.t} leaves | WOTS len={self.wots_len} "
                f"| |SIG|={self.sig_len}B")

# Predefined parameter sets for testing.
PRESETS = {
    "toy": Params(), 
    "micro": Params(n=8, w=16, h=2, a=3, k=3)
}

# =========================================================================
# 4. FIA HASH INSTANTIATIONS & DOMAIN SEPARATION
# =========================================================================
# Six SLH-DSA functions (Fig. 1) [3]. We use the SHAKE256 instantiation; each is
# SHAKE256(PK.seed || ADRS || data) truncated to n bytes.

def _shake(data: bytes, n: int) -> bytes: 
    """Helper to compute SHAKE256 and truncate to 'n' bytes."""
    return hashlib.shake_256(data).digest(n)

def PRF(pk_seed: bytes, sk_seed: bytes, adrs: "ADRS", n: int) -> bytes:
    """Pseudorandom Function. Uses master secret SK.seed."""
    return _shake(pk_seed + adrs.pack() + sk_seed, n)

def PRF_MSG(sk_prf: bytes, opt: bytes, msg: bytes, n: int) -> bytes:
    """Message Randomizer PRF. Generates the randomizer 'R'."""
    return _shake(sk_prf + opt + msg, n)

def F(pk_seed: bytes, adrs: "ADRS", m1: bytes, n: int) -> bytes:
    """Core hash function 'F'. Used for Winternitz chain iterations."""
    return _shake(pk_seed + adrs.pack() + m1, n)

def H(pk_seed: bytes, adrs: "ADRS", m2: bytes, n: int) -> bytes:
    """Core hash function 'H'. Used for hashing pairs of nodes in Merkle trees."""
    return _shake(pk_seed + adrs.pack() + m2, n)

def T_L(pk_seed: bytes, adrs: "ADRS", ml: bytes, n: int) -> bytes:
    """Core hash function 'T_l'. Compresses a list of values into a single public key."""
    return _shake(pk_seed + adrs.pack() + ml, n)

def H_MSG(R: bytes, pk: bytes, msg: bytes, m: int) -> bytes:
    """Message Digest Hash. Combines randomizer, public key, and message."""
    return _shake(R + pk + msg, m)

@dataclass
class ADRS:
    """
    32-byte domain-separation address (toy field layout).
    Ensures hash outputs from different trees, layers, or chain indices
    are cryptographically isolated from each other.
    """
    layer: int = 0
    tree: int = 0
    type: int = 0
    kp: int = 0
    chain: int = 0
    hash: int = 0
    
    def copy(self) -> "ADRS":
        """Creates a deep copy of the ADRS structure."""
        return ADRS(self.layer, self.tree, self.type, self.kp, self.chain, self.hash)
        
    def pack(self) -> bytes:
        """Serializes the ADRS into a 32-byte byte string."""
        return (self.layer.to_bytes(4, "big") + self.tree.to_bytes(8, "big") +
                self.type.to_bytes(4, "big") + self.kp.to_bytes(4, "big") +
                self.chain.to_bytes(4, "big") + self.hash.to_bytes(4, "big") + b"\x00" * 4)

def bits_to_digits(data: bytes, count: int, lg_w: int) -> List[int]:
    """MSB-first base-w digit extraction (Lecture 4 modular/bit arithmetic)."""
    out, acc, nbits = [], 0, 0
    for byte in data:
        acc = (acc << 8) | byte
        nbits += 8
        while nbits >= lg_w and len(out) < count:
            nbits -= lg_w
            out.append((acc >> nbits) & ((1 << lg_w) - 1))
    while len(out) < count:
        out.append(0)
    return out

def split_digest(digest: bytes, p: Params) -> Tuple[List[int], int]:
    """
    Splits the H_msg digest into two parts:
    1. 'k' indices for selecting leaves in the 'k' FORS trees.
    2. One index for selecting the XMSS hypertree leaf (WOTS key pair).
    """
    total = p.k * p.a + p.h
    acc = int.from_bytes(digest, "big") >> (len(digest) * 8 - total)
    idx = acc & ((1 << p.h) - 1)
    acc >>= p.h
    indices = [(acc >> (p.a * (p.k - 1 - i))) & ((1 << p.a) - 1) for i in range(p.k)]
    return indices, idx

# =========================================================================
# 5. FIA FAULT-INJECTION ENGINE
# =========================================================================
# Five fault models, each approximating a different physical glitch [1]:
#   bitflip / zero_word / random_word  -> voltage spike corrupts a register
#   skip_iter                          -> clock glitch eats one hash step
#   index_shift                        -> wrong leaf/chain index is selected
FAULT_MODELS = ("bitflip", "zero_word", "random_word", "skip_iter", "index_shift")

def inject_fault(data: bytes, model: str, rng: random.Random) -> bytes:
    """Applies a specific fault model to a byte string."""
    if not data: 
        return data
    if model == "bitflip":
        i = rng.randrange(len(data))
        return data[:i] + bytes([data[i] ^ (1 << rng.randrange(8))]) + data[i+1:]
    if model == "zero_word":
        i = rng.randrange(len(data))
        return data[:i] + b"\x00" + data[i+1:]
    if model == "random_word":
        i = rng.randrange(len(data))
        return data[:i] + bytes([rng.randrange(256)]) + data[i+1:]
    return data

@dataclass
class FaultEvent:
    """Audit log of one injected fault (before/after values, where, how)."""
    point: str
    model: str
    meta: dict
    before: str
    after: str

class Injector:
    """
    The core fault injection controller.
    Decides WHEN (mode) and HOW (model) each hook fires; logs every event.
    """
    def __init__(self, seed: int = 0, mode: str = "none", rate: float = 0.0, 
                 target: Optional[Tuple[str, int]] = None, model: str = "bitflip"):
        self.rng = random.Random(seed)
        self.mode = mode
        self.rate = rate
        self.target = target
        self.model = model
        self.counts = Counter()
        self.events = []
        self.fired = False
        
    def _fires(self, point: str) -> bool:
        """Determines if a fault should be injected at the current hook point."""
        if self.mode == "none": 
            return False
        occ = self.counts[point]
        self.counts[point] += 1
        if self.mode == "targeted":
            if self.fired or self.target is None: 
                return False
            if (point, occ) == self.target: 
                self.fired = True
                return True
            return False
        return self.rng.random() < self.rate
        
    def _log(self, point: str, model: str, meta: dict, before: str, after: str):
        """Logs a fault event for post-mortem analysis."""
        self.events.append(FaultEvent(point, model, meta, str(before)[:24], str(after)[:24]))
        
    def bytes_fault(self, point: str, data: bytes, **meta) -> bytes:
        """Hook for intercepting and faulting byte strings (e.g., hash outputs)."""
        if not self._fires(point): 
            return data
        m = self.model if self.model in ("bitflip", "zero_word", "random_word") else "bitflip"
        out = inject_fault(data, m, self.rng)
        self._log(point, m, meta, data.hex(), out.hex())
        return out
        
    def index_fault(self, point: str, value: int, nbits: int, **meta) -> int:
        """Hook for intercepting and faulting integer indices (e.g., tree selectors)."""
        if not self._fires(point): 
            return value
        delta = self.rng.randrange(1, 1 << nbits)
        out = (value + delta) % (1 << nbits)
        self._log(point, "index_shift", meta, value, out)
        return out
        
    def skip_fault(self, point: str, **meta) -> bool:
        """Hook for simulating a skipped computation (e.g., loop iteration bypass)."""
        if not self._fires(point): 
            return False
        self._log(point, "skip_iter", meta, "F()", "skipped")
        return True

# Global constant for a clean, fault-free run.
NO_FAULT = Injector(mode="none")

# =========================================================================
# 6. FIA WOTS+ (WINTERNITZ ONE-TIME SIGNATURE)
# =========================================================================
def wots_checksum(digits: List[int], p: Params) -> List[int]:
    """
    Checksum forbids lowering chain depths to forge (Lecture 4).
    Ensures an attacker cannot simply increase the chain indices of a valid signature.
    """
    csum = sum(p.w - 1 - d for d in digits)
    shift = (8 - ((p.len2 * p.lg_w) % 8)) % 8
    blob = (csum << shift).to_bytes((p.len2 * p.lg_w + 7) // 8, "big")
    return bits_to_digits(blob, p.len2, p.lg_w)

def message_digits(msg: bytes, p: Params) -> List[int]:
    """Converts a message hash into Winternitz base-w digits + checksum."""
    return bits_to_digits(msg, p.len1, p.lg_w) + wots_checksum(bits_to_digits(msg, p.len1, p.lg_w), p)

def wots_chain(x: bytes, start: int, steps: int, pk_s: bytes, adrs: "ADRS", 
               p: Params, inj: Injector = NO_FAULT, tag: str = "") -> bytes:
    """
    X_j = F(PK.seed, ADRS(j), X_{j-1}); ~80-90% of all hashing (paper Table 3) [3].
    Faults can be injected here to skip iterations or corrupt intermediate values.
    """
    for i in range(start, start + steps):
        if inj.skip_fault("wots.skip", chain=tag, i=i): 
            continue
        a = adrs.copy()
        a.type, a.hash = T_WOTS_HASH, i
        x = F(pk_s, a, x, p.n)
        x = inj.bytes_fault("wots.chain", x, chain=tag, i=i)
    return x

def wots_pk_gen(pk_s: bytes, sk_s: bytes, adrs: "ADRS", p: Params) -> bytes:
    """Keygen: run every chain to w-1 and compress the ends into the public key."""
    ends = []
    for i in range(p.wots_len):
        a = adrs.copy()
        a.type, a.chain, a.hash = T_WOTS_PRF, i, 0
        sk = PRF(pk_s, sk_s, a, p.n)
        ends.append(wots_chain(sk, 0, p.w - 1, pk_s, adrs, p, tag=f"kg{i}"))
    a = adrs.copy()
    a.type = T_WOTS_PK
    return T_L(pk_s, a, b"".join(ends), p.n)

def wots_sign(msg: bytes, pk_s: bytes, sk_s: bytes, adrs: "ADRS", 
              p: Params, inj: Injector = NO_FAULT) -> List[bytes]:
    """Sign: for each digit d, run the secret chain d steps (hooks can shift d / corrupt sk)."""
    digits = message_digits(msg, p)
    sig = []
    for i, d in enumerate(digits):
        d = inj.index_fault("wots.digit", d, p.lg_w, chain=i)
        a = adrs.copy()
        a.type, a.chain, a.hash = T_WOTS_PRF, i, 0
        sk = PRF(pk_s, sk_s, a, p.n)
        sk = inj.bytes_fault("wots.secret", sk, chain=i)
        sig.append(wots_chain(sk, 0, d, pk_s, adrs, p, inj, tag=f"s{i}"))
    return sig

def wots_pk_from_sig(sig: List[bytes], msg: bytes, pk_s: bytes, adrs: "ADRS", p: Params) -> bytes:
    """Verify: complete each chain from the signed digit up to w-1."""
    digits = message_digits(msg, p)
    ends = []
    for i, (s, d) in enumerate(zip(sig, digits)):
        ends.append(wots_chain(s, d, p.w - 1 - d, pk_s, adrs, p, tag=f"v{i}"))
    a = adrs.copy()
    a.type = T_WOTS_PK
    return T_L(pk_s, a, b"".join(ends), p.n)

# =========================================================================
# 7. FIA MERKLE TREE HELPERS
# =========================================================================
def merkle_root_and_path(leaves: List[bytes], leaf_idx: int, pk_s: bytes, 
                         base_adrs: "ADRS", p: Params) -> Tuple[bytes, List[bytes]]:
    """Build full tree; return (root, auth path for leaf_idx)."""
    level = leaves
    path = []
    idx = leaf_idx
    height = 0
    while len(level) > 1:
        path.append(level[idx ^ 1])
        nxt = []
        for j in range(0, len(level), 2):
            a = base_adrs.copy()
            a.type, a.kp, a.chain = T_TREE, height, j // 2
            nxt.append(H(pk_s, a, level[j] + level[j+1], p.n))
        level = nxt
        idx >>= 1
        height += 1
    return level[0], path

def fold_path(leaf_pk: bytes, leaf_idx: int, path: List[bytes], pk_s: bytes, 
              base_adrs: "ADRS", p: Params) -> bytes:
    """Recompute root from a leaf + auth path (verifier side)."""
    node, idx = leaf_pk, leaf_idx
    for height, sib in enumerate(path):
        a = base_adrs.copy()
        a.type, a.kp, a.chain = T_TREE, height, idx >> 1
        node = H(pk_s, a, (sib + node) if idx & 1 else (node + sib), p.n)
        idx >>= 1
    return node

# =========================================================================
# 8. FIA FORS (FEW-TIME SIGNATURE) -- THE FAULT TARGET
# =========================================================================
def fors_adrs(idx: int, tree: int) -> "ADRS": 
    """Creates an ADRS structure specific to a FORS tree."""
    a = ADRS()
    a.type, a.tree, a.kp = T_FORS_PRF, idx, tree
    return a

def fors_leaves(pk_s: bytes, sk_s: bytes, idx: int, tree: int, p: Params) -> Tuple[List[bytes], List[bytes]]:
    """All t secret leaves (via PRF on SK.seed) and their public images."""
    sks, pks = [], []
    for j in range(p.t):
        a = fors_adrs(idx, tree)
        a.hash = j
        sk = PRF(pk_s, sk_s, a, p.n)
        sks.append(sk)
        pks.append(F(pk_s, a, sk, p.n))
    return sks, pks

@dataclass
class ForsPart: 
    """Holds the signature components for one FORS tree (the secret leaf + auth path)."""
    leaf: bytes
    path: List[bytes]

def fors_sign(indices: List[int], pk_s: bytes, sk_s: bytes, idx: int, 
              p: Params, inj: Injector = NO_FAULT, order: Optional[List[int]] = None) -> List[ForsPart]:
    """
    Select one leaf per tree. THE KEY FAULT: index_shift reveals a wrong leaf.
    This is the primary target for fault injection as noted in [1] and [2].
    """
    out = {}
    for tree in (order if order is not None else range(p.k)):
        sel = inj.index_fault("fors.index", indices[tree], p.a, tree=tree)
        sks, pks = fors_leaves(pk_s, sk_s, idx, tree, p)
        leaf = inj.bytes_fault("fors.leaf", sks[sel], tree=tree, index=sel)
        base = fors_adrs(idx, tree)
        _, path = merkle_root_and_path(pks, sel, pk_s, base, p)
        path = [inj.bytes_fault("fors.path", node, tree=tree, h=h) for h, node in enumerate(path)]
        out[tree] = ForsPart(leaf, path)
    return [out[t] for t in range(p.k)]

def fors_pk_from_sig(parts: List[ForsPart], indices: List[int], pk_s: bytes, 
                     idx: int, p: Params) -> bytes:
    """
    Recover PK_FORS. Signer uses THIS same call, so a faulted leaf still verifies.
    This self-consistency is the core vulnerability described in [3] Section 2.3.
    """
    roots = []
    for tree, part in enumerate(parts):
        a = fors_adrs(idx, tree)
        a.hash = indices[tree]
        leaf_pk = F(pk_s, a, part.leaf, p.n)
        roots.append(fold_path(leaf_pk, indices[tree], part.path, pk_s, fors_adrs(idx, tree), p))
    a = ADRS()
    a.type, a.tree = T_FORS_ROOTS, idx
    return T_L(pk_s, a, b"".join(roots), p.n)

# =========================================================================
# 9. FIA SIGNATURE CONTAINER + SLH SIGN/VERIFY CORE
# =========================================================================
@dataclass
class Signature:
    """Container for the complete SLH-DSA signature."""
    R: bytes
    fors: List[ForsPart]
    wots: List[bytes]
    ht_path: List[bytes]
    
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
        R = blob[off:off+n]
        off += n
        fors = []
        for _ in range(p.k):
            leaf = blob[off:off+n]
            off += n
            path = [blob[off+i*n:off+(i+1)*n] for i in range(p.a)]
            off += p.a*n
            fors.append(ForsPart(leaf, path))
        wots = [blob[off+i*n:off+(i+1)*n] for i in range(p.wots_len)]
        off += p.wots_len*n
        ht_path = [blob[off+i*n:off+(i+1)*n] for i in range(p.h)]
        return Signature(R, fors, wots, ht_path)

class SLH:
    """
    Toy SLH-DSA: keygen, sign (with fault hooks), verify.
    Implements the architecture described in Saarinen [3].
    """
    def __init__(self, p: Params, seed: Optional[bytes] = None):
        self.p = p
        rng = random.Random(int.from_bytes(seed, "big")) if seed else random.Random(0xC0FFEE)
        self.pk_seed = bytes(rng.randrange(256) for _ in range(p.n))
        self.sk_seed = bytes(rng.randrange(256) for _ in range(p.n))
        self.sk_prf  = bytes(rng.randrange(256) for _ in range(p.n))
        self.ht_leaves, self.ht_nodes = self._keygen()
        self.pk_root = self.ht_nodes[-1][0]
        
    def _keygen(self) -> Tuple[List[bytes], List[List[bytes]]]:
        """Generates the XMSS hypertree (WOTS public keys and Merkle tree)."""
        p = self.p
        leaves = []
        for kp in range(1 << p.h):
            a = ADRS()
            a.type, a.kp = T_WOTS_PRF, kp
            leaves.append(wots_pk_gen(self.pk_seed, self.sk_seed, a, p))
        nodes = [leaves]
        while len(nodes[-1]) > 1:
            lvl = nodes[-1]
            nxt = []
            for j in range(0, len(lvl), 2):
                a = ADRS()
                a.type, a.kp, a.chain = T_TREE, len(nodes)-1, j//2
                nxt.append(H(self.pk_seed, a, lvl[j]+lvl[j+1], p.n))
            nodes.append(nxt)
        return leaves, nodes
        
    @property
    def pk(self) -> bytes: 
        """The full public key (PK.seed || PK.root)."""
        return self.pk_seed + self.pk_root
        
    def ht_path_for(self, idx: int) -> List[bytes]:
        """Extracts the authentication path for a specific XMSS leaf index."""
        return [self.ht_nodes[h][(idx >> h) ^ 1] for h in range(self.p.h)]
        
    def sign(self, msg: bytes, inj: Injector = NO_FAULT, opt: Optional[bytes] = None, 
             shuffle: bool = False, rng: Optional[random.Random] = None) -> Signature:
        """
        Generates an SLH-DSA signature for a message.
        This is where fault injection hooks are placed throughout the algorithm.
        """
        p = self.p
        opt = opt if opt is not None else os.urandom(p.n)
        R = PRF_MSG(self.sk_prf, opt, msg, p.n)
        R = inj.bytes_fault("msg.R", R)
        digest = H_MSG(R, self.pk, msg, p.m)
        digest = inj.bytes_fault("msg.digest", digest)
        indices, idx = split_digest(digest, p)
        idx = inj.index_fault("ht.idx", idx, p.h)
        order = list(range(p.k))
        if shuffle and rng: 
            rng.shuffle(order)
        fors = fors_sign(indices, self.pk_seed, self.sk_seed, idx, p, inj, order)
        pk_fors = fors_pk_from_sig(fors, indices, self.pk_seed, idx, p)
        pk_fors = inj.bytes_fault("ht.pk_fors", pk_fors)
        a = ADRS()
        # tree=0 must match _keygen(): this toy has a single XMSS layer, so the
        # WOTS key pair is selected by kp only. Using tree=idx here made every
        # signature with idx != 0 fail verification.
        a.type, a.tree, a.kp = T_WOTS_PRF, 0, idx
        wots =wots_sign(pk_fors, self.pk_seed, self.sk_seed, a, p, inj)
        path = [inj.bytes_fault("ht.path", node, h=h) for h, node in enumerate(self.ht_path_for(idx))]
        return Signature(R, fors, wots, path)
        
    def verify(self, msg: bytes, sig: Signature) -> bool:
        """
        Verifies an SLH-DSA signature.
        Recomputes PK_FORS from the signature and checks if it chains to PK.root.
        """
        p = self.p
        if len(sig.to_bytes()) != p.sig_len: 
            return False
        digest = H_MSG(sig.R, self.pk, msg, p.m)
        indices, idx = split_digest(digest, p)
        pk_fors = fors_pk_from_sig(sig.fors, indices, self.pk_seed, idx, p)
        a = ADRS()
        a.type, a.tree, a.kp = T_WOTS_PK, 0, idx  # tree=0: must match _keygen()
        leaf = wots_pk_from_sig(sig.wots, pk_fors, self.pk_seed, a, p)
        root = fold_path(leaf, idx, sig.ht_path, self.pk_seed, ADRS(), p)
        return root == self.pk_root

# =========================================================================
# 10. FIA ATTACKER: HARVEST LEAKED LEAVES + FORGE
# =========================================================================
class Attacker:
    """
    Simulates an attacker harvesting leaked FORS leaves to forge signatures.
    Two leaked leaves in one FORS tree break few-timeness -> existential forgery [1].
    """
    def __init__(self, slh: SLH):
        self.s = slh
        self.p = slh.p
        self.known = defaultdict(dict)
        self.ht_anchor = {}
        self.messages = []
        
    def _tree_roots(self, sig: Signature, idx: int, indices: List[int]) -> List[bytes]:
        """Helper to compute the true roots of the FORS trees from a signature."""
        roots = []
        for t, part in enumerate(sig.fors):
            a = fors_adrs(idx, t)
            a.hash = indices[t]
            leaf_pk = F(self.s.pk_seed, a, part.leaf, self.p.n)
            roots.append(fold_path(leaf_pk, indices[t], part.path, self.s.pk_seed, fors_adrs(idx, t), self.p))
        return roots
        
    def harvest(self, msg: bytes, sig: Signature, trusted: bool = False) -> int:
        """
        Processes a signature to extract secret FORS leaves.
        trusted=True: honest sig (gives true roots). Else: match leaked leaf to a root.
        """
        p = self.p
        digest = H_MSG(sig.R, self.s.pk, msg, p.m)
        indices, idx = split_digest(digest, p)
        gained = 0
        if trusted:
            roots = self._tree_roots(sig, idx, indices)
            self.ht_anchor[idx] = sig
            self.messages.append(msg)
            for t, part in enumerate(sig.fors): 
                self.known[(idx, t)][indices[t]] = part
                gained += 1
            self._roots = getattr(self, "_roots", {})
            self._roots[idx] = roots
            return gained
        roots = getattr(self, "_roots", {}).get(idx)
        if roots is None: 
            return 0
        for t, part in enumerate(sig.fors):
            for cand in range(p.t):
                if cand in self.known[(idx, t)]: 
                    continue
                if fold_path(F(self.s.pk_seed, _fors_leaf_adrs(idx, t, cand),
                               part.leaf, p.n), cand, part.path,
                             self.s.pk_seed, fors_adrs(idx, t), p) == roots[t]:
                    self.known[(idx, t)][cand] = part
                    gained += 1
                    break
        return gained
        
    def forge(self, tries: int = 400000) -> Optional[Tuple[bytes, Signature]]:
        """
        Find M' != M whose digest only uses leaves we already own.
        This demonstrates the existential forgery capability [1].
        """
        p = self.p
        if not self.ht_anchor: 
            return None
        idx0, anchor = next(iter(self.ht_anchor.items()))
        known = [self.known.get((idx0, t), {}) for t in range(p.k)]
        if any(not kn for kn in known): 
            return None
        for c in range(tries):
            m2 = b"FORGED-" + c.to_bytes(4, "big")
            if m2 in self.messages: 
                continue
            digest = H_MSG(anchor.R, self.s.pk, m2, p.m)
            indices, idx = split_digest(digest, p)
            if idx != idx0 or any(indices[t] not in known[t] for t in range(p.k)): 
                continue
            parts = [known[t][indices[t]] for t in range(p.k)]
            return m2, Signature(anchor.R, parts, anchor.wots, anchor.ht_path)
        return None

def _fors_leaf_adrs(idx: int, tree: int, leaf: int) -> "ADRS": 
    """Helper to create ADRS for a specific FORS leaf."""
    a = fors_adrs(idx, tree)
    a.hash = leaf
    return a

# =========================================================================
# 11. FIA FUZZER + COUNTERMEASURE BENCHMARKS
# =========================================================================
CATEGORIES = ("rejected", "benign", "silent_valid", "silent_leaky")

@dataclass
class FuzzResult:
    """
    Collects statistics from the fuzzing campaign.
    Explicit type annotations on every field for Python 3.13 compatibility.
    """
    trials: int
    counts: Counter = field(default_factory=Counter)
    points: Counter = field(default_factory=Counter)
    models: Counter = field(default_factory=Counter)
    examples: List[dict] = field(default_factory=list)
    seconds: float = 0.0
    
    def as_dict(self) -> dict:
        """Serializes the results to a dictionary for JSON export."""
        return {"trials": self.trials, "counts": dict(self.counts), "fault_points": dict(self.points),
                "models": dict(self.models), "seconds": round(self.seconds, 3), "examples": self.examples[:10]}

def run_fuzzer(slh: SLH, msg: bytes, trials: int = 300, seed: int = 1, 
               rate: float = 0.02, model: str = "bitflip", target: Optional[Tuple[str, int]] = None) -> FuzzResult:
    """
    The main fuzzing loop. Injects faults, signs, verifies, and checks for leaks.
    Categorizes outcomes into rejected, benign, silent_valid, or silent_leaky.
    """
    p = slh.p
    golden = slh.sign(msg, opt=b"\x00"*p.n)
    attacker = Attacker(slh)
    attacker.harvest(msg, golden, trusted=True)
    res = FuzzResult(trials)
    t0 = time.perf_counter()
    for i in range(trials):
        inj = Injector(seed=seed+i, mode="targeted" if target else "random", rate=rate, target=target,
                       model=model if model != "random" else random.Random(seed+i).choice(FAULT_MODELS))
        sig = slh.sign(msg, inj, opt=b"\x00"*p.n)
        if not inj.events: 
            res.counts["no_fault"] += 1
            continue
        ok = slh.verify(msg, sig)
        same = sig.to_bytes() == golden.to_bytes()
        leaked = attacker.harvest(msg, sig) if ok else 0
        cat = "rejected" if not ok else ("benign" if same else ("silent_leaky" if leaked else "silent_valid"))
        res.counts[cat] += 1
        for ev in inj.events:
            res.points[ev.point] += 1
            res.models[ev.model] += 1
            if cat == "silent_leaky" and len(res.examples) < 10:
                res.examples.append({"trial": i, "point": ev.point, "model": ev.model, "meta": ev.meta})
    res.seconds = time.perf_counter() - t0
    return res

def verify_before_release(slh: SLH, msg: bytes, sig: Signature) -> bool:
    """
    Countermeasure 1: Post-signing verification.
    As noted in [3], this is INEFFECTIVE for FORS faults because the faulted 
    signature is self-consistent and will pass verification!
    """
    return slh.verify(msg, sig)

def redundant_sign(slh: SLH, msg: bytes, inj_factory, runs: int = 2, 
                   shuffle: bool = False, seed: int = 0) -> Tuple[Optional[Signature], bool]:
    """
    Countermeasure 2: Redundant signing [2].
    Sign the message multiple times and compare the results.
    Shuffling the execution order helps prevent common-mode faults.
    """
    p = slh.p
    opt = b"\x11"*p.n
    outs = []
    for r in range(runs):
        rng = random.Random(seed+r) if shuffle else None
        outs.append(slh.sign(msg, inj_factory(r), opt=opt, shuffle=shuffle, rng=rng))
    ref = outs[0].to_bytes()
    if any(o.to_bytes() != ref for o in outs[1:]): 
        return None, True
    return outs[0], False

def bench_defenses(slh: SLH, msg: bytes, trials: int = 120, seed: int = 7) -> dict:
    """Benchmarks the effectiveness and overhead of different countermeasures [2]."""
    p = slh.p
    stats = {k: {"detected": 0, "missed": 0, "time": 0.0} for k in ("none", "verify_after_sign", "redundant_x2", "redundant_x3_shuffled")}
    def mk(i: int, run: int = 0) -> Injector: 
        return Injector(seed=seed*1000+i*10+run, mode="targeted", target=("fors.index", i%p.k), model="index_shift")
    for i in range(trials):
        t = time.perf_counter()
        slh.sign(msg, mk(i))
        stats["none"]["time"] += time.perf_counter()-t
        stats["none"]["missed"] += 1
        
        t = time.perf_counter()
        sig = slh.sign(msg, mk(i))
        caught = not verify_before_release(slh, msg, sig)
        stats["verify_after_sign"]["time"] += time.perf_counter()-t
        stats["verify_after_sign"]["detected" if caught else "missed"] += 1
        
        t = time.perf_counter()
        _, caught = redundant_sign(slh, msg, lambda r, i=i: mk(i, r), runs=2)
        stats["redundant_x2"]["time"] += time.perf_counter()-t
        stats["redundant_x2"]["detected" if caught else "missed"] += 1
        
        t = time.perf_counter()
        _, caught = redundant_sign(slh, msg, lambda r, i=i: mk(i, r), runs=3, shuffle=True, seed=seed+i)
        stats["redundant_x3_shuffled"]["time"] += time.perf_counter()-t
        stats["redundant_x3_shuffled"]["detected" if caught else "missed"] += 1
        
    base = stats["none"]["time"] or 1e-9
    for k, v in stats.items():
        v["overhead"] = f"{v['time']/base:.2f}x"
        v["detection_rate"] = f"{100*v['detected']/max(1, trials):.1f}%"
        v["time"] = round(v["time"], 3)
    return stats

# =========================================================================
# 12. REPORTING, CLI, AND EXTENSIVE HELP DOCUMENTATION
# =========================================================================
def bar(label: str, value: int, total: int, width: int = 34) -> str:
    """Creates a simple ASCII progress bar for terminal output."""
    filled = int(width*value/total) if total else 0
    pct = 100*value/total if total else 0
    return f"  {label:<14} {'#'*filled}{'.'*(width-filled)} {value:>5} ({pct:5.1f}%)"

def print_fuzz(res: FuzzResult):
    """Prints a summary of the fuzzing campaign results."""
    fired = sum(res.counts[c] for c in CATEGORIES)
    print(f"\nFault campaign: {res.trials} trials, {fired} faults landed, {res.seconds:.2f}s")
    for c in CATEGORIES: 
        print(bar(c, res.counts[c], fired))
    if res.counts["no_fault"]: 
        print(f"  (no fault triggered in {res.counts['no_fault']} trials)")
    silent = res.counts["silent_valid"] + res.counts["silent_leaky"]
    print(f"\n  Faulted signatures that STILL VERIFY: {silent}/{fired} ({100*silent/max(1,fired):.1f}%)")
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

def demo_fia(p: Params, seed: int):
    """Runs a step-by-step demonstration of the FIA attack and forgery."""
    slh = SLH(p, seed=b"demo-seed")
    msg = b"firmware image v1.0 -- boot payload"
    print(f"Params: {p.describe()}")
    print(f"PK.root = {slh.pk_root.hex()[:32]}...")
    sig = slh.sign(msg)
    print(f"\n[1] Honest signature ({len(sig.to_bytes())}B) verifies: {slh.verify(msg, sig)}")
    tampered = bytearray(sig.to_bytes())
    tampered[-1] ^= 0x01
    print(f"    Tampered signature verifies: {slh.verify(msg, Signature.from_bytes(bytes(tampered), p))}   <- integrity works")
    print("\n[2] Glitch the FORS leaf-selection index during signing...")
    inj = Injector(seed=seed, mode="targeted", target=("fors.index", 0), model="index_shift")
    bad = slh.sign(msg, inj, opt=sig.R)
    for ev in inj.events: 
        print(f"    fault: {ev.point} {ev.model} {ev.meta} {ev.before} -> {ev.after}")
    print(f"    Faulted signature verifies: {slh.verify(msg, bad)}   <- THE PROBLEM")
    print("\n[3] Harvest secret FORS leaves from faulted signatures...")
    atk = Attacker(slh)
    honest = slh.sign(msg, opt=b"\x00"*p.n)
    atk.harvest(msg, honest, trusted=True)
    idx = split_digest(H_MSG(honest.R, slh.pk, msg, p.m), p)[1]
    print(f"    from honest sig: {[len(atk.known[(idx, t)]) for t in range(p.k)]} leaves/tree")
    for t in range(p.k):
        for s in range(40):
            inj = Injector(seed=1000*t+s, mode="targeted", target=("fors.index", t), model="index_shift")
            fs = slh.sign(msg, inj, opt=b"\x00"*p.n)
            if slh.verify(msg, fs): 
                atk.harvest(msg, fs)
        print(f"    tree {t}: {sorted(atk.known[(idx, t)])}")
    print("\n[4] Search a different message that only uses leaves we own...")
    forged = atk.forge()
    if forged:
        m2, fsig = forged
        print(f"    FORGED message: {m2!r}")
        print(f"    Forgery verifies under the victim's real public key: {slh.verify(m2, fsig)}")
        print("    No secret key was ever recovered -- FORS few-timeness was broken.")
    else: 
        print("    No forgery found in the search budget.")
    print("\n[5] Countermeasures")
    print_defenses(bench_defenses(slh, msg, trials=40, seed=seed))

SCA_KEY_SEED = 2026   # makes the "random" fixed keys the same on every run

def _random_key_in_band(rng: random.Random, lo: int, hi: int, key_len: int = 32) -> bytes:
    """Draw random keys from rng until one has between lo and hi one-bits."""
    while True:
        k = bytes(rng.randrange(256) for _ in range(key_len))
        if lo <= sum(hamming_weight(b) for b in k) <= hi:
            return k

def default_sca_keys(seed: int = SCA_KEY_SEED) -> List[Tuple[str, bytes]]:
    """
    The fixed keys the SCA campaign tests by default. A random key has ~128
    one-bits (std ~8), and the one-bit count is what Hamming-weight models leak,
    so the set covers:
      - patterns that are 'average' overall (0xAA..) or per word (0x0123..ef),
      - extreme patterns far from 128 one-bits (0x00.., 0x01..),
      - realistic random keys with an average, low and high one-bit count.
    The random keys are drawn from a seeded RNG so every run tests the same keys.
    """
    rng = random.Random(seed)
    return [
        ("0xAA x32", bytes([0xAA] * 32)),
        ("0x0123..ef pattern", bytes.fromhex("0123456789abcdef" * 4)),
        ("0x00 x32", bytes(32)),
        ("0x01 x32", bytes([0x01] * 32)),
        ("random, average", _random_key_in_band(rng, 126, 130)),
        ("random, low", _random_key_in_band(rng, 114, 118)),
        ("random, high", _random_key_in_band(rng, 138, 142)),
    ]

def run_sca_for_key(fixed_key: bytes, num_traces: int, noise_std: float,
                    hw_weight: float) -> dict:
    """Fixed-vs-random TVLA for ONE fixed key across every leakage model."""
    modes = [
        ("CPU_WordByWord", simulate_cpu_leakage),
        ("SLotH_Unmasked", lambda k: simulate_sloth_unmasked_leakage(k, hw_weight)),
        ("SLotH_Masked_TI", lambda k: simulate_sloth_masked_leakage(k, hw_weight)),
    ]
    out = {}
    for name, model in modes:
        fixed = generate_power_traces(model, fixed_key, num_traces, noise_std, len(fixed_key))
        rand = generate_power_traces(model, None, num_traces, noise_std, len(fixed_key))
        t_vals = run_tvla(fixed, rand)
        out[name] = {
            "max_t_value": float(max(t_vals)),
            "leakage_detected": bool(max(t_vals) > 4.5),
            "leakage_points": len(t_vals)
        }
    return out

def run_sca_campaign(num_traces: int = 1000, noise_std: float = 2.0,
                     keys: Optional[List[Tuple[str, bytes]]] = None,
                     hw_weight: float = SLOTH_HW_WEIGHT) -> dict:
    """
    Runs the fixed-vs-random TVLA campaign for every fixed key in `keys`
    (default: default_sca_keys()) and every leakage model.
    Fixed set: the same SK.seed in every trace. Random set: a fresh SK.seed per
    trace. Results are reported per key, because a single fixed key can hide
    leakage (e.g. 0xAA.. has exactly the average one-bit count).
    """
    keys = keys if keys is not None else default_sca_keys()
    print(f"[*] Starting SCA Campaign: {len(keys)} fixed keys x 3 modes, "
          f"{num_traces} traces per set...")
    start_time = time.time()

    results = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "traces_per_mode": num_traces,
        "noise_std_dev": noise_std,
        "sloth_hw_weight": hw_weight,
        "keys": []
    }
    for name, key in keys:
        print(f"[*] Testing fixed key: {name}...")
        results["keys"].append({
            "name": name,
            "key_hex": key.hex(),
            "one_bits": sum(hamming_weight(b) for b in key),
            "modes": run_sca_for_key(key, num_traces, noise_std, hw_weight),
        })

    elapsed = time.time() - start_time
    results["execution_time_seconds"] = round(elapsed, 2)
    return results

def print_sca(results: dict):
    """Prints one row per fixed key and one column per leakage model."""
    modes = list(results["keys"][0]["modes"]) if results["keys"] else []
    width = 22 + 7 + 18 * len(modes)
    print("\n" + "=" * width)
    print(f" SCA CAMPAIGN SUMMARY (fixed-vs-random TVLA, {results['traces_per_mode']} traces per set)")
    print(" Max |t| per mode; * = leakage detected (|t| > 4.5). Random keys average 128 one-bits.")
    print("=" * width)
    print(f"{'Fixed key':<22}{'1-bits':>7}" + "".join(f"{m:>18}" for m in modes))
    print("-" * width)
    for entry in results["keys"]:
        cells = ""
        for m in modes:
            d = entry["modes"][m]
            cells += f"{d['max_t_value']:>17.2f}{'*' if d['leakage_detected'] else ' '}"
        print(f"{entry['name']:<22}{entry['one_bits']:>7}{cells}")

def main():
    """CLI entry point."""
    # Extensive help documentation for the --help flag
    help_description = """
SLH-DSA ULTIMATE SECURITY SUITE
===============================
This script combines the Side-Channel Analysis (SCA) TVLA simulator and the 
Fault Injection Attack (FIA) fuzzer/forgery engine into a single unified tool.

It is a LOGICAL fault simulator for a toy FIPS-205 (SLH-DSA) stack. We do NOT
simulate transistor-level voltage; we simulate the algorithmic consequence of 
a physical glitch by injecting faults at named hook points.

COMMANDS:
  sca       Run the Side-Channel Analysis (SCA) TVLA simulation.
  fia       Run the Fault Injection Attack (FIA) engine (subcommands: demo, fuzz, defense).
  all       Run both SCA and FIA modules and export all data to JSON.

EXAMPLES:
  python3 slh_dsa_ultimate_suite.py sca --traces 1000
  python3 slh_dsa_ultimate_suite.py fia demo
  python3 slh_dsa_ultimate_suite.py fia fuzz --trials 500 --model random --rate 0.05
  python3 slh_dsa_ultimate_suite.py all --json final_report_data.json

All JSON outputs are automatically saved to the 'Results/' directory in the 
current working folder.
"""
    
    help_epilog = """
REFERENCES:
[1] L. Castelnovi, A. Martinelli, and T. Prest, "Grafting trees: A fault attack 
    against the SPHINCS framework," PQCrypto 2018.
[2] A. Genêt, "On protecting SPHINCS+ against fault attacks," TCHES, 2023.
[3] M.-J. O. Saarinen, "Accelerating SLH-DSA by two orders of magnitude with 
    a single hash unit," Cryptology ePrint Archive, Paper 2024/367, 2024.
"""

    parser = argparse.ArgumentParser(
        description=help_description,
        epilog=help_epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Available simulation modules")
    
    # SCA Subparser
    sca_parser = subparsers.add_parser("sca", help="Run Side-Channel Analysis (SCA) TVLA simulation")
    sca_parser.add_argument("--traces", type=int, default=1000, help="Number of power traces to simulate per mode (default: 1000)")
    sca_parser.add_argument("--noise", type=float, default=2.0, help="Standard deviation of Gaussian noise (default: 2.0)")
    sca_parser.add_argument("--fixed-key", action="append", default=None, metavar="HEX",
                            help="Fixed SK.seed to test, as hex. Repeat to test several keys. "
                                 "Default: a built-in set of 7 keys (patterns + seeded random keys)")
    sca_parser.add_argument("--key-seed", type=int, default=SCA_KEY_SEED,
                            help=f"Seed for the built-in random fixed keys (default: {SCA_KEY_SEED})")
    sca_parser.add_argument("--hw-weight", type=float, default=SLOTH_HW_WEIGHT,
                            help=f"SLotH residual leakage of the new register value; 0 = ideal (default: {SLOTH_HW_WEIGHT})")
    
    # FIA Subparser
    fia_parser = subparsers.add_parser("fia", help="Run Fault Injection Attack (FIA) engine")
    fia_subparsers = fia_parser.add_subparsers(dest="fia_command", help="FIA subcommands")
    
    fia_demo = fia_subparsers.add_parser("demo", help="Run step-by-step FIA forgery demonstration")
    fia_demo.add_argument("--seed", type=int, default=1, help="Random seed for reproducibility")
    
    fia_fuzz = fia_subparsers.add_parser("fuzz", help="Run statistical FIA fuzzing campaign")
    fia_fuzz.add_argument("-n", "--trials", type=int, default=300, help="Number of fuzzing trials")
    fia_fuzz.add_argument("--seed", type=int, default=1, help="Random seed")
    fia_fuzz.add_argument("--rate", type=float, default=0.02, help="Fault injection probability")
    fia_fuzz.add_argument("--model", default="bitflip", choices=list(FAULT_MODELS)+["random"], help="Fault model")
    fia_fuzz.add_argument("--target", default=None, help="Target specific point (e.g., fors.index:0)")
    
    fia_defense = fia_subparsers.add_parser("defense", help="Run FIA countermeasure benchmarks")
    fia_defense.add_argument("-n", "--trials", type=int, default=120, help="Number of defense trials")
    fia_defense.add_argument("--seed", type=int, default=7, help="Random seed")
    
    # All Subparser
    all_parser = subparsers.add_parser("all", help="Run all modules and export to JSON")
    all_parser.add_argument("--json", default=None, help="Filename for the combined JSON export")
    all_parser.add_argument("--traces", type=int, default=1000, help="SCA traces")
    all_parser.add_argument("-n", "--trials", type=int, default=300, help="FIA trials")
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
        
    p = Params() # Using default toy parameters
    msg = b"firmware image v1.0 -- boot payload"
    out = {}
    
    if args.command == "sca":
        if args.fixed_key:
            keys = [(f"user key {i+1}", bytes.fromhex(h)) for i, h in enumerate(args.fixed_key)]
        else:
            keys = default_sca_keys(args.key_seed)
        sca_results = run_sca_campaign(args.traces, args.noise, keys, args.hw_weight)
        print_sca(sca_results)
        filepath = save_json_to_results(sca_results, "sca_results")
        print(f"\n[+] SCA Results saved to: {filepath}")
        out["sca"] = sca_results
        
    elif args.command == "fia":
        if args.fia_command == "demo":
            demo_fia(p, args.seed)
        elif args.fia_command == "fuzz":
            slh = SLH(p, seed=b"fuzzer-seed")
            tgt = tuple(args.target.split(":")) if args.target else None
            if tgt: tgt = (tgt[0], int(tgt[1]))
            res = run_fuzzer(slh, msg, args.trials, args.seed, args.rate, args.model, tgt)
            print_fuzz(res)
            filepath = save_json_to_results(res.as_dict(), "fia_fuzz_results")
            print(f"\n[+] Fuzz Results saved to: {filepath}")
            out["fuzz"] = res.as_dict()
        elif args.fia_command == "defense":
            slh = SLH(p, seed=b"fuzzer-seed")
            stats = bench_defenses(slh, msg, args.trials, args.seed)
            print_defenses(stats)
            filepath = save_json_to_results(stats, "fia_defense_results")
            print(f"\n[+] Defense Results saved to: {filepath}")
            out["defense"] = stats
        else:
            fia_parser.print_help()
            
    elif args.command == "all":
        print("--- RUNNING SCA MODULE ---")
        sca_results = run_sca_campaign(args.traces)
        print_sca(sca_results)
        out["sca"] = sca_results
        
        print("\n--- RUNNING FIA MODULE ---")
        slh = SLH(p, seed=b"fuzzer-seed")
        res = run_fuzzer(slh, msg, args.trials)
        print_fuzz(res)
        out["fuzz"] = res.as_dict()
        
        if args.json:
            filepath = save_json_to_results(out, args.json.replace(".json", ""))
            print(f"\n[+] Combined Results saved to: {filepath}")
        else:
            filepath = save_json_to_results(out, "all_results")
            print(f"\n[+] Combined Results saved to: {filepath}")

if __name__ == "__main__":
    main()
