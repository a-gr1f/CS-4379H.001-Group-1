#!/usr/bin/env python3
"""
slh_fault_fuzzer.py -- fault-injection fuzzer for a toy FIPS-205 (SLH-DSA) stack.

Structure follows the paper: SIG = R || SIG_FORS || SIG_HT, and the signer
derives PK_FORS via fors_pk_from_sig() just like the verifier. That is why
faulted FORS signatures still verify (Section 2.3) yet leak secret material.

Toy parameters keep the attack semantics real but the runtime small.
Stdlib only. Python 3.9+.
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

# --------------------------------------------------------------------------
# Parameters
# --------------------------------------------------------------------------

# ADRS types (domain separation)
T_WOTS_PRF, T_WOTS_HASH, T_WOTS_PK = 1, 2, 3
T_TREE, T_FORS_PRF, T_FORS_ROOTS = 4, 5, 6


@dataclass(frozen=True)
class Params:
    n: int = 16          # hash/security length in bytes
    w: int = 16          # Winternitz parameter
    h: int = 2           # hypertree height (d=1 in this toy)
    a: int = 4           # FORS tree height -> t = 2^a leaves
    k: int = 4           # number of FORS trees

    @property
    def lg_w(self) -> int:
        return self.w.bit_length() - 1

    @property
    def t(self) -> int:
        return 1 << self.a

    @property
    def len1(self) -> int:
        return (8 * self.n) // self.lg_w

    @property
    def len2(self) -> int:
        return int(math.log2(self.len1 * (self.w - 1)) // self.lg_w) + 1

    @property
    def wots_len(self) -> int:
        return self.len1 + self.len2

    @property
    def m(self) -> int:
        return (self.k * self.a + self.h + 7) // 8

    @property
    def sig_len(self) -> int:
        return self.n + self.k * (self.n + self.a * self.n) + (self.wots_len + self.h) * self.n

    def describe(self) -> str:
        return (f"n={self.n} w={self.w} h={self.h} a={self.a} k={self.k} "
                f"| FORS {self.k}x{self.t} leaves | WOTS len={self.wots_len} "
                f"| |SIG|={self.sig_len}B")


PRESETS = {
    "toy": Params(),
    "micro": Params(n=8, w=16, h=2, a=3, k=3),
}


# --------------------------------------------------------------------------
# Hash instantiations (Fig. 1 of the paper, SHAKE variants)
# --------------------------------------------------------------------------

def _shake(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def PRF(pk_seed: bytes, sk_seed: bytes, adrs: "ADRS", n: int) -> bytes:
    return _shake(pk_seed + adrs.pack() + sk_seed, n)          # master secret used here


def PRF_MSG(sk_prf: bytes, opt: bytes, msg: bytes, n: int) -> bytes:
    return _shake(sk_prf + opt + msg, n)


def F(pk_seed: bytes, adrs: "ADRS", m1: bytes, n: int) -> bytes:
    return _shake(pk_seed + adrs.pack() + m1, n)


def H(pk_seed: bytes, adrs: "ADRS", m2: bytes, n: int) -> bytes:
    return _shake(pk_seed + adrs.pack() + m2, n)


def T_L(pk_seed: bytes, adrs: "ADRS", ml: bytes, n: int) -> bytes:
    return _shake(pk_seed + adrs.pack() + ml, n)


def H_MSG(R: bytes, pk: bytes, msg: bytes, m: int) -> bytes:
    return _shake(R + pk + msg, m)


@dataclass
class ADRS:
    """32-byte domain-separation address (toy field layout, same role as FIPS 205)."""
    layer: int = 0
    tree: int = 0
    type: int = 0
    kp: int = 0
    chain: int = 0
    hash: int = 0

    def copy(self) -> "ADRS":
        return ADRS(self.layer, self.tree, self.type, self.kp, self.chain, self.hash)

    def pack(self) -> bytes:
        return (self.layer.to_bytes(4, "big") + self.tree.to_bytes(8, "big")
                + self.type.to_bytes(4, "big") + self.kp.to_bytes(4, "big")
                + self.chain.to_bytes(4, "big") + self.hash.to_bytes(4, "big")
                + b"\x00" * 4)


def bits_to_digits(data: bytes, count: int, lg_w: int) -> List[int]:
    """MSB-first base-w digits from a byte string."""
    out, acc, nbits = [], 0, 0
    need = count * lg_w
    for byte in data:
        acc = (acc << 8) | byte
        nbits += 8
        while nbits >= lg_w and len(out) < count:
            nbits -= lg_w
            out.append((acc >> nbits) & ((1 << lg_w) - 1))
    while len(out) < count:
        out.append(0)
    assert len(out) * lg_w <= len(data) * 8 or need <= len(data) * 8
    return out


def split_digest(digest: bytes, p: Params) -> Tuple[List[int], int]:
    """digest -> (k FORS indices of a bits, hypertree leaf index of h bits)."""
    total = p.k * p.a + p.h
    acc = int.from_bytes(digest, "big") >> (len(digest) * 8 - total)
    idx = acc & ((1 << p.h) - 1)
    acc >>= p.h
    indices = [(acc >> (p.a * (p.k - 1 - i))) & ((1 << p.a) - 1) for i in range(p.k)]
    return indices, idx


# --------------------------------------------------------------------------
# Fault injection engine
# --------------------------------------------------------------------------

FAULT_MODELS = ("bitflip", "zero_word", "random_word", "skip_iter", "index_shift")


def inject_fault(data: bytes, model: str, rng: random.Random) -> bytes:
    """Apply a glitch model to a byte string (voltage/clock glitch approximation)."""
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
    return data  # skip_iter / index_shift handled by their own hooks


@dataclass
class FaultEvent:
    point: str
    model: str
    meta: dict
    before: str
    after: str


class Injector:
    """
    Modes:
      none      -- clean run
      random    -- every hook fires with probability `rate`
      targeted  -- one-shot fault at (point, occurrence #)
    """

    def __init__(self, seed: int = 0, mode: str = "none", rate: float = 0.0,
                 target: Optional[Tuple[str, int]] = None, model: str = "bitflip"):
        self.rng = random.Random(seed)
        self.mode = mode
        self.rate = rate
        self.target = target
        self.model = model
        self.counts: Counter = Counter()
        self.events: List[FaultEvent] = []
        self.fired = False

    def _fires(self, point: str) -> bool:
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

    def _log(self, point: str, model: str, meta: dict, before, after):
        self.events.append(FaultEvent(point, model, meta, str(before)[:24], str(after)[:24]))

    def bytes_fault(self, point: str, data: bytes, **meta) -> bytes:
        if not self._fires(point):
            return data
        model = self.model if self.model in ("bitflip", "zero_word", "random_word") else "bitflip"
        out = inject_fault(data, model, self.rng)
        self._log(point, model, meta, data.hex(), out.hex())
        return out

    def index_fault(self, point: str, value: int, nbits: int, **meta) -> int:
        if not self._fires(point):
            return value
        span = 1 << nbits
        delta = self.rng.randrange(1, span)
        out = (value + delta) % span
        self._log(point, "index_shift", meta, value, out)
        return out

    def skip_fault(self, point: str, **meta) -> bool:
        if not self._fires(point):
            return False
        self._log(point, "skip_iter", meta, "F()", "skipped")
        return True


NO_FAULT = Injector(mode="none")


# --------------------------------------------------------------------------
# WOTS+ (Winternitz one-time signature with checksum)
# --------------------------------------------------------------------------

def wots_checksum(digits: List[int], p: Params) -> List[int]:
    csum = sum(p.w - 1 - d for d in digits)
    shift = (8 - ((p.len2 * p.lg_w) % 8)) % 8
    blob = (csum << shift).to_bytes((p.len2 * p.lg_w + 7) // 8, "big")
    return bits_to_digits(blob, p.len2, p.lg_w)


def message_digits(msg: bytes, p: Params) -> List[int]:
    d = bits_to_digits(msg, p.len1, p.lg_w)
    return d + wots_checksum(d, p)


def wots_chain(x: bytes, start: int, steps: int, pk_seed: bytes, adrs: ADRS,
               p: Params, inj: Injector = NO_FAULT, tag: str = "") -> bytes:
    """X_j = F(PK.seed, ADRS(j), X_{j-1}). Dominates ~80-90% of all hashing."""
    for i in range(start, start + steps):
        if inj.skip_fault("wots.skip", chain=tag, i=i):
            continue                                    # glitch eats one F call
        a = adrs.copy()
        a.type, a.hash = T_WOTS_HASH, i
        x = F(pk_seed, a, x, p.n)
        x = inj.bytes_fault("wots.chain", x, chain=tag, i=i)
    return x


def wots_pk_gen(pk_seed: bytes, sk_seed: bytes, adrs: ADRS, p: Params) -> bytes:
    ends = []
    for i in range(p.wots_len):
        a = adrs.copy()
        a.type, a.chain, a.hash = T_WOTS_PRF, i, 0
        sk = PRF(pk_seed, sk_seed, a, p.n)
        ends.append(wots_chain(sk, 0, p.w - 1, pk_seed, adrs, p, tag=f"kg{i}"))
    a = adrs.copy()
    a.type = T_WOTS_PK
    return T_L(pk_seed, a, b"".join(ends), p.n)


def wots_sign(msg: bytes, pk_seed: bytes, sk_seed: bytes, adrs: ADRS,
              p: Params, inj: Injector = NO_FAULT) -> List[bytes]:
    digits = message_digits(msg, p)
    sig = []
    for i, d in enumerate(digits):
        d = inj.index_fault("wots.digit", d, p.lg_w, chain=i)   # sign at wrong depth
        a = adrs.copy()
        a.type, a.chain, a.hash = T_WOTS_PRF, i, 0
        sk = PRF(pk_seed, sk_seed, a, p.n)
        sk = inj.bytes_fault("wots.secret", sk, chain=i)
        sig.append(wots_chain(sk, 0, d, pk_seed, adrs, p, inj, tag=f"s{i}"))
    return sig


def wots_pk_from_sig(sig: List[bytes], msg: bytes, pk_seed: bytes, adrs: ADRS,
                     p: Params) -> bytes:
    digits = message_digits(msg, p)
    ends = []
    for i, (s, d) in enumerate(zip(sig, digits)):
        ends.append(wots_chain(s, d, p.w - 1 - d, pk_seed, adrs, p, tag=f"v{i}"))
    a = adrs.copy()
    a.type = T_WOTS_PK
    return T_L(pk_seed, a, b"".join(ends), p.n)


# --------------------------------------------------------------------------
# Merkle tree helpers
# --------------------------------------------------------------------------

def merkle_root_and_path(leaves: List[bytes], leaf_idx: int, pk_seed: bytes,
                         base_adrs: ADRS, p: Params) -> Tuple[bytes, List[bytes]]:
    """Build the full tree, return (root, auth path for leaf_idx)."""
    level = leaves
    path: List[bytes] = []
    idx = leaf_idx
    height = 0
    while len(level) > 1:
        path.append(level[idx ^ 1])
        nxt = []
        for j in range(0, len(level), 2):
            a = base_adrs.copy()
            a.type, a.kp, a.chain = T_TREE, height, j // 2
            nxt.append(H(pk_seed, a, level[j] + level[j + 1], p.n))
        level = nxt
        idx >>= 1
        height += 1
    return level[0], path


def fold_path(leaf_pk: bytes, leaf_idx: int, path: List[bytes], pk_seed: bytes,
              base_adrs: ADRS, p: Params) -> bytes:
    """Recompute a root from a leaf + auth path (verifier side)."""
    node, idx = leaf_pk, leaf_idx
    for height, sib in enumerate(path):
        a = base_adrs.copy()
        a.type, a.kp, a.chain = T_TREE, height, idx >> 1
        node = H(pk_seed, a, (sib + node) if idx & 1 else (node + sib), p.n)
        idx >>= 1
    return node


# --------------------------------------------------------------------------
# FORS (few-time signature over the message digest)
# --------------------------------------------------------------------------

def fors_adrs(idx: int, tree: int) -> ADRS:
    a = ADRS()
    a.type, a.tree, a.kp = T_FORS_PRF, idx, tree
    return a


def fors_leaves(pk_seed: bytes, sk_seed: bytes, idx: int, tree: int,
                p: Params) -> Tuple[List[bytes], List[bytes]]:
    """All t secret leaves and their public images for one FORS tree."""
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
    leaf: bytes                 # secret leaf value (this is what leaks)
    path: List[bytes]


def fors_sign(indices: List[int], pk_seed: bytes, sk_seed: bytes, idx: int,
              p: Params, inj: Injector = NO_FAULT,
              order: Optional[List[int]] = None) -> List[ForsPart]:
    out: Dict[int, ForsPart] = {}
    for tree in (order if order is not None else range(p.k)):
        # Fault here corrupts leaf selection AND the path -> self-consistent leak.
        sel = inj.index_fault("fors.index", indices[tree], p.a, tree=tree)
        sks, pks = fors_leaves(pk_seed, sk_seed, idx, tree, p)
        leaf = inj.bytes_fault("fors.leaf", sks[sel], tree=tree, index=sel)
        base = fors_adrs(idx, tree)
        _, path = merkle_root_and_path(pks, sel, pk_seed, base, p)
        path = [inj.bytes_fault("fors.path", node, tree=tree, h=h)
                for h, node in enumerate(path)]
        out[tree] = ForsPart(leaf, path)
    return [out[t] for t in range(p.k)]


def fors_pk_from_sig(parts: List[ForsPart], indices: List[int], pk_seed: bytes,
                     idx: int, p: Params) -> bytes:
    roots = []
    for tree, part in enumerate(parts):
        a = fors_adrs(idx, tree)
        a.hash = indices[tree]
        leaf_pk = F(pk_seed, a, part.leaf, p.n)          # binds secret to declared index
        roots.append(fold_path(leaf_pk, indices[tree], part.path, pk_seed,
                               fors_adrs(idx, tree), p))
    a = ADRS()
    a.type, a.tree = T_FORS_ROOTS, idx
    return T_L(pk_seed, a, b"".join(roots), p.n)


# --------------------------------------------------------------------------
# Signature container
# --------------------------------------------------------------------------

@dataclass
class Signature:
    R: bytes
    fors: List[ForsPart]
    wots: List[bytes]
    ht_path: List[bytes]

    def to_bytes(self) -> bytes:
        blob = self.R
        for part in self.fors:
            blob += part.leaf + b"".join(part.path)
        return blob + b"".join(self.wots) + b"".join(self.ht_path)

    @staticmethod
    def from_bytes(blob: bytes, p: Params) -> "Signature":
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


# --------------------------------------------------------------------------
# SLH-DSA (single-layer hypertree)
# --------------------------------------------------------------------------

class SLH:
    def __init__(self, p: Params, seed: Optional[bytes] = None):
        self.p = p
        rng = random.Random(int.from_bytes(seed, "big")) if seed else random.Random(0xC0FFEE)
        self.pk_seed = bytes(rng.randrange(256) for _ in range(p.n))
        self.sk_seed = bytes(rng.randrange(256) for _ in range(p.n))   # master secret
        self.sk_prf = bytes(rng.randrange(256) for _ in range(p.n))
        self.ht_leaves, self.ht_nodes = self._keygen()
        self.pk_root = self.ht_nodes[-1][0]

    # -- keygen ---------------------------------------------------------
    def _keygen(self) -> Tuple[List[bytes], List[List[bytes]]]:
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
                a.type, a.kp, a.chain = T_TREE, len(nodes) - 1, j // 2
                nxt.append(H(self.pk_seed, a, lvl[j] + lvl[j + 1], p.n))
            nodes.append(nxt)
        return leaves, nodes

    @property
    def pk(self) -> bytes:
        return self.pk_seed + self.pk_root

    def ht_path_for(self, idx: int) -> List[bytes]:
        return [lvl[idx ^ 1] for lvl in self.ht_nodes[:-1]
                for idx in [idx >> self.ht_nodes.index(lvl)]] if False else \
               [self.ht_nodes[h][(idx >> h) ^ 1] for h in range(self.p.h)]

    # -- sign -----------------------------------------------------------
    def sign(self, msg: bytes, inj: Injector = NO_FAULT,
             opt: Optional[bytes] = None, shuffle: bool = False,
             rng: Optional[random.Random] = None) -> Signature:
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
            rng.shuffle(order)                          # cheap control-flow randomization

        fors = fors_sign(indices, self.pk_seed, self.sk_seed, idx, p, inj, order)

        # Signer mirrors the verifier: any FORS fault is baked into PK_FORS.
        pk_fors = fors_pk_from_sig(fors, indices, self.pk_seed, idx, p)
        pk_fors = inj.bytes_fault("ht.pk_fors", pk_fors)

        a = ADRS()
        a.type, a.tree, a.kp = T_WOTS_PRF, idx, idx
        wots = wots_sign(pk_fors, self.pk_seed, self.sk_seed, a, p, inj)
        path = [inj.bytes_fault("ht.path", node, h=h)
                for h, node in enumerate(self.ht_path_for(idx))]
        return Signature(R, fors, wots, path)

    # -- verify ---------------------------------------------------------
    def verify(self, msg: bytes, sig: Signature) -> bool:
        p = self.p
        if len(sig.to_bytes()) != p.sig_len:
            return False
        digest = H_MSG(sig.R, self.pk, msg, p.m)
        indices, idx = split_digest(digest, p)
        pk_fors = fors_pk_from_sig(sig.fors, indices, self.pk_seed, idx, p)
        a = ADRS()
        a.type, a.tree, a.kp = T_WOTS_PK, idx, idx
        leaf = wots_pk_from_sig(sig.wots, pk_fors, self.pk_seed, a, p)
        root = fold_path(leaf, idx, sig.ht_path, self.pk_seed, ADRS(), p)
        return root == self.pk_root


# --------------------------------------------------------------------------
# Attacker: harvest secret material from signatures, then forge
# --------------------------------------------------------------------------

class Attacker:
    """
    FORS is few-time: two revealed leaves in one tree break it.
    A faulted FORS signature hands over an extra (leaf, path) pair for free.
    """

    def __init__(self, slh: SLH):
        self.s = slh
        self.p = slh.p
        # (idx, tree) -> {leaf_index: (leaf, path)}
        self.known: Dict[Tuple[int, int], Dict[int, ForsPart]] = defaultdict(dict)
        self.ht_anchor: Dict[int, Signature] = {}   # idx -> a signature authenticating true PK_FORS
        self.messages: List[bytes] = []

    def _tree_roots(self, sig: Signature, idx: int, indices: List[int]) -> List[bytes]:
        roots = []
        for t, part in enumerate(sig.fors):
            a = fors_adrs(idx, t)
            a.hash = indices[t]
            leaf_pk = F(self.s.pk_seed, a, part.leaf, self.p.n)
            roots.append(fold_path(leaf_pk, indices[t], part.path,
                                   self.s.pk_seed, fors_adrs(idx, t), self.p))
        return roots

    def harvest(self, msg: bytes, sig: Signature, trusted: bool = False) -> int:
        """Recover which leaf index each revealed path actually belongs to."""
        p = self.p
        digest = H_MSG(sig.R, self.s.pk, msg, p.m)
        indices, idx = split_digest(digest, p)
        gained = 0

        if trusted:
            # An honest signature reveals the true root of every FORS tree.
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
                # Path ordering encodes the index; brute force it against the true root.
                if fold_path(F(self.s.pk_seed, _fors_leaf_adrs(idx, t, cand),
                               part.leaf, p.n), cand, part.path,
                             self.s.pk_seed, fors_adrs(idx, t), p) == roots[t]:
                    self.known[(idx, t)][cand] = part
                    gained += 1
                    break
        return gained

    def forge(self, tries: int = 400_000) -> Optional[Tuple[bytes, Signature]]:
        """Search M' != M whose digest only selects leaves we already own."""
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
            forged = Signature(anchor.R, parts, anchor.wots, anchor.ht_path)
            return m2, forged
        return None


def _fors_leaf_adrs(idx: int, tree: int, leaf: int) -> ADRS:
    a = fors_adrs(idx, tree)
    a.hash = leaf
    return a


# --------------------------------------------------------------------------
# Fuzzer
# --------------------------------------------------------------------------

CATEGORIES = ("rejected", "benign", "silent_valid", "silent_leaky")


@dataclass
class FuzzResult:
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
    """Inject faults mid-signing, then ask: did it verify, and did it leak?"""
    p = slh.p
    golden = slh.sign(msg, opt=b"\x00" * p.n)
    attacker = Attacker(slh)
    attacker.harvest(msg, golden, trusted=True)
    baseline_leaves = {t: set(attacker.known[(split_digest(H_MSG(golden.R, slh.pk, msg, p.m), p)[1], t)])
                       for t in range(p.k)}

    res = FuzzResult(trials)
    t0 = time.perf_counter()
    for i in range(trials):
        inj = Injector(seed=seed + i,
                       mode="targeted" if target else "random",
                       rate=rate, target=target,
                       model=model if model != "random" else
                             random.Random(seed + i).choice(FAULT_MODELS))
        sig = slh.sign(msg, inj, opt=b"\x00" * p.n)
        if not inj.events:
            res.counts["no_fault"] += 1
            continue

        ok = slh.verify(msg, sig)
        same = sig.to_bytes() == golden.to_bytes()
        leaked = attacker.harvest(msg, sig) if ok else 0

        if not ok:
            cat = "rejected"
        elif same:
            cat = "benign"
        elif leaked:
            cat = "silent_leaky"
        else:
            cat = "silent_valid"

        res.counts[cat] += 1
        for ev in inj.events:
            res.points[ev.point] += 1
            res.models[ev.model] += 1
            if cat == "silent_leaky" and len(res.examples) < 10:
                res.examples.append({"trial": i, "point": ev.point,
                                     "model": ev.model, "meta": ev.meta})
    res.seconds = time.perf_counter() - t0
    return res


# --------------------------------------------------------------------------
# Countermeasures (paper Section 6.5)
# --------------------------------------------------------------------------

def verify_before_release(slh: SLH, msg: bytes, sig: Signature) -> bool:
    """Post-signing verification. Known to be ineffective for FORS faults."""
    return slh.verify(msg, sig)


def redundant_sign(slh: SLH, msg: bytes, inj_factory, runs: int = 2,
                   shuffle: bool = False, seed: int = 0) -> Tuple[Optional[Signature], bool]:
    """
    Sign N times deterministically and cross-check. Randomized execution order
    makes a common-mode targeted fault unlikely to reproduce identically.
    Returns (signature, detected).
    """
    p = slh.p
    opt = b"\x11" * p.n
    outs = []
    for r in range(runs):
        rng = random.Random(seed + r) if shuffle else None
        outs.append(slh.sign(msg, inj_factory(r), opt=opt, shuffle=shuffle, rng=rng))
    ref = outs[0].to_bytes()
    if any(o.to_bytes() != ref for o in outs[1:]):
        return None, True
    return outs[0], False


def bench_defenses(slh: SLH, msg: bytes, trials: int = 120, seed: int = 7) -> dict:
    """Detection rate + runtime overhead for each strategy."""
    p = slh.p
    stats = {k: {"detected": 0, "missed": 0, "time": 0.0}
             for k in ("none", "verify_after_sign", "redundant_x2", "redundant_x3_shuffled")}

    def mk(i, run=0):
        return Injector(seed=seed * 1000 + i * 10 + run, mode="targeted",
                        target=("fors.index", i % p.k), model="index_shift")

    for i in range(trials):
        # baseline: unprotected
        t = time.perf_counter()
        sig = slh.sign(msg, mk(i))
        stats["none"]["time"] += time.perf_counter() - t
        stats["none"]["missed"] += 1

        # verify-after-sign
        t = time.perf_counter()
        sig = slh.sign(msg, mk(i))
        caught = not verify_before_release(slh, msg, sig)
        stats["verify_after_sign"]["time"] += time.perf_counter() - t
        stats["verify_after_sign"]["detected" if caught else "missed"] += 1

        # dual signing, same order (vulnerable to common-mode faults)
        t = time.perf_counter()
        _, caught = redundant_sign(slh, msg, lambda r, i=i: mk(i, r), runs=2)
        stats["redundant_x2"]["time"] += time.perf_counter() - t
        stats["redundant_x2"]["detected" if caught else "missed"] += 1

        # triple signing, independently shuffled tree order
        t = time.perf_counter()
        _, caught = redundant_sign(slh, msg, lambda r, i=i: mk(i, r), runs=3,
                                   shuffle=True, seed=seed + i)
        stats["redundant_x3_shuffled"]["time"] += time.perf_counter() - t
        stats["redundant_x3_shuffled"]["detected" if caught else "missed"] += 1

    base = stats["none"]["time"] or 1e-9
    for k, v in stats.items():
        v["overhead"] = f"{v['time'] / base:.2f}x"
        v["detection_rate"] = f"{100 * v['detected'] / max(1, trials):.1f}%"
        v["time"] = round(v["time"], 3)
    return stats


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def bar(label: str, value: int, total: int, width: int = 34) -> str:
    filled = int(width * value / total) if total else 0
    pct = 100 * value / total if total else 0
    return f"  {label:<14} {'█' * filled}{'░' * (width - filled)} {value:>5} ({pct:5.1f}%)"


def print_fuzz(res: FuzzResult):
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
    print("\nCountermeasure benchmark (targeted FORS index faults)")
    print(f"  {'strategy':<26}{'detected':>10}{'missed':>9}{'overhead':>11}")
    for k, v in stats.items():
        print(f"  {k:<26}{v['detection_rate']:>10}{v['missed']:>9}{v['overhead']:>11}")
    print("\n  verify_after_sign catches ~nothing: the faulted signature is valid.")
    print("  Redundancy catches it; shuffling tree order defeats common-mode faults.")


# --------------------------------------------------------------------------
# Demo / CLI
# --------------------------------------------------------------------------

def demo(p: Params, seed: int):
    slh = SLH(p, seed=b"demo-seed")
    msg = b"firmware image v1.0 -- boot payload"
    print(f"Params: {p.describe()}")
    print(f"PK.root = {slh.pk_root.hex()[:32]}...")

    sig = slh.sign(msg)
    print(f"\n[1] Honest signature ({len(sig.to_bytes())}B) verifies: {slh.verify(msg, sig)}")
    tampered = bytearray(sig.to_bytes())
    tampered[-1] ^= 0x01
    print(f"    Tampered signature verifies: "
          f"{slh.verify(msg, Signature.from_bytes(bytes(tampered), p))}   <- integrity works")

    print("\n[2] Glitch the FORS leaf-selection index during signing...")
    idx0 = split_digest(H_MSG(sig.R, slh.pk, msg, p.m), p)[1]
    inj = Injector(seed=seed, mode="targeted", target=("fors.index", 0), model="index_shift")
    bad = slh.sign(msg, inj, opt=sig.R)  # same R so the digest is comparable
    for ev in inj.events:
        print(f"    fault: {ev.point} {ev.model} {ev.meta} {ev.before} -> {ev.after}")
    print(f"    Faulted signature verifies: {slh.verify(msg, bad)}   <- THE PROBLEM")
    print(f"    Byte-identical to honest sig: {bad.to_bytes() == sig.to_bytes()}")

    print("\n[3] Harvest secret FORS leaves from faulted signatures...")
    atk = Attacker(slh)
    honest = slh.sign(msg, opt=b"\x00" * p.n)
    atk.harvest(msg, honest, trusted=True)
    idx = split_digest(H_MSG(honest.R, slh.pk, msg, p.m), p)[1]
    print(f"    from honest sig: {[len(atk.known[(idx, t)]) for t in range(p.k)]} leaves/tree")
    for t in range(p.k):
        for s in range(40):
            inj = Injector(seed=1000 * t + s, mode="targeted",
                           target=("fors.index", t), model="index_shift")
            fs = slh.sign(msg, inj, opt=b"\x00" * p.n)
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
        print("    No forgery found in the search budget; raise --tries or collect more faults.")

    print("\n[5] Countermeasures")
    print_defenses(bench_defenses(slh, msg, trials=40, seed=seed))


def main():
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
