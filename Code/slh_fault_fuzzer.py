#!/usr/bin/env python3
"""
================================================================================
SLH-DSA FAULT INJECTION FUZZER & FORGERY DEMONSTRATION  (compact build)
================================================================================
Course : CS4379H - Cryptography (Fall 2026), Group 1
Paper  : "Accelerating SLH-DSA by Two Orders of Magnitude with a Single Hash
          Unit" (SLotH), Saarinen, ePrint 2024/367.

WHAT THIS FILE IS
    A *logical* fault simulator for a toy FIPS-205 (SLH-DSA) stack. It does NOT
    model transistor voltage; it models the *algorithmic consequence* of a
    physical glitch (a corrupted register, a skipped hash step, a shifted index)
    by injecting faults at well-defined "hook points" inside the signing routine.

WHY IT MATTERS (the paper's Section 6.5 claim, reproduced here)
    Faulting the FORS step produces a signature that STILL VERIFIES (because the
    XMSS layer blindly authenticates whatever PK_FORS the signer derived) yet
    leaks a secret FORS leaf. Collect enough leaked leaves and you can FORGE a
    new signature without ever recovering the master key.

RUN
    python3 slh_fault_fuzzer.py demo
    python3 slh_fault_fuzzer.py fuzz -n 500 --model random --rate 0.05
    python3 slh_fault_fuzzer.py attack --tries 400000
    python3 slh_fault_fuzzer.py defense -n 120
    python3 slh_fault_fuzzer.py all --json results.json

STD-LIB ONLY. Python 3.9+.  (The heavily-commented reference twin is
slh_dsa_security_suite.py; logic is identical.)
================================================================================
"""
from __future__ import annotations
import argparse, hashlib, json, math, os, random, time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# =========================================================================
# SECTION 1: PARAMETERS  (map 1:1 to FIPS 205 / Table 1 of the paper)
# =========================================================================
# ADRS "type" field values -- domain separation so a FORS hash can never be
# replayed as a WOTS or tree hash (Lecture 2: hash-function properties).
T_WOTS_PRF, T_WOTS_HASH, T_WOTS_PK = 1, 2, 3
T_TREE, T_FORS_PRF, T_FORS_ROOTS = 4, 5, 6

@dataclass(frozen=True)
class Params:
    """Toy SLH-DSA parameter set. n=16 => Category-1-like (128-bit) security."""
    n: int = 16   # hash / seed length in bytes
    w: int = 16   # Winternitz base (lg2 w = 4 bits per digit)
    h: int = 2    # XMSS hypertree height  -> 2^h one-time WOTS keys
    a: int = 4    # FORS tree height       -> 2^a = 16 leaves per tree
    k: int = 4    # number of FORS trees
    # ---- derived sizes (computed, never hard-coded) ----
    @property
    def lg_w(self) -> int: return self.w.bit_length() - 1
    @property
    def t(self) -> int: return 1 << self.a
    @property
    def len1(self) -> int: return (8 * self.n) // self.lg_w      # message digits
    @property
    def len2(self) -> int:                                       # checksum digits
        return int(math.log2(self.len1 * (self.w - 1)) // self.lg_w) + 1
    @property
    def wots_len(self) -> int: return self.len1 + self.len2
    @property
    def m(self) -> int: return (self.k * self.a + self.h + 7) // 8  # digest bytes
    @property
    def sig_len(self) -> int:
        return self.n + self.k * (self.n + self.a * self.n) + (self.wots_len + self.h) * self.n
    def describe(self) -> str:
        return (f"n={self.n} w={self.w} h={self.h} a={self.a} k={self.k} "
                f"| FORS {self.k}x{self.t} leaves | WOTS len={self.wots_len} "
                f"| |SIG|={self.sig_len}B")

PRESETS = {"toy": Params(), "micro": Params(n=8, w=16, h=2, a=3, k=3)}

# =========================================================================
# SECTION 2: HASH INSTANTIATIONS  (Fig. 1 of the paper, SHAKE256 variant)
# =========================================================================
# Every high-level hash (PRF, F, H, T_l) is SHAKE256(PK.seed || ADRS || data)
# truncated to n bytes. ADRS is concatenated so the SAME secret never produces
# the same hash in two different contexts (domain separation).
def _shake(data: bytes, n: int) -> bytes: return hashlib.shake_256(data).digest(n)
def PRF(pk_s, sk_s, adrs, n): return _shake(pk_s + adrs.pack() + sk_s, n)        # uses SK.seed!
def PRF_MSG(sk_prf, opt, msg, n): return _shake(sk_prf + opt + msg, n)           # randomizer R
def F(pk_s, adrs, m1, n): return _shake(pk_s + adrs.pack() + m1, n)             # chain step
def H(pk_s, adrs, m2, n): return _shake(pk_s + adrs.pack() + m2, n)             # tree pair
def T_L(pk_s, adrs, ml, n): return _shake(pk_s + adrs.pack() + ml, n)           # compress list
def H_MSG(R, pk, msg, m): return _shake(R + pk + msg, m)                        # message digest

@dataclass
class ADRS:
    """32-byte domain-separation address (toy field layout)."""
    layer: int = 0; tree: int = 0; type: int = 0
    kp: int = 0; chain: int = 0; hash: int = 0
    def copy(self): return ADRS(self.layer, self.tree, self.type, self.kp, self.chain, self.hash)
    def pack(self) -> bytes:
        return (self.layer.to_bytes(4, "big") + self.tree.to_bytes(8, "big") +
                self.type.to_bytes(4, "big") + self.kp.to_bytes(4, "big") +
                self.chain.to_bytes(4, "big") + self.hash.to_bytes(4, "big") + b"\x00" * 4)

def bits_to_digits(data: bytes, count: int, lg_w: int) -> List[int]:
    """MSB-first base-w digit extraction (Lecture 4: modular/bit arithmetic)."""
    out, acc, nbits = [], 0, 0
    for byte in data:
        acc = (acc << 8) | byte; nbits += 8
        while nbits >= lg_w and len(out) < count:
            nbits -= lg_w; out.append((acc >> nbits) & ((1 << lg_w) - 1))
    while len(out) < count: out.append(0)
    return out

def split_digest(digest: bytes, p: Params) -> Tuple[List[int], int]:
    """Split H_msg digest into k FORS leaf indices (a bits each) + 1 HT index (h bits)."""
    total = p.k * p.a + p.h
    acc = int.from_bytes(digest, "big") >> (len(digest) * 8 - total)
    idx = acc & ((1 << p.h) - 1); acc >>= p.h
    indices = [(acc >> (p.a * (p.k - 1 - i))) & ((1 << p.a) - 1) for i in range(p.k)]
    return indices, idx

# =========================================================================
# SECTION 3: FAULT INJECTION ENGINE  (the heart of the project)
# =========================================================================
# Each model approximates a different physical glitch:
#   bitflip / zero_word / random_word  -> voltage spike corrupts a register
#   skip_iter                          -> clock glitch eats one hash step
#   index_shift                        -> wrong leaf/chain index is selected
FAULT_MODELS = ("bitflip", "zero_word", "random_word", "skip_iter", "index_shift")

def inject_fault(data: bytes, model: str, rng: random.Random) -> bytes:
    if not data: return data
    if model == "bitflip":
        i = rng.randrange(len(data)); return data[:i] + bytes([data[i] ^ (1 << rng.randrange(8))]) + data[i+1:]
    if model == "zero_word":
        i = rng.randrange(len(data)); return data[:i] + b"\x00" + data[i+1:]
    if model == "random_word":
        i = rng.randrange(len(data)); return data[:i] + bytes([rng.randrange(256)]) + data[i+1:]
    return data  # skip_iter / index_shift have dedicated hooks below

@dataclass
class FaultEvent:
    """Audit log of one injected fault (before/after values, where, how)."""
    point: str; model: str; meta: dict; before: str; after: str

class Injector:
    """Decides WHEN (mode) and HOW (model) a hook point fires."""
    def __init__(self, seed=0, mode="none", rate=0.0, target=None, model="bitflip"):
        self.rng = random.Random(seed); self.mode = mode; self.rate = rate
        self.target = target; self.model = model
        self.counts = Counter(); self.events = []; self.fired = False
    def _fires(self, point: str) -> bool:
        if self.mode == "none": return False
        occ = self.counts[point]; self.counts[point] += 1
        if self.mode == "targeted":                       # fire exactly once at (point, occ)
            if self.fired or self.target is None: return False
            if (point, occ) == self.target: self.fired = True; return True
            return False
        return self.rng.random() < self.rate              # random fuzzing
    def _log(self, point, model, meta, before, after):
        self.events.append(FaultEvent(point, model, meta, str(before)[:24], str(after)[:24]))
    def bytes_fault(self, point, data, **meta):
        if not self._fires(point): return data
        m = self.model if self.model in ("bitflip", "zero_word", "random_word") else "bitflip"
        out = inject_fault(data, m, self.rng); self._log(point, m, meta, data.hex(), out.hex()); return out
    def index_fault(self, point, value, nbits, **meta):
        if not self._fires(point): return value
        delta = self.rng.randrange(1, 1 << nbits); out = (value + delta) % (1 << nbits)
        self._log(point, "index_shift", meta, value, out); return out
    def skip_fault(self, point, **meta):
        if not self._fires(point): return False
        self._log(point, "skip_iter", meta, "F()", "skipped"); return True

NO_FAULT = Injector(mode="none")   # sentinel used by the verifier (no hooks fire)

# =========================================================================
# SECTION 4: WOTS+  (Winternitz one-time signature + checksum)
# =========================================================================
def wots_checksum(digits, p):
    """Checksum forbids an attacker from lowering chain depths to forge (Lecture 4)."""
    csum = sum(p.w - 1 - d for d in digits)
    shift = (8 - ((p.len2 * p.lg_w) % 8)) % 8
    blob = (csum << shift).to_bytes((p.len2 * p.lg_w + 7) // 8, "big")
    return bits_to_digits(blob, p.len2, p.lg_w)
def message_digits(msg, p): return bits_to_digits(msg, p.len1, p.lg_w) + wots_checksum(bits_to_digits(msg, p.len1, p.lg_w), p)

def wots_chain(x, start, steps, pk_s, adrs, p, inj=NO_FAULT, tag=""):
    """X_j = F(PK.seed, ADRS(j), X_{j-1}); the ~80-90% of all hashing (paper Table 3)."""
    for i in range(start, start + steps):
        if inj.skip_fault("wots.skip", chain=tag, i=i): continue   # clock glitch
        a = adrs.copy(); a.type, a.hash = T_WOTS_HASH, i
        x = F(pk_s, a, x, p.n); x = inj.bytes_fault("wots.chain", x, chain=tag, i=i)
    return x

def wots_pk_gen(pk_s, sk_s, adrs, p):
    """Keygen: run every chain to w-1 and compress the ends into the public key."""
    ends = []
    for i in range(p.wots_len):
        a = adrs.copy(); a.type, a.chain, a.hash = T_WOTS_PRF, i, 0
        sk = PRF(pk_s, sk_s, a, p.n); ends.append(wots_chain(sk, 0, p.w - 1, pk_s, adrs, p, tag=f"kg{i}"))
    a = adrs.copy(); a.type = T_WOTS_PK; return T_L(pk_s, a, b"".join(ends), p.n)

def wots_sign(msg, pk_s, sk_s, adrs, p, inj=NO_FAULT):
    """Sign: for each digit d, run the secret chain d steps (hooks can shift d / corrupt sk)."""
    digits = message_digits(msg, p); sig = []
    for i, d in enumerate(digits):
        d = inj.index_fault("wots.digit", d, p.lg_w, chain=i)
        a = adrs.copy(); a.type, a.chain, a.hash = T_WOTS_PRF, i, 0
        sk = PRF(pk_s, sk_s, a, p.n); sk = inj.bytes_fault("wots.secret", sk, chain=i)
        sig.append(wots_chain(sk, 0, d, pk_s, adrs, p, inj, tag=f"s{i}"))
    return sig

def wots_pk_from_sig(sig, msg, pk_s, adrs, p):
    """Verify: complete each chain from the signed digit up to w-1."""
    digits = message_digits(msg, p); ends = []
    for i, (s, d) in enumerate(zip(sig, digits)):
        ends.append(wots_chain(s, d, p.w - 1 - d, pk_s, adrs, p, tag=f"v{i}"))
    a = adrs.copy(); a.type = T_WOTS_PK; return T_L(pk_s, a, b"".join(ends), p.n)

# =========================================================================
# SECTION 5: MERKLE TREE HELPERS  (FORS + XMSS share these)
# =========================================================================
def merkle_root_and_path(leaves, leaf_idx, pk_s, base_adrs, p):
    """Build full tree; return (root, auth path for leaf_idx)."""
    level = leaves; path = []; idx = leaf_idx; height = 0
    while len(level) > 1:
        path.append(level[idx ^ 1]); nxt = []
        for j in range(0, len(level), 2):
            a = base_adrs.copy(); a.type, a.kp, a.chain = T_TREE, height, j // 2
            nxt.append(H(pk_s, a, level[j] + level[j+1], p.n))
        level = nxt; idx >>= 1; height += 1
    return level[0], path

def fold_path(leaf_pk, leaf_idx, path, pk_s, base_adrs, p):
    """Recompute root from a leaf + auth path (verifier side)."""
    node, idx = leaf_pk, leaf_idx
    for height, sib in enumerate(path):
        a = base_adrs.copy(); a.type, a.kp, a.chain = T_TREE, height, idx >> 1
        node = H(pk_s, a, (sib + node) if idx & 1 else (node + sib), p.n); idx >>= 1
    return node

# =========================================================================
# SECTION 6: FORS  (few-time signature -- the fault target)
# =========================================================================
def fors_adrs(idx, tree): a = ADRS(); a.type, a.tree, a.kp = T_FORS_PRF, idx, tree; return a
def fors_leaves(pk_s, sk_s, idx, tree, p):
    """All t secret leaves (via PRF on SK.seed) and their public images."""
    sks, pks = [], []
    for j in range(p.t):
        a = fors_adrs(idx, tree); a.hash = j
        sk = PRF(pk_s, sk_s, a, p.n); sks.append(sk); pks.append(F(pk_s, a, sk, p.n))
    return sks, pks

@dataclass
class ForsPart: leaf: bytes; path: List[bytes]

def fors_sign(indices, pk_s, sk_s, idx, p, inj=NO_FAULT, order=None):
    """Select one leaf per tree. THE KEY FAULT: index_shift reveals a wrong leaf."""
    out = {}
    for tree in (order if order is not None else range(p.k)):
        sel = inj.index_fault("fors.index", indices[tree], p.a, tree=tree)   # <- forgery seed
        sks, pks = fors_leaves(pk_s, sk_s, idx, tree, p)
        leaf = inj.bytes_fault("fors.leaf", sks[sel], tree=tree, index=sel)
        base = fors_adrs(idx, tree); _, path = merkle_root_and_path(pks, sel, pk_s, base, p)
        path = [inj.bytes_fault("fors.path", node, tree=tree, h=h) for h, node in enumerate(path)]
        out[tree] = ForsPart(leaf, path)
    return [out[t] for t in range(p.k)]

def fors_pk_from_sig(parts, indices, pk_s, idx, p):
    """Recover PK_FORS. Signer uses THIS same call, so a faulted leaf still verifies."""
    roots = []
    for tree, part in enumerate(parts):
        a = fors_adrs(idx, tree); a.hash = indices[tree]
        leaf_pk = F(pk_s, a, part.leaf, p.n)
        roots.append(fold_path(leaf_pk, indices[tree], part.path, pk_s, fors_adrs(idx, tree), p))
    a = ADRS(); a.type, a.tree = T_FORS_ROOTS, idx
    return T_L(pk_s, a, b"".join(roots), p.n)

# =========================================================================
# SECTION 7: SIGNATURE CONTAINER + SLH-DSA CORE (sign / verify)
# =========================================================================
@dataclass
class Signature:
    R: bytes; fors: List[ForsPart]; wots: List[bytes]; ht_path: List[bytes]
    def to_bytes(self):
        blob = self.R
        for part in self.fors: blob += part.leaf + b"".join(part.path)
        return blob + b"".join(self.wots) + b"".join(self.ht_path)
    @staticmethod
    def from_bytes(blob, p):
        n, off = p.n, 0; R = blob[off:off+n]; off += n; fors = []
        for _ in range(p.k):
            leaf = blob[off:off+n]; off += n
            path = [blob[off+i*n:off+(i+1)*n] for i in range(p.a)]; off += p.a*n
            fors.append(ForsPart(leaf, path))
        wots = [blob[off+i*n:off+(i+1)*n] for i in range(p.wots_len)]; off += p.wots_len*n
        ht_path = [blob[off+i*n:off+(i+1)*n] for i in range(p.h)]
        return Signature(R, fors, wots, ht_path)

class SLH:
    """Toy SLH-DSA: keygen, sign (with fault hooks), verify."""
    def __init__(self, p, seed=None):
        self.p = p
        rng = random.Random(int.from_bytes(seed, "big")) if seed else random.Random(0xC0FFEE)
        self.pk_seed = bytes(rng.randrange(256) for _ in range(p.n))
        self.sk_seed = bytes(rng.randrange(256) for _ in range(p.n))   # master secret
        self.sk_prf  = bytes(rng.randrange(256) for _ in range(p.n))
        self.ht_leaves, self.ht_nodes = self._keygen()
        self.pk_root = self.ht_nodes[-1][0]
    def _keygen(self):
        p = self.p; leaves = []
        for kp in range(1 << p.h):
            a = ADRS(); a.type, a.kp = T_WOTS_PRF, kp
            leaves.append(wots_pk_gen(self.pk_seed, self.sk_seed, a, p))
        nodes = [leaves]
        while len(nodes[-1]) > 1:
            lvl = nodes[-1]; nxt = []
            for j in range(0, len(lvl), 2):
                a = ADRS(); a.type, a.kp, a.chain = T_TREE, len(nodes)-1, j//2
                nxt.append(H(self.pk_seed, a, lvl[j]+lvl[j+1], p.n))
            nodes.append(nxt)
        return leaves, nodes
    @property
    def pk(self): return self.pk_seed + self.pk_root
    def ht_path_for(self, idx): return [self.ht_nodes[h][(idx >> h) ^ 1] for h in range(self.p.h)]

    def sign(self, msg, inj=NO_FAULT, opt=None, shuffle=False, rng=None):
        p = self.p; opt = opt if opt is not None else os.urandom(p.n)
        R = PRF_MSG(self.sk_prf, opt, msg, p.n); R = inj.bytes_fault("msg.R", R)
        digest = H_MSG(R, self.pk, msg, p.m); digest = inj.bytes_fault("msg.digest", digest)
        indices, idx = split_digest(digest, p); idx = inj.index_fault("ht.idx", idx, p.h)
        order = list(range(p.k))
        if shuffle and rng: rng.shuffle(order)              # control-flow randomization
        fors = fors_sign(indices, self.pk_seed, self.sk_seed, idx, p, inj, order)
        pk_fors = fors_pk_from_sig(fors, indices, self.pk_seed, idx, p)  # signer mirrors verifier
        pk_fors = inj.bytes_fault("ht.pk_fors", pk_fors)
        a = ADRS(); a.type, a.tree, a.kp = T_WOTS_PRF, idx, idx
        wots = wots_sign(pk_fors, self.pk_seed, self.sk_seed, a, p, inj)
        path = [inj.bytes_fault("ht.path", node, h=h) for h, node in enumerate(self.ht_path_for(idx))]
        return Signature(R, fors, wots, path)

    def verify(self, msg, sig):
        p = self.p
        if len(sig.to_bytes()) != p.sig_len: return False
        digest = H_MSG(sig.R, self.pk, msg, p.m); indices, idx = split_digest(digest, p)
        pk_fors = fors_pk_from_sig(sig.fors, indices, self.pk_seed, idx, p)
        a = ADRS(); a.type, a.tree, a.kp = T_WOTS_PK, idx, idx
        leaf = wots_pk_from_sig(sig.wots, pk_fors, self.pk_seed, a, p)
        root = fold_path(leaf, idx, sig.ht_path, self.pk_seed, ADRS(), p)
        return root == self.pk_root

# =========================================================================
# SECTION 8: ATTACKER + FORGERY  (harvest leaked leaves, then forge)
# =========================================================================
class Attacker:
    """Two leaked leaves in one FORS tree break few-timeness -> existential forgery."""
    def __init__(self, slh):
        self.s = slh; self.p = slh.p
        self.known = defaultdict(dict); self.ht_anchor = {}; self.messages = []
    def _tree_roots(self, sig, idx, indices):
        roots = []
        for t, part in enumerate(sig.fors):
            a = fors_adrs(idx, t); a.hash = indices[t]
            leaf_pk = F(self.s.pk_seed, a, part.leaf, self.p.n)
            roots.append(fold_path(leaf_pk, indices[t], part.path, self.s.pk_seed, fors_adrs(idx, t), self.p))  # FIXED: was bare p
        return roots
    def harvest(self, msg, sig, trusted=False):
        """trusted=True: honest sig (gives true roots). Else: match leaked leaf to a root."""
        p = self.p; digest = H_MSG(sig.R, self.s.pk, msg, p.m); indices, idx = split_digest(digest, p); gained = 0
        if trusted:
            roots = self._tree_roots(sig, idx, indices); self.ht_anchor[idx] = sig; self.messages.append(msg)
            for t, part in enumerate(sig.fors): self.known[(idx, t)][indices[t]] = part; gained += 1
            self._roots = getattr(self, "_roots", {}); self._roots[idx] = roots; return gained
        roots = getattr(self, "_roots", {}).get(idx)
        if roots is None: return 0
        for t, part in enumerate(sig.fors):
            for cand in range(p.t):
                if cand in self.known[(idx, t)]: continue
                if fold_path(F(self.s.pk_seed, _fors_leaf_adrs(idx, t, cand),
                               part.leaf, p.n), cand, part.path,
                             self.s.pk_seed, fors_adrs(idx, t), p) == roots[t]:
                    self.known[(idx, t)][cand] = part; gained += 1; break
        return gained
    def forge(self, tries=400000):
        """Find M' != M whose digest only uses leaves we already own."""
        p = self.p
        if not self.ht_anchor: return None
        idx0, anchor = next(iter(self.ht_anchor.items()))
        known = [self.known.get((idx0, t), {}) for t in range(p.k)]
        if any(not kn for kn in known): return None
        for c in range(tries):
            m2 = b"FORGED-" + c.to_bytes(4, "big")
            if m2 in self.messages: continue
            digest = H_MSG(anchor.R, self.s.pk, m2, p.m); indices, idx = split_digest(digest, p)
            if idx != idx0 or any(indices[t] not in known[t] for t in range(p.k)): continue
            parts = [known[t][indices[t]] for t in range(p.k)]
            return m2, Signature(anchor.R, parts, anchor.wots, anchor.ht_path)
        return None

def _fors_leaf_adrs(idx, tree, leaf): a = fors_adrs(idx, tree); a.hash = leaf; return a

# =========================================================================
# SECTION 9: FUZZER + COUNTERMEASURE BENCHMARKS
# =========================================================================
CATEGORIES = ("rejected", "benign", "silent_valid", "silent_leaky")

@dataclass
class FuzzResult:
    """FIXED for Python 3.13: every field now has an explicit type annotation."""
    trials: int
    counts: Counter = field(default_factory=Counter)
    points: Counter = field(default_factory=Counter)
    models: Counter = field(default_factory=Counter)
    examples: List[dict] = field(default_factory=list)
    seconds: float = 0.0
    def as_dict(self):
        return {"trials": self.trials, "counts": dict(self.counts), "fault_points": dict(self.points),
                "models": dict(self.models), "seconds": round(self.seconds, 3), "examples": self.examples[:10]}

def run_fuzzer(slh, msg, trials=300, seed=1, rate=0.02, model="bitflip", target=None):
    p = slh.p; golden = slh.sign(msg, opt=b"\x00"*p.n)
    attacker = Attacker(slh); attacker.harvest(msg, golden, trusted=True)
    res = FuzzResult(trials); t0 = time.perf_counter()
    for i in range(trials):
        inj = Injector(seed=seed+i, mode="targeted" if target else "random", rate=rate, target=target,
                       model=model if model != "random" else random.Random(seed+i).choice(FAULT_MODELS))
        sig = slh.sign(msg, inj, opt=b"\x00"*p.n)
        if not inj.events: res.counts["no_fault"] += 1; continue
        ok = slh.verify(msg, sig); same = sig.to_bytes() == golden.to_bytes()
        leaked = attacker.harvest(msg, sig) if ok else 0
        cat = "rejected" if not ok else ("benign" if same else ("silent_leaky" if leaked else "silent_valid"))
        res.counts[cat] += 1
        for ev in inj.events:
            res.points[ev.point] += 1; res.models[ev.model] += 1
            if cat == "silent_leaky" and len(res.examples) < 10:
                res.examples.append({"trial": i, "point": ev.point, "model": ev.model, "meta": ev.meta})
    res.seconds = time.perf_counter() - t0; return res

def verify_before_release(slh, msg, sig): return slh.verify(msg, sig)   # naive: catches ~nothing

def redundant_sign(slh, msg, inj_factory, runs=2, shuffle=False, seed=0):
    """Defense: sign N times, cross-check bytes; shuffle order defeats common-mode faults."""
    p = slh.p; opt = b"\x11"*p.n; outs = []
    for r in range(runs):
        rng = random.Random(seed+r) if shuffle else None
        outs.append(slh.sign(msg, inj_factory(r), opt=opt, shuffle=shuffle, rng=rng))
    ref = outs[0].to_bytes()
    if any(o.to_bytes() != ref for o in outs[1:]): return None, True
    return outs[0], False

def bench_defenses(slh, msg, trials=120, seed=7):
    p = slh.p; stats = {k: {"detected": 0, "missed": 0, "time": 0.0} for k in ("none", "verify_after_sign", "redundant_x2", "redundant_x3_shuffled")}
    def mk(i, run=0): return Injector(seed=seed*1000+i*10+run, mode="targeted", target=("fors.index", i%p.k), model="index_shift")
    for i in range(trials):
        t = time.perf_counter(); slh.sign(msg, mk(i)); stats["none"]["time"] += time.perf_counter()-t; stats["none"]["missed"] += 1
        t = time.perf_counter(); sig = slh.sign(msg, mk(i)); caught = not verify_before_release(slh, msg, sig)
        stats["verify_after_sign"]["time"] += time.perf_counter()-t; stats["verify_after_sign"]["detected" if caught else "missed"] += 1
        t = time.perf_counter(); _, caught = redundant_sign(slh, msg, lambda r, i=i: mk(i, r), runs=2)
        stats["redundant_x2"]["time"] += time.perf_counter()-t; stats["redundant_x2"]["detected" if caught else "missed"] += 1
        t = time.perf_counter(); _, caught = redundant_sign(slh, msg, lambda r, i=i: mk(i, r), runs=3, shuffle=True, seed=seed+i)
        stats["redundant_x3_shuffled"]["time"] += time.perf_counter()-t; stats["redundant_x3_shuffled"]["detected" if caught else "missed"] += 1
    base = stats["none"]["time"] or 1e-9
    for k, v in stats.items():
        v["overhead"] = f"{v['time']/base:.2f}x"; v["detection_rate"] = f"{100*v['detected']/max(1, trials):.1f}%"; v["time"] = round(v["time"], 3)
    return stats

# =========================================================================
# SECTION 10: REPORTING + CLI  (FIXED: ASCII bars, proper \n escapes)
# =========================================================================
def bar(label, value, total, width=34):
    filled = int(width*value/total) if total else 0; pct = 100*value/total if total else 0
    return f"  {label:<14} {'#'*filled}{'.'*(width-filled)} {value:>5} ({pct:5.1f}%)"

def print_fuzz(res):
    fired = sum(res.counts[c] for c in CATEGORIES)
    print(f"\nFault campaign: {res.trials} trials, {fired} faults landed, {res.seconds:.2f}s")
    for c in CATEGORIES: print(bar(c, res.counts[c], fired))
    if res.counts["no_fault"]: print(f"  (no fault triggered in {res.counts['no_fault']} trials)")
    silent = res.counts["silent_valid"] + res.counts["silent_leaky"]
    print(f"\n  Faulted signatures that STILL VERIFY: {silent}/{fired} ({100*silent/max(1,fired):.1f}%)")
    print(f"  ...of those, ones leaking usable secret material: {res.counts['silent_leaky']}")
    if res.points:
        print("\n  Fault points hit:")
        for pt, n in res.points.most_common(): print(f"    {pt:<16} {n}")
    print("\n  Interpretation: 'rejected' is the safe outcome. 'silent_*' is the")
    print("  SLH-DSA failure mode -- XMSS authenticates whatever FORS produced.")

def print_defenses(stats):
    print("\nCountermeasure benchmark (targeted FORS index faults)")
    print(f"  {'strategy':<26}{'detected':>10}{'missed':>9}{'overhead':>11}")
    for k, v in stats.items(): print(f"  {k:<26}{v['detection_rate']:>10}{v['missed']:>9}{v['overhead']:>11}")
    print("\n  verify_after_sign catches ~nothing: the faulted signature is valid.")
    print("  Redundancy catches it; shuffling tree order defeats common-mode faults.")

def demo(p, seed):
    slh = SLH(p, seed=b"demo-seed"); msg = b"firmware image v1.0 -- boot payload"
    print(f"Params: {p.describe()}"); print(f"PK.root = {slh.pk_root.hex()[:32]}...")
    sig = slh.sign(msg)
    print(f"\n[1] Honest signature ({len(sig.to_bytes())}B) verifies: {slh.verify(msg, sig)}")
    tampered = bytearray(sig.to_bytes()); tampered[-1] ^= 0x01
    print(f"    Tampered signature verifies: {slh.verify(msg, Signature.from_bytes(bytes(tampered), p))}   <- integrity works")
    print("\n[2] Glitch the FORS leaf-selection index during signing...")
    inj = Injector(seed=seed, mode="targeted", target=("fors.index", 0), model="index_shift")
    bad = slh.sign(msg, inj, opt=sig.R)
    for ev in inj.events: print(f"    fault: {ev.point} {ev.model} {ev.meta} {ev.before} -> {ev.after}")
    print(f"    Faulted signature verifies: {slh.verify(msg, bad)}   <- THE PROBLEM")
    print("\n[3] Harvest secret FORS leaves from faulted signatures...")
    atk = Attacker(slh); honest = slh.sign(msg, opt=b"\x00"*p.n); atk.harvest(msg, honest, trusted=True)
    idx = split_digest(H_MSG(honest.R, slh.pk, msg, p.m), p)[1]
    print(f"    from honest sig: {[len(atk.known[(idx, t)]) for t in range(p.k)]} leaves/tree")
    for t in range(p.k):
        for s in range(40):
            inj = Injector(seed=1000*t+s, mode="targeted", target=("fors.index", t), model="index_shift")
            fs = slh.sign(msg, inj, opt=b"\x00"*p.n)
            if slh.verify(msg, fs): atk.harvest(msg, fs)
        print(f"    tree {t}: {sorted(atk.known[(idx, t)])}")
    print("\n[4] Search a different message that only uses leaves we own...")
    forged = atk.forge()
    if forged:
        m2, fsig = forged
        print(f"    FORGED message: {m2!r}")
        print(f"    Forgery verifies under the victim's real public key: {slh.verify(m2, fsig)}")
        print("    No secret key was ever recovered -- FORS few-timeness was broken.")
    else: print("    No forgery found in the search budget.")
    print("\n[5] Countermeasures"); print_defenses(bench_defenses(slh, msg, trials=40, seed=seed))

def main():
    ap = argparse.ArgumentParser(description="SLH-DSA fault-injection fuzzer")
    ap.add_argument("cmd", choices=["demo", "fuzz", "attack", "defense", "all"])
    ap.add_argument("--params", default="toy", choices=list(PRESETS))
    ap.add_argument("--seed", type=int, default=1); ap.add_argument("-n", "--trials", type=int, default=300)
    ap.add_argument("--rate", type=float, default=0.02); ap.add_argument("--model", default="bitflip", choices=list(FAULT_MODELS)+["random"])
    ap.add_argument("--target", default=None); ap.add_argument("--tries", type=int, default=400000)
    ap.add_argument("--json", default=None); args = ap.parse_args()
    p = PRESETS[args.params]; slh = SLH(p, seed=b"fuzzer-seed"); msg = b"firmware image v1.0 -- boot payload"; out = {}
    if args.cmd in ("demo", "all"): demo(p, args.seed)
    if args.cmd in ("fuzz", "all"):
        tgt = tuple(args.target.split(":")) if args.target else None
        if tgt: tgt = (tgt[0], int(tgt[1]))
        res = run_fuzzer(slh, msg, args.trials, args.seed, args.rate, args.model, tgt); print_fuzz(res); out["fuzz"] = res.as_dict()
    if args.cmd in ("attack", "all"):
        atk = Attacker(slh); honest = slh.sign(msg, opt=b"\x00"*p.n); atk.harvest(msg, honest, trusted=True)
        idx = split_digest(H_MSG(honest.R, slh.pk, msg, p.m), p)[1]; faults = 0
        for t in range(p.k):
            for s in range(60):
                inj = Injector(seed=args.seed+97*t+s, mode="targeted", target=("fors.index", t), model="index_shift")
                fs = slh.sign(msg, inj, opt=b"\x00"*p.n); faults += 1
                if slh.verify(msg, fs): atk.harvest(msg, fs)
        print(f"\nAttack: {faults} faulted signings, leaves owned per tree = {[len(atk.known[(idx, t)]) for t in range(p.k)]}")
        found = atk.forge(args.tries)
        if found:
            m2, fsig = found; print(f"  Existential forgery on {m2!r}: verifies = {slh.verify(m2, fsig)}")
            out["attack"] = {"forged_message": m2.decode(errors="replace"), "verifies": True, "faulted_signings": faults}
        else: print("  No forgery within budget."); out["attack"] = {"forged": False, "faulted_signings": faults}
    if args.cmd in ("defense", "all"): stats = bench_defenses(slh, msg, trials=min(args.trials, 150), seed=args.seed); print_defenses(stats); out["defense"] = stats
    if args.json:
        with open(args.json, "w") as fh: json.dump(out, fh, indent=2)
        print(f"\nWrote {args.json}")

if __name__ == "__main__": main()
