import hashlib
import numpy as np
import os

# =========================================================================
# Helper Functions (Tying to Lectures 3 & 4: Math Foundations & GF(2))
# =========================================================================
def hamming_weight(x: int) -> int:
    """
    Calculates the Hamming Weight (number of 1s in binary representation).
    Ties to: Lecture 3 & 4 (Finite Fields, GF(2) operations, bitwise XOR).
    In hardware power analysis, dynamic power consumption is highly correlated to HW.
    """
    return bin(x).count('1')

def xor_bytes(b1: bytes, b2: bytes) -> bytes:
    """Helper for GF(2) addition (XOR) used in Threshold Implementation."""
    return bytes(a ^ b for a, b in zip(b1, b2))


# =========================================================================
# TODO 1: Threshold Implementation (Masking / Secret Sharing)
# =========================================================================
def split_secret_to_shares(secret: bytes, num_shares: int = 3) -> list:
    """
    Splits a secret key into `num_shares` Boolean shares over GF(2).
    Mathematically: K = K_A ^ K_B ^ K_C
    Ties to: Lecture 3 (Abstract Algebra, Groups, Fields) & Lecture 6 (PRNGs).
    
    The first (num_shares - 1) shares are uniformly random masks; the last share
    is secret ^ mask_1 ^ ... ^ mask_{d-1}. Any (num_shares - 1) shares together are
    uniformly random and independent of the secret, which is what removes
    first-order leakage.

    Note: 3 shares is the minimum for a first-order TI of Keccak, because the
    chi step has algebraic degree 2 (paper Sec. 6.2). 2 shares is enough for a
    plain Boolean mask.
    """
    if num_shares < 2:
        raise ValueError("Need at least 2 shares for masking (3 for a Keccak TI).")

    masks = [os.urandom(len(secret)) for _ in range(num_shares - 1)]
    last_share = secret
    for m in masks:
        last_share = xor_bytes(last_share, m)
    shares = masks + [last_share]
    return shares


def recombine_shares(shares: list) -> bytes:
    """Recovers the secret: K = K_A ^ K_B ^ ... (GF(2) addition of all shares)."""
    result = shares[0]
    for s in shares[1:]:
        result = xor_bytes(result, s)
    return result


def refresh_shares(shares: list) -> list:
    """
    Re-randomizes the shares without changing the secret they encode.
    Fresh randomness is XORed into share i and share i+1 (a ring), so each mask
    cancels out on recombination. Done before every PRF call in a TI design so
    an attacker never sees the same share values twice.
    """
    d = len(shares)
    new_shares = list(shares)
    for i in range(d):
        r = os.urandom(len(shares[0]))
        new_shares[i] = xor_bytes(new_shares[i], r)
        new_shares[(i + 1) % d] = xor_bytes(new_shares[(i + 1) % d], r)
    return new_shares


# =========================================================================
# TODO 2: Core PRF Message Formatting (The "Firmware Bottleneck")
# =========================================================================
def format_prf_message_shake(PK_seed: bytes, ADRS: bytes, SK_seed: bytes) -> bytes:
    """
    Formats the message block for the SHAKE-based PRF.
    According to FIPS 205 (Fig 1): PRF = SHAKE256(PK.seed || ADRS || SK.seed, 8n)
    Ties to: Lecture 2 (Hash Functions, Message Digests).
    
    In a standard CPU, doing this concatenation in software wastes cycles.
    In SLotH, this is done automatically by silicon multiplexers (Zero-Copy).
    
    Field sizes: PK.seed and SK.seed are n bytes each, ADRS is always 32 bytes,
    so the message is 2n + 32 bytes (64 bytes for SLH-DSA-SHAKE-128, n = 16).
    """
    n = len(PK_seed)
    if len(SK_seed) != n:
        raise ValueError(f"PK.seed and SK.seed must both be n bytes (got {n} and {len(SK_seed)}).")
    if len(ADRS) != 32:
        raise ValueError(f"ADRS must be 32 bytes (got {len(ADRS)}).")

    message = PK_seed + ADRS + SK_seed
    return message


def prf_shake(PK_seed: bytes, ADRS: bytes, SK_seed: bytes) -> bytes:
    """PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed || ADRS || SK.seed, 8n), output n bytes."""
    n = len(PK_seed)
    return hashlib.shake_256(format_prf_message_shake(PK_seed, ADRS, SK_seed)).digest(n)


# =========================================================================
# TODO 3: Simulating CPU vs Hardware Leakage (The Core SCA Vulnerability)
# =========================================================================
def _add_noise(trace: list, noise_std: float, rng) -> list:
    """Adds Gaussian measurement noise (power trace model: HW + N(0, sigma^2))."""
    if noise_std <= 0:
        return [float(v) for v in trace]
    rng = rng if rng is not None else np.random.default_rng()
    return list(np.asarray(trace, dtype=float) + rng.normal(0.0, noise_std, len(trace)))


def simulate_cpu_prf_leakage(SK_seed: bytes, word_bytes: int = 4,
                             noise_std: float = 0.0, rng=None) -> list:
    """
    Simulates how a standard CPU processes the SK.seed word-by-word (e.g., 32-bit chunks).
    This creates multiple leakage points (Hamming Weight spikes) over several clock cycles.

    Each word load/copy (e.g. when firmware builds PK.seed || ADRS || SK.seed) is
    one leakage point whose value is HW(word). With n = 16 and 32-bit words that is
    4 points per PRF call, each depending on only 32 key bits, so an attacker can
    attack the key in small pieces (paper Sec. 6.1, Fig. 6).

    noise_std > 0 adds Gaussian noise to every point (simulated measurement noise).
    """
    trace = []
    for i in range(0, len(SK_seed), word_bytes):
        chunk = int.from_bytes(SK_seed[i:i + word_bytes], 'little')  # RISC-V is little-endian
        trace.append(hamming_weight(chunk))
    return _add_noise(trace, noise_std, rng)


def simulate_sloth_hardware_leakage(SK_seed: bytes, prev_register: bytes | None = None,
                                    noise_std: float = 0.0, rng=None) -> list:
    """
    Simulates how SLotH hardware processes the SK.seed in a SINGLE cycle via a wide register.
    This minimizes the leakage window to just 1 clock cycle of state transition.

    The key is written into the full-width KECC_SKSD path in one cycle, so there is
    one leakage point: the Hamming distance between the old register contents and the
    key. With prev_register = None (register cleared to zero) this is HW(SK_seed).
    All n*8 key bits are summed into one number, so the attacker gets far less
    information per trace than in the CPU model. It is still not zero leakage;
    only masking (TI) removes the first-order dependency.
    """
    if prev_register is None:
        prev_register = bytes(len(SK_seed))
    transition = xor_bytes(prev_register, SK_seed)
    trace = [sum(hamming_weight(b) for b in transition)]
    return _add_noise(trace, noise_std, rng)


def simulate_ti_prf_leakage(shares: list, word_bytes: int = 4,
                            noise_std: float = 0.0, rng=None) -> list:
    """
    Simulates a Threshold Implementation: the key never exists unmasked, each share is
    processed separately, so each leakage point is HW(one word of one share).

    Because every share alone is uniformly random, the expected value of every
    point is the same for any key, so a first-order t-test (TVLA) finds nothing.
    Call refresh_shares() between PRF calls so shares are never reused.
    Trace layout: [share0 words..., share1 words..., share2 words...].
    """
    trace = []
    for share in shares:
        trace.extend(simulate_cpu_prf_leakage(share, word_bytes))
    return _add_noise(trace, noise_std, rng)


# =========================================================================
# TODO 4: Winternitz Chain Iteration (The "Autonomous Silicon" Logic)
# =========================================================================
def set_hash_address(ADRS: bytes, j: int) -> bytes:
    """
    Returns a copy of the 32-byte ADRS with its hash address set to j.
    FIPS 205 ADRS layout (SHAKE): layer(4) | tree(12) | type(4) | keypair(4) |
    chain(4) | hash(4), so the hash address is the last 4 bytes, big-endian.
    """
    return ADRS[:28] + j.to_bytes(4, 'big')


def winternitz_chain_F(PK_seed: bytes, ADRS: bytes, X_0: bytes, iterations: int, n: int,
                       start: int = 0) -> bytes:
    """
    Computes the Winternitz chain: X_j = F(PK.seed, ADRS, X_{j-1})
    Ties to: Lecture 6 (Stream Ciphers, iterative state updates / LFSR chaining).

    In software, the CPU must manage this loop. In SLotH, the hardware state machine
    autonomously feeds the output back into the input.

    Follows FIPS 205 Algorithm 5, chain(X, i, s, PK.seed, ADRS):
        for j = i .. i+s-1:
            ADRS.setHashAddress(j)
            X = F(PK.seed, ADRS, X)  = SHAKE256(PK.seed || ADRS || X, 8n)
    The hash address must change every step. Otherwise every link in the chain
    uses the same hash function, which weakens the security proof.

    'start' is the step the chain begins at. Signing runs from 0 for 'digit' steps;
    verification continues from 'digit' for (w-1-digit) steps. So
    chain(X, 0, a+b) == chain(chain(X, 0, a), start=a, b), which is how a verifier
    reaches the public key from a signature value.
    """
    if len(PK_seed) != n or len(X_0) != n:
        raise ValueError(f"PK.seed and X_0 must be n = {n} bytes.")
    if len(ADRS) != 32:
        raise ValueError(f"ADRS must be 32 bytes (got {len(ADRS)}).")

    X_current = X_0
    for j in range(start, start + iterations):
        adrs_j = set_hash_address(ADRS, j)
        X_current = hashlib.shake_256(PK_seed + adrs_j + X_current).digest(n)
    return X_current


# =========================================================================
# Test / Execution Block
# =========================================================================
if __name__ == "__main__":
    # Example parameters for SLH-DSA-SHAKE-128
    n = 16  # Security parameter / hash length in bytes
    PK_seed = os.urandom(n)
    SK_seed = os.urandom(n)
    ADRS = b'\x00' * 32  # 32-byte Address structure
    
    print("--- Testing TODO 1: Threshold Implementation ---")
    shares = split_secret_to_shares(SK_seed)
    # Verify: A ^ B ^ C should equal SK_seed
    reconstructed = xor_bytes(xor_bytes(shares[0], shares[1]), shares[2])
    print(f"Secret recovered correctly via GF(2) XOR? {reconstructed == SK_seed}")
    refreshed = refresh_shares(shares)
    print(f"Refreshed shares differ but still encode SK.seed? "
          f"{refreshed != shares and recombine_shares(refreshed) == SK_seed}\n")

    print("--- Testing TODO 2: PRF Message Formatting ---")
    msg = format_prf_message_shake(PK_seed, ADRS, SK_seed)
    print(f"Message length = {len(msg)} bytes (expected 2n + 32 = {2 * n + 32})")
    print(f"Layout PK.seed || ADRS || SK.seed correct? "
          f"{msg[:n] == PK_seed and msg[n:n + 32] == ADRS and msg[n + 32:] == SK_seed}")
    print(f"PRF output ({n} bytes): {prf_shake(PK_seed, ADRS, SK_seed).hex()}\n")

    print("--- Testing TODO 3: SCA Leakage Simulation ---")
    cpu_trace = simulate_cpu_prf_leakage(SK_seed)
    hw_trace = simulate_sloth_hardware_leakage(SK_seed)
    ti_trace = simulate_ti_prf_leakage(refresh_shares(shares))
    print(f"CPU Trace (Multi-cycle leakage points): {cpu_trace}")
    print(f"SLotH Trace (Single-cycle leakage point): {hw_trace}")
    print(f"TI Trace (per-share points, key never unmasked): {ti_trace}\n")

    print("--- Testing TODO 4: Winternitz Chain Iteration ---")
    w = 16                      # Winternitz parameter for SLH-DSA (chains have w-1 = 15 steps)
    X0 = prf_shake(PK_seed, ADRS, SK_seed)   # chain start = WOTS secret value from the PRF
    digit = 6                   # example message digit
    sig_val = winternitz_chain_F(PK_seed, ADRS, X0, digit, n)                    # signer
    pk_end = winternitz_chain_F(PK_seed, ADRS, X0, w - 1, n)                     # key generation
    verifier_end = winternitz_chain_F(PK_seed, ADRS, sig_val, w - 1 - digit, n, start=digit)
    print(f"0 iterations returns X_0? {winternitz_chain_F(PK_seed, ADRS, X0, 0, n) == X0}")
    print(f"Verifier completes chain from signature to public key? {verifier_end == pk_end}")
    print(f"Hash calls for one full chain: {w - 1} (SLotH runs these with no CPU involvement)\n")

    # Quick first-order check: mean of each point for a fixed key vs. random keys.
    # (Full Welch's t-test / TVLA is Phase 3; this is just a sanity check.)
    # Expected: CPU and SLotH both show a difference (both still leak HW of the
    # unmasked key; SLotH's single point just tells an attacker far less about
    # *which* bits are set). Only TI is ~0, i.e. no first-order leakage.
    rng = np.random.default_rng()
    N = 5000
    fixed_key = bytes(n)  # all-zero key: an extreme fixed class, makes leakage obvious
    keys = {"fixed": [fixed_key] * N, "random": [os.urandom(n) for _ in range(N)]}
    models = {
        "CPU": lambda k: simulate_cpu_prf_leakage(k, noise_std=2.0, rng=rng),
        "SLotH": lambda k: simulate_sloth_hardware_leakage(k, noise_std=2.0, rng=rng),
        "TI": lambda k: simulate_ti_prf_leakage(split_secret_to_shares(k), noise_std=2.0, rng=rng),
    }
    print(f"--- Fixed-vs-random mean difference per point ({N} noisy traces each) ---")
    for name, model in models.items():
        f = np.array([model(k) for k in keys["fixed"]])
        r = np.array([model(k) for k in keys["random"]])
        print(f"{name:6s} max |mean diff| = {np.max(np.abs(f.mean(0) - r.mean(0))):.2f}")
