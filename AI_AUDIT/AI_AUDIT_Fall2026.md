# AI_AUDIT — Team AI Verification Log

CS 4379H Cryptography, Fall 2026

**Group #: 1**
| Full Name | GitHub nickname |
| -------------- | --------------- |
| Tina Carter | a-gr1f |
| Adiyat Abubakirov | adiyat-abubakirov |
| Justin Williams | SeidaSecurity |


**Paper:** Accelerating SLH-DSA by Two Orders of Magnitude with a Single Hash Unit (2nd paper on recommended list)

**AI assistant(s) used (name and version, e.g., "ChatGPT (GPT-5), Claude (Sonnet 5)"):** Qwen3.7-Plus Deep Think, Copilot Deep Think, GPT-5.6 Sol Deep Think, Deepseek Deep Think, Claude (Opus 5.5) via Claude Code.

## How to use this log

AI use in this project is required, not banned. Every AI output your team relies on (a claim you repeat, a citation you include, code you commit, an idea you adopt) must appear here as one row, whether or not it turned out to be correct. You do not need to log throwaway drafts or outputs you discarded without using.

One log per team, kept in the root of your GitHub repository and updated as you work, not reconstructed at the end. Commit history should show it growing over the semester. The completeness and honesty of this log is graded under Project Code; catching an AI error earns credit, hiding one costs it.

## Categories

| Code | Category |
|------|----------|
| FC | Fabricated citation (paper, author, or venue that does not exist or does not say what was claimed) |
| NA | Nonexistent API or function (library, method, flag, or parameter that does not exist) |
| MR | Misstated result (real source, but the number, finding, or claim is wrong) |
| CW | Code runs but is wrong (executes without error, output is incorrect) |
| OC | Overclaim (true in a narrow case, stated as general) |
| OK | Verified correct (the output survived verification) |

## Log

*Role is one of: Reviewer, Archaeologist, Student Researcher, Reproducibility Checker, Quanta Correspondent. Add rows as needed.*

| # | Date | Role | What the AI claimed or produced (short quote or summary) | Category | Verified? (yes / no / partially) | How you checked it (source, test, experiment) | Team member |
|---|------|------|----------------------------------------------------------|----------|----------------------------------|------------------------------------------------|-------------|
| 1 | 10/04 | Reviewer | Accelerating hash functions alone is insufficient and that optimizing SLH-DSA-specific operations can produce much greater performance improvements. | OK | yes | The top-line on this page summarizes the main point of the paper. The first part of the paper (Section 1.1) explicitly states "It seems probable that in hardware a general-purpose hash accelerator can rapidly increase the performance of an SLH-DSA implementation (by about a factor of 10)." And, there is good reason to believe that a "second order of magnitude" (100) speed-up can be achieved by offloading the SLH-DSA-specific Winternitz iteration. | Adiyat Abubakirov |
| 2 | 10/04 | Reviewer | Highlight "300x faster than unaccelerated microcontrollers" as the primary performance achievement. | OC | yes | The central comparative argument of the paper might not be addressed by the AI. Abstract and Section 1.1 both suggest generic hash accelerators usually yield a tenfold speedup. But the main academic contribution seems to be achieving a second order of magnitude (100x) speedup over other RoT hash accelerators through algorithm-hardware co-design and the claim in Section 7 that SLH-DSA "s" verification outperforms ECDSA/Dilithium. | Adiyat Abubakirov |
| 3 | 10/04 | Reviewer | Protection against fault-injection attacks remains necessary future work. | FC | yes | Like Copilot, it is also a superficial reading. While the Authors acknowledge the potential project of FI protection in Section 6.5, the AI seems to fail to contextualize it at least in terms of architecture. The authors list out a complete plan of how this can be achieved by instantiate two or more copies of SLotH redundantly and the small size of the system makes this anticipated mitigation plausible. | Adiyat Abubakirov |
| 4 | 10/04 | Reviewer | The lack of fault-injection countermeasures is an important limitation that should be addressed before the accelerator is used in security-critical environments. | OC | yes | Probably the AI interprets it as a benign "missing feature" defect, but as Section 6.5 clarifies in no uncertain terms, SLH-DSA is vulnerable to faults - a faulted signature still proves correct, so naive safeguards do not suffice. This is correctly recognised by the authors: traditional protection requires duplicate (or redundant) hardware, which is entirely feasible for the 155KGE area of SLotH, and has just been planned as future work, rather than omitted. | Adiyat Abubakirov |
| 5 | 10/04 | Student Researcher | Software Simulation of Fault-Tolerant SLH-DSA Signing | FC | yes | Additionally, software cannot reliably emulate physical fault attack techniques, such as instruction skipping or voltage glitches. Clearly, the document states that basic post-signing verification won't work for such hardware faults. | Adiyat Abubakirov |
| 6 | 10/04 | Student Researcher | Secure Boot Simulator Using SLH-DSA | OK | yes | For this reason, this software project is both useful and feasible, by simply using the core use case illustrated in the paper with open-source SLH-DSA implementations without the required hardware. | Adiyat Abubakirov|
| 7 | 10/04 | Student Researcher | Comparing SLH-DSA Parameter Sets | OK | yes | All 12 parameter sets' performance, key sizes, and signature sizes are all explicitly compared in the paper with a detailed quantitative analysis and tables, making a software dashboard more of a data visualization than a total new dataset. | Adiyat Abubakirov |
| 8 | 11/27 | Reproducibility Checker | Claude (Opus 5.5) implemented TODOs 1–3 in `Code/slh_dsa_prf_simulator.py`: (1) Threshold Implementation — `split_secret_to_shares` (d−1 random masks, last share = secret ⊕ masks), `recombine_shares`, `refresh_shares`; (2) PRF message formatting — `format_prf_message_shake` = PK.seed ‖ ADRS ‖ SK.seed (2n+32 bytes) and `prf_shake` = SHAKE256(msg, 8n); (3) leakage models — CPU (HW per 32-bit word), SLotH (single-cycle Hamming distance of the KECC_SKSD load), TI (HW per word of each share), with optional Gaussian noise. Also claimed that SLotH single-cycle loading alone still shows first-order leakage in a fixed-vs-random test and only TI removes it. | OK |Yes (Verified) |smoke test using pytest and comparison to paper trace | Justin Williams |
| 9 | 11/30 | Reproducibility Checker | Claude (Opus 5.5) implemented TODO 4 in `Code/slh_dsa_prf_simulator.py`: `winternitz_chain_F` following FIPS 205 Algorithm 5 — each step sets the ADRS hash address to j (last 4 bytes, big-endian, via new helper `set_hash_address`) and computes X = SHAKE256(PK.seed ‖ ADRS ‖ X) truncated to n bytes; added a `start` parameter so a verifier can continue a chain from the signed digit to w−1. Claimed the original stub's fixed ADRS was non-standard because the hash address must change every step. | OK |Yes(Verified) |tested against stading codebase | Justin Williams |
| 10 | 11/28 | Archaeologist | "SLotH is a pure software implementation of SLH-DSA that can be directly modified in Python to test fault injection countermeasures." | MR | yes | Read Section 3 ("Hardware Architecture") of the SLotH paper, which explicitly states SLotH is a Verilog-based hardware accelerator for FPGAs/ASICs, not a software library. | Adiyat Abubakirov |
| 11 | 11/28 | Archaeologist | "Post-signing verification is a highly effective countermeasure against fault injection in SLH-DSA because the verifier will catch any corrupted signatures." | MR | yes | Read Section 2.3 and 6.5 of the SLotH paper, which explicitly state that "faulted signatures often pass verification, so post-signing verification is not an effective countermeasure." | Adiyat Abubakirov |
| 12 | 10/4 | Quanta Correspondent | "The SLH-DSA standard requires a 32-byte hash output length (n) for Category 1 (128-bit) security." | MR | yes | Checked Table 1 in the SLotH paper (and FIPS 205), which shows that for Category 1 (128s/128f), the security parameter n is 16 bytes (128 bits). 32 bytes is for Category 5. | Adiyat Abubakirov |
| 11 | 10/5 | Quanta Correspondent | "The SCA simulator should model CPU power leakage by calculating the Hamming Weight of the entire 256-bit SK.seed at once, as that is how a standard microcontroller processes it." | MR | yes | Reviewed Lecture 3/4 on CPU architecture and Section 6.1 of the paper. A 32-bit RISC-V CPU processes a 256-bit key in 8 separate 32-bit word loads, creating multiple leakage points. Modeling it as a single 256-bit load incorrectly applies the SLotH hardware model to the vulnerable CPU model. | Adiyat Abubakirov |

## End-of-semester summary (fill in before the final demo)

- Total AI outputs logged: 13
- Verified correct: 5
- Failed verification: 8

### The two most consequential AI failures (present these in Task 6, lessons learned)

**Failure 1:** An AI system has suggested undertaking the "Software Emulation of a Fault-Tolerant SLH-DSA Signing" project on the basis that software can easily emulate the injection of faults through voltage glitches and instruction skips. This sort of misguided premise that conflates physical and logical fault injection boundaries would likely have enticed the AI into carrying out a futile endeavour had it not been stopped in time.

**Failure 2:** AI held the belief that SLotH is a "software only implementation of SLH-DSA that can be edited directly in Python." The belief possibly stems from a misunderstanding of the paper which focuses on a Verilog hardware implementation of the acceleration, making it difficult for the team to fully comprehend the benefit of the hardware design and its interfacing with the software.

### Which verification habit saved your team the most time?
Analysing the primary sources, notably the SLotH paper, the FIPS 205 standard and the course resources (e.g. CPU architecture Lectures 3 and 4), is useful for verifying AI generated assertions. "Trust, but verify against the primary PDF" is therefore appropriate.
