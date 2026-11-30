# CS-4379H.001-Group-1

## Paper
**Title:** Accelerating SLH-DSA by Two Orders of Magnitude with a Single Hash Unit [1].
<br/>**Author:** Markku-Juhani O. Saarinen | SoC Hub Research Centre, Tampere University, Finland
<br/>**Paper repository (SLotH):** https://github.com/slh-dsa/sloth
<br/>A copy of the paper is in `./Paper/2024-367.pdf`; full reference at the [bottom of this page](#reference).

## Our Focus: SK.seed Side-Channel Leakage in SLH-DSA
SLH-DSA (FIPS 205) is a post-quantum signature scheme built entirely from hash functions. The paper shows that while the math is secure, a normal CPU implementation leaks the master secret `SK.seed` through power consumption, because `SK.seed` goes through the PRF thousands of times per signature (paper Sec. 6.1, Fig. 6). The paper's fix is hardware: load the key in a single cycle, and protect the Keccak core with a 3-share Threshold Implementation (TI), confirmed with a 100,000-trace TVLA (Sec. 6.2).

We don't have the FPGA board and oscilloscope, so we **simulate** this leakage in Python and compare three designs:

| Mode | How the key is handled | Leakage |
|------|------------------------|---------|
| CPU | Loaded 4 bytes at a time: 4 power readings per PRF call | Leaks a lot (attackable piece by piece) |
| SLotH | Loaded all at once: 1 power reading | Leaks less, but still leaks |
| TI (masked) | Split into 3 random shares, `K = K_A ⊕ K_B ⊕ K_C`, key never handled directly | No first-order leakage |

Power is modeled as the Hamming weight (number of 1 bits) of the data handled, plus Gaussian noise.

## Code
`Code/slh_dsa_prf_simulator.py`: PRF message formatting, Threshold Implementation (split / recombine / refresh shares), CPU vs SLotH vs TI leakage models, and the Winternitz chain.
<br/>`Code/slh_dsa_security_suite.py`: toy SLH-DSA with a fault-injection fuzzer (paper Sec. 6.5).

Run from the repository root (requires Python 3 and `numpy`):
```
python Code/slh_dsa_prf_simulator.py
```
>>>>>>> 679b4a91c80a178df0122536db04474f1863eb15

## Contributors

Tina Carter&#9;&#9;&#9;&#9;| a-gr1f
<br>Justin Williams&#9;&#9;| SeidaSecurity
<br>Adiyat Abubakirov&#9;| adiyat-abubakirov

## Structure

```text
  AI_AUDIT/        contains AI_AUDIT_Fall2026.md (our team AI verification log)
  Code/            contains the two runnable Python scripts + Results/ output
  Finished_Assignments/        contains folders of finished assignments
  Works_Cited_Folder/ contains folders of cited papers

```

## How to clone, build and deploy (no compiler, no external packages)

```bash
git clone https://github.com/<your-org>/CS-4379H.001-Group-1.git
cd CS-4379H.001-Group-1/Code
python3 slh_fault_fuzzer.py demo

```

- Requirements: Python 3.9+ and the standard library ONLY (argparse, hashlib, json, math, os, random, time, collections, dataclasses, typing).
- There is no build step, no pip install, no hardware, no network. The scripts are self-contained and self-testing.

## what the application does (works)

- Implements a toy FIPS-205 SLH-DSA stack (FORS + WOTS+ + XMSS) in pure
  Python using SHAKE256, matching Fig. 1 of the paper.
- Injects LOGICAL faults (bitflip, zero_word, random_word, skip_iter,
  index_shift) at named hook points inside the signing routine.
- Demonstrates the paper's Section 6.5 finding: faulted FORS signatures
  STILL VERIFY yet leak secret leaves; harvested leaves enable an
  EXISTENTIAL FORGERY of a different message without the master key.
- Benchmarks countermeasures (post-sign verification, redundant signing,
  control-flow shuffling) with detection-rate and time-overhead stats.
- Exports all statistics to JSON (results.json / Results/ folder).

## what it does not do (out of scope)

- it does not simulate transistor-level voltage or em physics (no spice).
  We model the ALGORITHMIC consequence of a glitch, which is the accepted
  methodology in the cryptographic-hardware literature.
- It does NOT run on physical FPGA/oscilloscope hardware; it is a software
  crash-test lab.
- It uses TOY parameters (n=16, h=2, a=4, k=4) so a full attack+forge runs
  in seconds. It does NOT execute the full 12 FIPS-205 parameter sets
  (those would take hours in pure Python).

## test / demo data

- All data needed to reproduce our results is generated deterministically by the scripts themselves (fixed seeds: b"demo-seed", b"fuzzer-seed", seed=1).
- No external dataset, no secret, no hardware is required. An instructor can run any command below and reproduce the exact printed numbers and the exact forged message:

```bash
     python3 slh_fault_fuzzer.py demo
     python3 slh_fault_fuzzer.py fuzz -n 500 --model random --rate 0.05
     python3 slh_fault_fuzzer.py attack --tries 400000
     python3 slh_fault_fuzzer.py defense -n 120
     python3 slh_fault_fuzzer.py all --json results.json
```

## Commit and Formatting Guidelines

`text` files and changes (e.g. .pdf and .txt and .md) such as README can be committed directly to `main`
<br/>`images` and other non-code files used in **text** files (e.g. that are not accessed by code files) can be committed directly to `main`
<br/>`code` changes **must** be committed in a `development branch` that is **specific** to that code's/commit's purpose/function

<br/>`development branch` once **fully functional** on-top of the most recent version of `main` can be ELEPHANT: commit style preference TBDiscussed

## Project Proposal

Our detailed project proposal can be found in `./Finished_Assignments/Project_Proposal/`

`Reviewer` &#9;Task 1 (10 points) Write your own high-level overview (like a summary) of the key contributions of the paper that your team has picked (7 pts), then complete the AI Review Disagreement Table below against your review of your paper (3 pts). Write your review before reading the AI review.

`Student Researcher` &#9;Task 2 (5 points) Describe which specific topic from the paper you are investigating in further detail over the next two months and why you picked that topic? Describe how it ties to the topics that we have covered in the class? Which application areas can the idea that you have chosen to be applied to? Complete the AI Idea Appendix below and state whether your chosen topic came from your team or from the AI.

`Reproducibility Checker` &#9;Task 3: (5 points) As part of the final presentation, you will be required to demonstrate software for one idea presented in the paper or a new idea that you may have based on what you learned from the paper? For the project proposal phase, describe which idea you will be picking and how you plan on approaching this task? Name the AI coding assistant your team will use and describe how you will verify its output. Create your team’s AI_AUDIT (template provided) in your GitHub repository.

## Quanta Correspondent

Our presentation and notes can be found in `./Finished_Assignments/Quanta Correspondent/`, including our required graphic `file_name.png`.

## APPENDIX | AI Audit

See file `AI_AUDIT_Fall2026.md` for our detailed AI audit; an AI assistant provided three follow-up project ideas based on our chosen paper, we then labeled and justify each (feasible/already published/technically flawed/etc).

# Works Cited Section

[1] L. Castelnovi, A. Martinelli, and T. Prest, "Grafting trees: A fault attack against the SPHINCS framework," in Post-Quantum Cryptography (PQCrypto 2018), ser. Lecture Notes in Computer Science, vol. 10786. Cham, Switzerland: Springer, 2018, pp. 165–184.
[2] A. Genêt, "On protecting SPHINCS+ against fault attacks," IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES), vol. 2023, no. 2, pp. 80–114, 2023.
[3] M.-J. O. Saarinen, "Accelerating SLH-DSA by two orders of magnitude with a single hash unit," Cryptology ePrint Archive, Paper 2024/367, 2024. [Online]. Available: https://eprint.iacr.org/2024/367
