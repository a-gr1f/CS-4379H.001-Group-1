# CS-4379H.001-Group-1

## Contributors
Tina Carter&#9;&#9;&#9;&#9;| a-gr1f
<br>Justin Williams&#9;&#9;| SeidaSecurity
<br>Adiyat Abubakirov&#9;| adiyat-abubakirov

## Paper
**Title:** Accelerating SLH-DSA by Two Orders of Magnitude with a Single Hash Unit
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

For simplicity in demonstration, we did not by default implement the complete size of SLH-DSA.
    - for example: hash-output-byte-length n = 16 rather than standard 32 bytes
    - for example: hashlib.shake_256 truncated to n bytes is used in place of more secure SHAKE256 or SHA2-256/512 hash functions

## Code
`Code/slh_dsa_security_suite.py`: PRF message formatting, Threshold Implementation (split / recombine / refresh shares), CPU vs SLotH vs TI leakage models, and the Winternitz chain.
<br/>`Code/slh_fault_fuzzer.py`: toy SLH-DSA with a fault-injection fuzzer (paper Sec. 6.5).


Run from the repository root (requires Python 3 and `numpy`):
```
python3 slh_dsa_security_suite.py demo
```
More detailed running instructions (i.e. for custom input values) can be found in the code file.

## Repository Setup
The original paper and a link to it's git hub can be found in the `Papers` folder
Project setup files such as the [project proposal](#project_proposal) and [quanta correspondent](#quanta) can be found in `Finished Assignments`
Our added functionality (code) is found in the `Code` file. 

<a id="project_proposal"></a>
## Project Proposal
Our detailed project proposal can be found in `./Finished_Assignments/Project Proposal/`

`Reviewer` &#9;Task 1 (10 points) Write your own high-level overview (like a summary) of the key contributions of the paper that your team has picked (7 pts), then complete the AI Review Disagreement Table below against your review of your paper (3 pts). Write your review before reading the AI review.

`Student Researcher` &#9;Task 2 (5 points) Describe which specific topic from the paper you are investigating in further detail over the next two months and why you picked that topic? Describe how it ties to the topics that we have covered in the class? Which application areas can the idea that you have chosen to be applied to? Complete the AI Idea Appendix below and state whether your chosen topic came from your team or from the AI.

`Reproducibility Checker` &#9;Task 3: (5 points) As part of the final presentation, you will be required to demonstrate software for one idea presented in the paper or a new idea that you may have based on what you learned from the paper? For the project proposal phase, describe which idea you will be picking and how you plan on approaching this task? Name the AI coding assistant your team will use and describe how you will verify its output. Create your team’s AI_AUDIT (template provided) in your GitHub repository.

<a id="quanta"></a>
## Quanta Correspondent
Our presentation and notes can be found in `./Finished_Assignments/Quanta Correspondent/`, including our required graphic `file_name.png`.


## APPENDIX | AI Audit
See file `AI_AUDIT_Fall2026.md` for our detailed AI audit; an AI assistant provided three follow-up project ideas based on our chosen paper, we then labeled and justify each (feasible/already published/technically flawed/etc).

<a id="reference"></a>
# Works Cited Section
[1] L. Castelnovi, A. Martinelli, and T. Prest, "Grafting trees: A fault attack against the SPHINCS framework," in Post-Quantum Cryptography (PQCrypto 2018), ser. Lecture Notes in Computer Science, vol. 10786. Cham, Switzerland: Springer, 2018, pp. 165–184.
<br/>[2] A. Genêt, "On protecting SPHINCS+ against fault attacks," IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES), vol. 2023, no. 2, pp. 80–114, 2023.
<br/>[3] M.-J. O. Saarinen, "Accelerating SLH-DSA by two orders of magnitude with a single hash unit," Cryptology ePrint Archive, Paper 2024/367, 2024. [Online]. Available: https://eprint.iacr.org/2024/367
