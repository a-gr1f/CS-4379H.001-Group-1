# CS-4379H.001-Group-1

**Paper Title:** Accelerating SLH-DSA by Two Orders of Magnitude with a Single Hash Unit  
**Author:** Markku-Juhani O. Saarinen | SoC Hub Research Centre, Tampere University, Finland

## Contributors
| Name | GitHub Nickname |
| :--- | :--- |
| Tina Carter | a-gr1f |
| Justin Williams | SeidaSecurity |
| Adiyat Abubakirov | adiyat-abubakirov |

## Repository Structure
- `AI_AUDIT/` contains `AI_AUDIT_Fall2026.md` (our team AI verification log).
- `Code/` contains the project code.
- `Finished_Assignments/` contains folders of finished assignments.
- `Works_Cited_Folder/` contains folders of cited papers.

## How to clone, build and deploy (no compiler, no external packages)
1. Clone the repository:
git clone https://github.com/a-gr1f/CS-4379H.001-Group-1.git
cd CS-4379H.001-Group-1/Code

2. Run the demo:
python3 slh_fault_fuzzer.py demo
(or: python3 slh_dsa_security_suite.py demo)

**Requirements:** Python 3.9+ and the standard library ONLY (`argparse`, `hashlib`, `json`, `math`, `os`, `random`, `time`, `collections`, `dataclasses`, `typing`). More detailed running instructions (i.e. for custom input values) can be found in the code file.

## Commit and Formatting Guidelines
- `text` files and changes (e.g. `.pdf`, `.txt`, and `.md` such as README) can be committed directly to `main`.
- `images` and other non-code files used in text files can be committed directly to `main`.
- `code` changes **must** be committed in a `development branch` that is **specific** to that code's/commit's purpose/function.
- `development branch` once **fully functional** on-top of the most recent version of `main` can be merged.

<a id="project_proposal"></a>
## Project Proposal
Our detailed project proposal can be found in `./Finished_Assignments/Project_Proposal/`

<a id="quanta"></a>
## Quanta Correspondent
Our presentation and notes can be found in `./Finished_Assignments/Quanta Correspondent/`, including our required graphic `file_name.png`.

## AI Audit
**AI Audit:** See file `AI_AUDIT_Fall2026.md` for our detailed AI audit; an AI assistant provided three follow-up project ideas based on our chosen paper, we then labeled and justified each (feasible/already published/technically flawed/etc).

## Functionality Scope (What Works and What Does Not)

### What Works (Final Version)
- Logic level fault simulation The logic level fault simulation has been set-up to accurately represent the voltage and clock glitch effect (bit-flips and index shift) algorithmic impact for the SLH DSA Standard (FIPS 205).
- Using the SCA TVLA framework, we mathematically demonstrate the Hamming Weight leakage due to the CPU execution of the Pseudorandom Function (PRF) as compared to the single-cycle hardware load of SLotH via Welch's t-test.
- Existential forgery We demonstrate how the leakage of FORS leaves from faulted signatures allows for an Existential forgery without retrieving the master secret key.
- Automated reports The simulator may automate and improve its exports by automatically generating statistical TVLA reports to timestamped JSON files in the `Results/` directory.

### What Does NOT Work (Out of Scope)
- At the transistor level, voltage simulation: The project employs Logical Fault Simulation, as opposed to SPICE or circuit-level voltage drop modeling. The goal is data corruption, not the modelling of actual electricity.
- If it were real hardware: The whole suite is purely Python, and there's no actual oscilloscope connection or real FPGA like a ChipWhisperer.
- Full FIPS 205 parameter sets: The FIA fuzzer uses the small (n=16, h=2) parameter set to prove the attack in seconds. It doesn't run the full 128s/128f parameter set, which would probably take hours in pure Python.

## Test and Demo Data
- **Reproducibility:** All data needed to reproduce our results is generated deterministically by the scripts themselves (fixed seeds: `b"demo-seed"`, `b"fuzzer-seed"`, `seed=1`). 
- **No External Dependencies:** No external dataset, secret keys, or hardware is required. 
- **Instructor Verification:** An instructor can run the following command and reproduce the exact printed numbers and the exact forged message shown in class:
python3 slh_fault_fuzzer.py demo

<a id="reference"></a>
# Works Cited Section
[1] L. Castelnovi, A. Martinelli, and T. Prest, "Grafting trees: A fault attack against the SPHINCS framework," in *Post-Quantum Cryptography (PQCrypto 2018)*, ser. Lecture Notes in Computer Science, vol. 10786. Cham, Switzerland: Springer, 2018, pp. 165–184.  
[2] A. Genêt, "On protecting SPHINCS+ against fault attacks," *IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES)*, vol. 2023, no. 2, pp. 80–114, 2023.  
[3] M.-J. O. Saarinen, "Accelerating SLH-DSA by two orders of magnitude with a single hash unit," *Cryptology ePrint Archive*, Paper 2024/367, 2024. [Online]. Available: https://eprint.iacr.org/2024/367
