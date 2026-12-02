# CS-4379H.001-Group-1

**Paper Title:** Accelerating SLH-DSA by Two Orders of Magnitude with a Single Hash Unit  
**Author:** Markku-Juhani O. Saarinen | SoC Hub Research Centre, Tampere University, Finland

## Contributors

| Name              | GitHub Nickname   |
| :---------------- | :---------------- |
| Tina Carter       | a-gr1f            |
| Justin Williams   | SeidaSecurity     |
| Adiyat Abubakirov | adiyat-abubakirov |

## Structure

- `AI_AUDIT/` contains `AI_AUDIT_Fall2026.md` (our team AI verification log).
- `Code/` contains the project code.
- `Finished/` contains folders of finished assignments.
- `Works_Cited_Folder/` contains folders of cited papers.

## Prerequisites & Requirements

- **Python Version:** Python 3.9 or higher.
- **Dependencies:** numpy, scipy. The script uses the Python Standard Library exclusively (`argparse`, `hashlib`, `json`, `math`, `os`, `random`, `time`, `collections`, `dataclasses`, `typing`).
- **Hardware:** None. No FPGA, oscilloscope, or specialized hardware is required.
- **Network:** None. No internet connection or API keys are needed to run the simulations.

- Building dependencies:

```bash
# either using pip or pipx

# pipx
pipx install numpy scipy

# pip
python3 -m venv .venv # Create the virtual environment

#Activate the environment
source .venv/bin/activate # macOS/Linux
.venv\Scripts\activate # Windows

python -m pip install numpy scipy
```

## How to Clone, Build, and Deploy

1. Open your terminal or command prompt.
2. Clone the repository and navigate to the Code directory:

```bash
git clone https://github.com/a-gr1f/CS-4379H.001-Group-1.git
cd CS-4379H.001-Group-1/Code
```

3. Run the ultimate suite script:

```bash
python3 slh_dsa_ultimate_suite.py --help
```

## Usage & Deploy Examples

The script is a unified command-line tool.

1. Use the `--help` flag for the full guide:

```bash
python3 slh_dsa_ultimate_suite.py --help
```

2. Run the Side-Channel Analysis (SCA) TVLA Simulation:

```bash
python3 slh_dsa_ultimate_suite.py sca --traces 1000
```

_Result:_ Saves TVLA t-test statistics to Results/sca_results.json.

3. Run the Fault Injection Attack (FIA) Forgery Demo:

```bash
python3 slh_dsa_ultimate_suite.py fia demo
```

_Result:_ Walks through a step-by-step existential forgery in the terminal.

4. Run the Full Statistical Fuzzing Campaign:

```bash
python3 slh_dsa_ultimate_suite.py fia fuzz --trials 500 --model random --rate 0.05
```

_Result:_ Saves fuzzing statistics to Results/fia_fuzz_results.json.

5. Run the defense benchmark:

```bash
python3 slh_dsa_ultimate_suite.py fia defense -n 120
```

_Result:_ Saves fuzzing statistics to Results/fia_fuzz_results.json.

6. Run Everything and Export All Data:

```bash
python3 slh_dsa_ultimate_suite.py all --json final_report_data.json
```

_Result:_ Runs SCA and FIA modules, saving all JSON outputs to the Results/ directory.

## Functionality Scope (What Works and What Does Not)

### What Works (Final Version)

- The research performed accurate simulation of voltage and clock glitches' algorithmic effects (bit flips, index shifts, etc.) on the FIPS 205 SLH-DSA.
- SCA TVLA Framework: By applying the Welch's t-test, this study mathematically validates that the leakage of Hamming Weight during the CPU-based pseudorandom function computation is more significant than that of a single cycle hardware load in SLotH.
- As shown by our results, once a faulted signature with some compromised FORS leaves is available, a valid forgery can be produced without recovering the master key.
- Our fault simulator automatically and conveniently outputs the TVLA and FIA results in timestamped JSON files in the `Results/` directory.

### What Does NOT Work (Out of Scope)

- Rather than simulating a drop in voltage in SPICE at the transistor level, this project is simulating logical faults. That is to say that the goal is to simulate corrupted data as opposed to voltage.
- Real Hardware: The python script can be run standalone without the need for access to real hardware (such as an FPGA board, an oscilloscope, or Chip Whpper hardware in general).
- Complete FIPS 205 Parameter Sets: The F I A fuzzer employs "toy" parameters (n=16, h=2) that show the attack semantics in a few seconds; it is not running the full 128 s / 128 f parameter sets from the standard, which in pure Python, would take probably several hours.

## Test and Demo Data

- All data contributing to the results can be generated deterministically with the three seeds b"demo-seed", b"fuzzer-seed", seed=1 from the provided script.
- The approach does not use additional datasets, secret keys, or special hardware.
- For instructors who want to reproduce the exact outputs and the forged message from the in-class demonstration, they can just run the command below.

```bash
  python3 slh_dsa_ultimate_suite.py fia demo
```

<a id="reference"></a>

# Works Cited Section

[1] L. Castelnovi, A. Martinelli, and T. Prest, "Grafting trees: A fault attack against the SPHINCS framework," in _Post-Quantum Cryptography (PQCrypto 2018)_, ser. Lecture Notes in Computer Science, vol. 10786. Cham, Switzerland: Springer, 2018, pp. 165–184. [Online]. Available: https://eprint.iacr.org/2018/102.pdf
<br/>[2] A. Genêt, "On protecting SPHINCS+ against fault attacks," _IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES)_, vol. 2023, no. 2, pp. 80–114, 2023. [Online]. Available: https://tches.iacr.org/index.php/TCHES/article/download/10278/9726/9149
<br/>[3] M.-J. O. Saarinen, "Accelerating SLH-DSA by two orders of magnitude with a single hash unit," _Cryptology ePrint Archive_, Paper 2024/367, 2024. [Online]. Available: https://eprint.iacr.org/2024/367
