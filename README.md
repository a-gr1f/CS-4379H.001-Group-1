# CS-4379H.001-Group-1

**Paper Title:** Accelerating SLH-DSA by Two Orders of Magnitude with a Single Hash Unit 
by Markku-Juhani O. Saarinen | SoC Hub Research Centre, Tampere University, Finland

## Contributors
Tina Carter&#9;&#9;&#9;&#9;| a-gr1f
<br>Justin Williams&#9;&#9;| SeidaSecurity
<br>Adiyat Abubakirov&#9;| adiyat-abubakirov

## Structure
- `AI_AUDIT/` contains `AI_AUDIT_Fall2026.md`.
- `Code/` contains the project code.
- `Finished/` contains folders of finished assignments.
- `Works_Cited_Folder/` contains folders of cited papers.

## 🛠️ Installation & Deployment

### Prerequisites
- Python 3.9 or higher
- `numpy` and `scipy` libraries

### Clone & Setup
```bash
git clone https://github.com/a-gr1f/CS-4379H.001-Group-1.git
```

### Install dependencies
```bash
pipx/pip install numpy scipy
```



## Functionality & Limitations (Scope of the Project)
### What Works (Final Version)

- Logic fault simulation, voltage/clock glitch equivalents (i.e. Bit flip, index offset) for the SLH-DSA Standard (FIPS 205).
- SCA TVLA Framework: Implements Welch's t-test to mathematically confirm Hamming Weight leakage of CPU based PRF execution versus SLotH's single-cycle hardware load.
- Existential forgery: Obtain FORS leaves leaked in faulty signatures and perform existential forgery without the master key.
- The simulator automates statistical TVLA data gathering and dumps them into timestamped JSON files located in a Results/ directory.

### What Does NOT Work (Out of Scope)

- Transistor-Level Voltage Simulation: The simulation employs Logical Fault Simulation and does not utilize SPICE or perform voltage drop modelling on a transistor or gate level. The simulations are aimed at data corruption rather than electrical phenomena.
- Physical Hardware Execution: All the scripts execute in Python and there is no hardware such as a physical oscilloscope or FPGA board (e.g. ChipWhisperer board) involved.
- Full FIPS 205 Parameter Sets: In order to demonstrate attack semantics in seconds, the FIA fuzzer uses toy (n=16, h=2) parameters. Full 128s/128f standard parameter sets are not run, probably requiring several hours in pure Python.


## APPENDIX | AI Audit
See file `AI_AUDIT_Fall2026.md` for our detailed AI audit; an AI assistant provided three follow-up project ideas based on our chosen paper, we then labeled and justify each (feasible/already published/technically flawed/etc).

# Works Cited Section
[1] L. Castelnovi, A. Martinelli, and T. Prest, "Grafting trees: A fault attack against the SPHINCS framework," in Post-Quantum Cryptography (PQCrypto 2018), ser. Lecture Notes in Computer Science, vol. 10786. Cham, Switzerland: Springer, 2018, pp. 165–184.
[2] A. Genêt, "On protecting SPHINCS+ against fault attacks," IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES), vol. 2023, no. 2, pp. 80–114, 2023.
[3] M.-J. O. Saarinen, "Accelerating SLH-DSA by two orders of magnitude with a single hash unit," Cryptology ePrint Archive, Paper 2024/367, 2024. [Online]. Available: https://eprint.iacr.org/2024/367
