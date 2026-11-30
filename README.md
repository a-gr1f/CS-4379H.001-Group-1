# CS-4379H.001-Group-1

**Paper Title:** Accelerating SLH-DSA by Two Orders of Magnitude with a Single Hash Unit 
by Markku-Juhani O. Saarinen | SoC Hub Research Centre, Tampere University, Finland

## Contributors
Tina Carter&#9;&#9;&#9;&#9;| a-gr1f
<br>Justin Williams&#9;&#9;| SeidaSecurity
<br>Adiyat Abubakirov&#9;| adiyat-abubakirov

## Repository Setup
The original paper and a link to it's git hub can be found in the `Papers\3` folder
Project setup files such as the [project proposal](#project_proposal) can be found in `Finished Assignments`
Our added functionality (code) is found in the `Code` file. 

## How to run this code

## Brief Code Explanation
Our code is extensively commented with detailed explanations of it's purpose and functionality (thank you Adiyat). For more details, please examine the code files.

`slh_fault_fuzzer.py` | SLH-DSA FAULT INJECTION FUZZER & FORGERY DEMONSTRATION

`slh_dsa_security_suite.py` | SLH-DSA FAULT INJECTION FUZZER & FORGERY DEMONSTRATION
<br/>This file creates a toy version of the SLH-DSA stack (FORS (Forest of Random Subsets) + WOTS (Winternitz One-Time Signature)+ + XMSS (eXtended Merkle Signature Scheme)) with:
1. A cryptographic core implementing the hash functions and tree structures.
  - smaller numbers for security inputs are used for simplicity in demonstration, for example hash-output-byte-length n = 16 rather than standard 32 bytes
  
  - Winternitz chain, signature length, and trees are defined and/or computed in accordance with standard
  - hashlib.shake_256 truncated to n bytes is used in place of more secure SHAKE256 or SHA2-256/512 hash functions for simplicity in demonstration
  - secret keys (public) is deterministically generated from master secret key (private) in accordance with standard
  - message is modified by a randomiser to prevent replay in accordance with standard
  - Message Digest Hash is created from randomiser, public key, and message in accordance with standard
      - MDH is digitised (binary → decimal) and then split into k indicies to select leaves from FORS tree and one index for selecting WOTS key pair (from XMSS leaf)


2. A fault injection engine that simulates hardware glitches (voltage/clock).
  - 

3. An attacker module that harvests leaked secret material from faulted signatures.


4. A forgery engine that creates existential forgeries using the leaked material.


5. Countermeasure benchmarks (redundancy, shuffling) to show mitigation strategies.

- 


<a id="project_proposal"></a>
## Project Proposal
`Reviewer` &#9;Task 1 (10 points) Write your own high-level overview (like a summary) of the key contributions of the paper that your team has picked (7 pts), then complete the AI Review Disagreement Table below against your review of your paper (3 pts). Write your review before reading the AI review.

`Student Researcher` &#9;Task 2 (5 points) Describe which specific topic from the paper you are investigating in further detail over the next two months and why you picked that topic? Describe how it ties to the topics that we have covered in the class? Which application areas can the idea that you have chosen to be applied to? Complete the AI Idea Appendix below and state whether your chosen topic came from your team or from the AI.

`Reproducibility Checker` &#9;Task 3: (5 points) As part of the final presentation, you will be required to demonstrate software for one idea presented in the paper or a new idea that you may have based on what you learned from the paper? For the project proposal phase, describe which idea you will be picking and how you plan on approaching this task? Name the AI coding assistant your team will use and describe how you will verify its output. Create your team’s AI_AUDIT (template provided) in your GitHub repository.

## Quanta Correspondent
Our presentation and notes can be found in `./Quanta Correspondent`, including our required graphic `file_name.png`.


## APPENDIX | AI Audit
See file `AI_AUDIT_Fall2026.md` for our detailed AI audit; an AI assistant provided three follow-up project ideas based on our chosen paper, we then labeled and justify each (feasible/already published/technically flawed/etc).

## Additional Citations
[1] L. Castelnovi, A. Martinelli, and T. Prest, "Grafting trees: A fault attack against the SPHINCS framework," in Post-Quantum Cryptography (PQCrypto 2018), ser. Lecture Notes in Computer Science, vol. 10786. Cham, Switzerland: Springer, 2018, pp. 165–184.
[2] A. Genêt, "On protecting SPHINCS+ against fault attacks," IACR Transactions on Cryptographic Hardware and Embedded Systems (TCHES), vol. 2023, no. 2, pp. 80–114, 2023.
[3] M.-J. O. Saarinen, "Accelerating SLH-DSA by two orders of magnitude with a single hash unit," Cryptology ePrint Archive, Paper 2024/367, 2024. [Online]. Available: https://eprint.iacr.org/2024/367

