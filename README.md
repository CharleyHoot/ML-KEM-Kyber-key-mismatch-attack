# ML-KEM-Kyber-key-mismatch-attack
kyber-key-mismatch-attack

This repository contains experimental implementations of key mismatch attacks against the Kyber family of KEMs, specifically targeting Kyber-512, Kyber-768, and Kyber-1024. The attack strategy follows the framework presented in the paper: "A Systematic Approach and Analysis of Key Mismatch Attacks on Lattice-Based NIST Candidate KEMs".

The project can be built using the provided Makefile, which compiles all source files and outputs the executables to the bin/ directory. For each experimental run, the attack is executed 1,000 times, and the results are logged to corresponding files stored in the results/ directory.

