# Efficient garbling of garbled STARK verifiers

This track measures public garbled-verifier bytes per copy, time to generate those tables and time to evaluate the proof. GOAT reports **175.4 million non-free gates** and **2.81 GB of verifier tables** for its narrow recursive verifier. Its input translation adds **953,151,840 B** per verifier input-key set. The paper uses 128-bit garbling labels and discusses quantum search in Table 7. [GOAT §§4–6 and Appendix A.4](https://eprint.iacr.org/2026/2877)

The input interface is one 32-byte active label per serialized proof bit, most-significant bit first within each byte. For an 80,000-byte proof, the evaluator consumes **640,000 labels / 20,480,000 B** across 26 standard variable-composition Asserts. The public input converters add 21,243,578,336 bytes per copy, including the 676-bit final slot. Each funded slot binds its proof-bit offset and exact length. The Rust replay can write the resulting label stream in that order, even when transactions confirm in a different order. [Rust replay](../encoding/winternitz/src/replay.rs)

The Rust converter benchmarks measure setup and evaluation through authentication of the input labels. A benchmark for the complete garbled STARK verifier must also charge the gates that consume those labels and verify the proof. [Converter sizes, Rust timings and commands](../encoding/README.md)
