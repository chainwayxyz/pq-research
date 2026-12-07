# Post-quantum Bitcoin rollup research

> [!WARNING]
> Research experiment.

## Three research tracks

- [Small PQ STARKs for Bitcoin Rollup proofs](starks/README.md) studies how small a serialized STARK proof can be for a Bitcoin rollup inscription.
- [Efficient Bitcoin encoding for Garbled STARK verifiers](encoding/README.md) measures the Bitcoin block space needed to publish those proof bytes and recover their garbled-circuit input labels.
- [Efficient garbling of garbled STARK verifiers](garbling/README.md) studies the off-chain size of a garbled verifier, the time to generate it and the time to evaluate it.

Our best full-transaction rate is **31.68353 vB per serialized proof byte** with mirrored radix-101 Winternitz. An **80 kB proof (80,000 bytes)** costs approximately **2.535 million vB**, or **about two and a half Bitcoin blocks**. The Rust calculator budgets **27 standard Assert transactions and at most 2,535,121 vB**. The garbled verifier consumes one ordered stream of **640,000 input labels** across those transactions. The last slot carries exactly the remaining proof bits. [Measurements and reproduction](encoding/README.md)

```sh
cargo run --release --locked -- size 80000
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
