# Post-quantum Bitcoin rollup research

> [!WARNING]
> Research experiment.

## Three research tracks

- [Small PQ STARKs for Bitcoin Rollup proofs](starks/README.md) studies how small a serialized STARK proof can be for a Bitcoin rollup inscription.
- [Efficient Bitcoin encoding for Garbled STARK verifiers](encoding/README.md) measures the Bitcoin block space needed to publish those proof bytes and recover their garbled-circuit input labels.
- [Efficient garbling of garbled STARK verifiers](garbling/README.md) studies the off-chain size of a garbled verifier, the time to generate it and the time to evaluate it.

The default [variable-composition Winternitz encoding](encoding/variable.md) budgets **29.55650 vB per serialized proof byte** in a full standard Assert. For **80,000 proof bytes**, the exact upper budget is **2,364,921 vB in 26 transactions**. This saves 170,200 vB compared with the earlier mirrored radix-101 layout. The verifier consumes one ordered stream of **640,000 authenticated 32-byte labels**.

Both new layouts keep the original SHA-256 chain sizes. The default hashes each raw opening to a full-width node before translation. Use `--method strict` to also check each raw opening’s 32-byte length in Script, at **30.71657 vB/B**. The dense converter and verifier still lack an end-to-end post-quantum security reduction. [Measurements and reproduction](encoding/README.md)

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
