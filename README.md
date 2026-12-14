# Post-quantum Bitcoin rollup research

> [!WARNING]
> Research experiment.

## Three research tracks

- [Small PQ STARKs for Bitcoin Rollup proofs](starks/README.md) studies how small a serialized STARK proof can be for a Bitcoin rollup inscription.
- [Efficient Bitcoin encoding for Garbled STARK verifiers](encoding/README.md) measures the Bitcoin block space needed to publish those proof bytes and recover their garbled-circuit input labels.
- [Efficient garbling of garbled STARK verifiers](garbling/README.md) studies the off-chain size of a garbled verifier, the time to generate it and the time to evaluate it.

For 80,000 proof bytes the opt-in [direct lookup](encoding/sealed-direct.md) budgets **4.881875 vB/B** and the [staged Winternitz method](encoding/sealed.md) budgets **9.310775 vB/B**. Both publish the encrypted openings first. Bitcoin checks a strict Winternitz release and the evaluator checks each proof opening offchain. Use the single-stage layouts below when Script must enforce every proof opening.

The default [compact Winternitz encoding](encoding/compact.md) budgets **29.35075 vB per original proof byte** in a full standard Assert. For **80,000 proof bytes**, the upper budget is **2,348,428 vB in 25 transactions**. Bitcoin Core 32.1 confirmed a counter of that length in **2,317,244 vB**. The offchain converter recovers one ordered stream of **640,000 authenticated 32-byte labels**.

Full slots retain the original 382 independent SHA-256 chains, each 100 steps long. Use `--method compact-strict` for explicit 32-byte raw witness checks in Script at **30.50000 vB/B**. The [one-time security comparison](encoding/chain-security.md) covers the chains. An end-to-end post-quantum reduction for the dense converter and garbled verifier remains open. [Measurements and reproduction](encoding/README.md)

```sh
cargo run --release --locked -- size 80000 --method sealed-direct --details
cargo run --release --locked -- size 80000 --method sealed --details
cargo run --release --locked -- size 80000 --details
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
