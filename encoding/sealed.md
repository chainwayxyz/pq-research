# Staged publication with a strict Winternitz release

`--method sealed` changes **when the proof becomes available and who checks the inner paths**. A fixed, pre-funded one-time key signs a digest after the encrypted opening data confirms. Bitcoin checks the release's Winternitz paths. The offchain evaluator authenticates the ciphertext, checks every original Winternitz path and translates it to the same ordered Lamport labels. Keep using `compact-strict` if the protocol requires all proof paths checked by Script in the Assert spend.

The staged method budgets **744,862 vB, or 9.310775 vB/B**, for 80,000 proof bytes. This includes all ten post-setup transactions. The denominator is always the uncompressed proof length, independent of the contents.

The [direct lookup variant](sealed-direct.md) replaces the inner placements with groups of 14, 13 and 13 one-time bits. It uses the same carrier and release flow.

## Order of operations

1. **Before the proof is known**, agree on the length, ordered compact-strict slots, independent 32-byte chain starts, public endpoints and converter material. Keep the starts private. Commit the public setup to the guarded release script with a 64-byte push and `OP_DROP`. Include a width-checked SHA-256 lock for a fresh, private 32-byte pad key in the same script. Fund the one-time release and register its separate fee outpoint. All participants must verify the setup and funded script. Each release and each inner roster can sign once.
2. **After choosing a proof**, use the [compact codec](compact.md) and its shorter final slot. Serialize just the non-omitted 32-byte openings in physical chain order. No proof bytes, selectors, positions or distances accompany them. Encrypt by XOR with a domain-separated SHAKE256 stream under the precommitted pad key. The key stays secret until release.
3. **Publish the ciphertext**. A parent spends the fee coin into one standard Taproot output per page. Each output has a single script leaf containing up to 397,285 ciphertext bytes split into pushes of at most 520 bytes inside `OP_0 OP_IF … OP_ENDIF OP_TRUE`. Each spend reveals its page. Recompute each output and its 33-byte control block from the confirmed script and BIP341 example NUMS internal key, index pages by outpoint, require every page exactly once and compare all ciphertext bytes to the signer's pending packet.
4. **Release only after confirmation**. The release witness supplies the 32-byte pad key and a guarded Winternitz signature over one 64-byte SHA-512 digest. The prior fee outpoint identifies the parent. The digest authenticates its txid in consensus byte order along with the key, setup and complete ciphertext. A decoder checks the funded outpoint, script, chain endpoints, rank width and digest before decryption. The packet has no authority without the release.
5. **Recover** each digit by hashing the opening until it hits an endpoint in the agreed slot. The endpoint determines its physical index and the number of steps determines its digit. Require distinct endpoints and strictly increasing indices. Treat unhit endpoints as omissions. Enforce the verification work budget even on malformed input, check the exact work sum, decode the rank, check its width and re-encode to verify the placement. Authenticate the committed converter and recover one 32-byte label per original proof bit, most significant bit first. Reject trailing bytes, malformed openings, incomplete coverage or a failed converter. The original proof file is used for the signer's input and the final replay comparison only.

The [encoding and budget code](winternitz/src/sealed.rs) defines the exact transcript. With domain `pq-research/sealed/v4`, explicit integer fields outside bincode are big-endian u64. The setup hash covers the domain, `/manifest`, the proof byte count, then each offset, bit count, length-prefixed bincode profile, fixed-size ordered endpoints and a presence byte with the optional SHA-512 digest of the serialized converter. The stream uses the domain, `/pad`, setup hash and key. The release digest covers the domain, `/release`, setup hash, key, parent txid, ciphertext length and ciphertext. Pin the codec and serialization versions when agreeing on the setup.

## Hash-only release

The default staged release splits the entire SHA-512 digest into eight consecutive 64-bit words. Use one independent P2WSH roster per word. The transaction spends all eight pre-funded outputs. The first script contains the setup commitment and a guarded pad-key hashlock. The other scripts verify their own words. Funding must identify **every outpoint in digest order**. The decoder requires the complete ordered set, even if inputs appear in another order.

| P2WSH script | Chains | Openings | Depth | Counted opcodes | Input WU ceiling |
|---|---:|---:|---:|---:|---:|
| First word and pad lock | 27 | 15 | 15 | 197 | 1,947 |
| Each other word | 25 | 16 | 15 | 200 | 1,788 |

These scripts fit the 201-opcode P2WSH limit and have no key path. Each checks an independent 64-bit word with 32-byte starts, endpoints and raw witness guards. All eight words are mandatory. Bitcoin checks each input independently and does not enforce that the outputs be spent together. Treat partial publication as incomplete. The release has 3,232 chain vertices plus the pad key and pin. Seven additional pre-proof funding outputs add 301 base bytes compared to a single output, before any change to funding transaction framing.

Use `--taproot-release` only to benchmark the alternative one-input release. Its 9,596 WU ceiling saves 1,271 vB at the expense of requiring a separate assumption about the security of the key path. The regtest internal key is disposable. Bitcoin Core 32.1 confirmed the 80,000-byte counter with that option in 2,974,361 WU and 743,591 vB. Both methods require the actual Script witnesses for acceptance.

## What the security comparison covers

- The [chain-only model](chain-security.md) assumes honest setup, independent starts and at most one classical signing query per roster. The same fixed-work argument applies to the guarded release and inner chains. Each claimed slot costs at most 9,790 SHA-256 steps to check. At 80,000 bytes there are 11,515,256 inner vertices and 3,232 release vertices plus two vertices for the pad key and its hash, below the mirrored layout's 12,245,662. The planner checks the combined count for each length. It falls back to `compact-strict` if the comparison fails, the parent exceeds standard weight or the staged budget does not save vbytes.
- This construction additionally relies on SHA-512 binding the setup and signed data, and on SHAKE256 hiding the packet until release. For an honest signer, changing the accepted data requires changing a signed header, breaking its digest binding or changing the agreed setup. A new inner placement still requires a new valid Winternitz opening. The chain-only bound excludes auxiliary tables and does not prove the complete staged protocol, converter, garbling or STARK verifier post-quantum secure.
- A signer holding its own secrets could authorize missing or malformed data. **Script does not enforce the relationship between the release and the packet.** Only accept after the offchain checks. Use a protocol with an appropriate failure or dispute path. A malicious signer must not be able to claim funds on the strength of a release spend alone. A disclosure in a mempool or orphan block consumes the key even if the spend never confirms. Choose a confirmation and reorganization policy before deployment.
- The [Core harness](winternitz/src/replay/sealed.rs) uses a fee-only hashlock, P2WSH for the release and Lamport tests, and Taproot only for the replaceable data carriers by default. It assumes an uncontested fee payment. A production system also needs post-quantum authorization, binding of the funded spend paths, and protection against fee theft and censorship. The data carriers confer no signing authority. Even a successful key-path spend cannot replace the required data leaf. A missing or bypassed page prevents release. An adversary who can spend a carrier or the fee coin can disrupt publication.

## Accounting and replay

| Standard transaction stage | Count for 80,000 B | Upper weight |
|---|---:|---:|
| Commitment including all Taproot page outputs | 1 | 1,652 WU |
| Ciphertext publication including all page inputs | 8 | 2,963,113 WU |
| Guarded one-time release | 1 | 14,677 WU |
| **Total** | **10** | **2,979,442 WU** |

Each transaction is rounded up separately to vbytes. The encrypted packet is 2,942,752 bytes for the 80,000-byte example. Each full data leaf takes 399,582 bytes. Its witness framing, control block and transaction add 418 WU, exactly filling the 400,000 WU standard limit. Seven carriers are full, with a final 163,113 WU spend. The release costs at most 14,677 WU. Its upper vsize rounds to 3,670 vB. The selectors depend on fresh randomness. The experiment excludes pre-proof funding and subsequent settlement, like the single-stage comparison. The commitment transaction depends on the proof and is charged in full. The regtest run mines a new block for each stage, with more blocks if needed. It uses the standard 400,000 WU transaction limit.

```sh
cargo run --release --locked -- size 80000 --method sealed --details
out=$(mktemp -d)
python3 -c 'import sys; sys.stdout.buffer.write((bytes(range(256))*313)[:80000])' > "$out/proof"
cargo run --release --locked -- replay "$out/proof" --bin-dir "$CORE_BIN" \
    --method sealed --recover-to "$out/recovered" --labels-to "$out/labels"
cmp "$out/proof" "$out/recovered"
wc -c "$out/labels"
```

For full evaluation, use `--labels-to` or `--all-slots`. This commits all converters before funding. Without either option the diagnostic run generates and checks only the last converter, flagging all earlier tables as absent in the setup. Both modes check every opening and recover every byte. Setup and evaluation each use up to four workers, retaining independent keys and committing the results in offset order. For the 80,000-byte example, allow at least 20 GB of free temporary storage for a full replay. The 640,000 labels occupy 20,480,000 bytes. This measures publication and translation of synthetic proof bytes.
