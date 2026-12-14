//! Regtest publication with a pre-funded, strict Winternitz release.
//! The data fee coin is separate from the release. No proof-dependent
//! commitment or reveal is part of the excluded initial funding step.
use super::*;
use crate::{
    plan::STANDARD,
    random_key,
    sealed::{
        Budget, Inner, PAGE, PadKey, PublicSlot, Root, lookup::Master, manifest, read_slot,
        release_script, unseal,
    },
};
use bitcoin::{
    Txid,
    consensus::deserialize,
    hashes::Hash as BitcoinHash,
    opcodes::all::{OP_ENDIF, OP_IF},
    script::{Builder, Instruction, PushBytes},
};
use sha2::{Digest, Sha512};

mod lookup;

fn program(data: &[u8]) -> Result<ScriptBuf> {
    ensure!(
        !data.is_empty() && data.len() <= PAGE,
        "invalid page length"
    );
    let mut b = Builder::new().push_int(0).push_opcode(OP_IF);
    for piece in data.chunks(520) {
        let push: &PushBytes = piece.try_into()?;
        b = b.push_slice(push);
    }
    let script = b.push_opcode(OP_ENDIF).push_int(1).into_script();
    Ok(script)
}

fn read_page(program_bytes: &[u8]) -> Result<Vec<u8>> {
    let script = bitcoin::Script::from_bytes(program_bytes);
    let mut data = vec![];
    for ins in script.instructions() {
        if let Instruction::PushBytes(piece) = ins? {
            data.extend_from_slice(piece.as_bytes());
        }
    }
    ensure!(
        program(&data)?.as_bytes() == program_bytes,
        "noncanonical page"
    );
    Ok(data)
}

fn p2wsh(script: Vec<u8>) -> PathSpend {
    let address =
        Address::p2wsh(bitcoin::Script::from_bytes(&script), Network::Regtest).to_string();
    PathSpend {
        address,
        script,
        control: vec![],
    }
}

fn sponsor(secret: &Key) -> PathSpend {
    p2wsh([&[0xa8, 32][..], &crate::hash(&[secret]), &[0x87]].concat())
}

/// A Tapscript control block is required only for the comparison mode.
/// Every P2WSH shard must match its own agreed outpoint, in roster order.
fn confirmed_release(
    tx: &Transaction,
    paths: &[PathSpend],
    coins: &HashMap<String, OutPoint>,
) -> Result<Vec<Witness>> {
    ensure!(tx.input.len() == paths.len(), "incomplete release");
    let mut witnesses = Vec::with_capacity(paths.len());
    for path in paths {
        let outpoint = coins.get(&path.address).context("unknown release output")?;
        let input = tx
            .input
            .iter()
            .find(|i| i.previous_output == *outpoint)
            .context("missing release outpoint")?;
        let mut witness = input.witness.to_vec();
        ensure!(
            (path.control.is_empty() || witness.pop().as_ref() == Some(&path.control))
                && witness.pop().as_ref() == Some(&path.script),
            "wrong funded release"
        );
        witnesses.push(witness);
    }
    Ok(witnesses)
}

// One leaf with the BIP341 example NUMS internal key. Carriers pay for
// availability only. Even a key-path spend cannot authorize a release.
// Require the actual canonical script and control block before signing.
fn page_output(script: &ScriptBuf) -> Result<(ScriptBuf, Vec<u8>)> {
    let internal = XOnlyPublicKey::from_str(
        "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0",
    )?;
    let tree = TaprootBuilder::new()
        .add_leaf(0, script.clone())?
        .finalize(&Secp256k1::verification_only(), internal)
        .map_err(|_| anyhow!("incomplete carrier tree"))?;
    let control = tree
        .control_block(&(script.clone(), LeafVersion::TapScript))
        .context("missing data leaf")?
        .serialize();
    Ok((ScriptBuf::new_p2tr_tweaked(tree.output_key()), control))
}

fn page_value(wu: usize) -> u64 {
    // Return the dust-limit output and pay two satoshis per virtual byte.
    330 + 2 * wu.div_ceil(4) as u64
}

fn commitment(tx: &mut Transaction, ciphertext: &[u8]) -> Result<Vec<TxWitness>> {
    let mut witnesses = vec![];
    tx.output.clear();
    for chunk in ciphertext.chunks(PAGE) {
        let script = program(chunk)?;
        let (script_pubkey, control) = page_output(&script)?;
        tx.output.push(TxOut {
            value: Amount::from_sat(page_value(crate::sealed::carrier_weight(chunk.len()))),
            script_pubkey,
        });
        witnesses.push(TxWitness::from_slice(&[script.as_bytes(), &control]));
    }
    Ok(witnesses)
}

fn reveals(parent: Txid, pages: Vec<TxWitness>, budget: &Budget) -> Result<Vec<Transaction>> {
    ensure!(
        budget.carriers.len() == pages.len(),
        "incomplete carrier plan"
    );
    let mut txs = vec![];
    for (index, witness) in pages.into_iter().enumerate() {
        let mut tx = spend(&[], &HashMap::new());
        tx.input.push(TxIn {
            previous_output: OutPoint::new(parent, index as u32),
            script_sig: ScriptBuf::new(),
            sequence: Sequence(0xffff_fffd),
            witness,
        });
        ensure!(
            tx.weight().to_wu() as usize == budget.carriers[index],
            "carrier price mismatch"
        );
        txs.push(tx);
    }
    Ok(txs)
}

/// Collect by parent outpoint rather than transaction or confirmation order.
/// Only witness scripts fetched from confirmed transactions supply data.
fn collect(parent: &Transaction, confirmed: &[Transaction], length: usize) -> Result<Vec<u8>> {
    let id = parent.compute_txid();
    ensure!(
        parent.output.len() == length.div_ceil(PAGE),
        "wrong page count"
    );
    let mut parts = vec![None; parent.output.len()];
    for tx in confirmed {
        for i in &tx.input {
            let at = i.previous_output.vout as usize;
            ensure!(
                i.previous_output.txid == id
                    && at < parts.len()
                    && parts[at].is_none()
                    && i.witness.len() == 2,
                "incorrect data outpoint"
            );
            let script = &i.witness[0];
            let (output, control) = page_output(&ScriptBuf::from_bytes(script.to_vec()))?;
            ensure!(
                output == parent.output[at].script_pubkey && i.witness[1] == control,
                "wrong data leaf"
            );
            let data = read_page(script)?;
            ensure!(
                data.len() == PAGE.min(length - at * PAGE),
                "incorrect data length"
            );
            parts[at] = Some(data);
        }
    }
    let mut packet = Vec::with_capacity(length);
    for part in parts {
        packet.extend(part.context("missing packet page")?);
    }
    Ok(packet)
}

#[derive(Default)]
struct Measured {
    blocks: Vec<String>,
    count: usize,
    weight: usize,
    vbytes: usize,
}

impl Measured {
    /// Submit through the ordinary mempool, mine, then fetch the serialized
    /// transactions and compare Core's per-transaction rounding.
    fn mine(&mut self, node: &Node, mining: &str, txs: &[Transaction]) -> Result<Vec<Transaction>> {
        let mut pending = HashSet::new();
        for tx in txs {
            ensure!(
                tx.weight().to_wu() <= STANDARD as u64,
                "nonstandard transaction weight"
            );
            let id = node.rpc("sendrawtransaction", &[&serialize_hex(tx)])?;
            let id = string(&id)?;
            ensure!(
                id == tx.compute_txid().to_string() && pending.insert(id.to_owned()),
                "unexpected publication txid"
            );
        }
        let mut confirmed = vec![];
        while !pending.is_empty() {
            let h = node.mine(mining, 1)?;
            self.blocks.push(h.clone());
            let block = node.rpc("getblock", &[&h])?;
            let before = pending.len();
            for id in block["tx"].as_array().context("missing block txs")? {
                let id = string(id)?;
                if !pending.remove(id) {
                    continue;
                }
                let raw = node.rpc("getrawtransaction", &[id, "1", &h])?;
                let tx: Transaction = deserialize(&hex::decode(string(&raw["hex"])?)?)?;
                let wu = num(&raw["weight"])?;
                let vb = num(&raw["vsize"])?;
                ensure!(
                    tx.compute_txid().to_string() == id
                        && tx.weight().to_wu() as usize == wu
                        && tx.vsize() == vb,
                    "inconsistent confirmed transaction"
                );
                self.count += 1;
                self.weight += wu;
                self.vbytes += vb;
                confirmed.push(tx);
            }
            ensure!(pending.len() < before, "no sealed publication mined");
        }
        Ok(confirmed)
    }
}

enum Private {
    Chains(Vec<(Signer, Slot)>),
    Direct(Master),
}

enum Receiver {
    Chains(Vec<PublicSlot>, TempDir),
    Direct(lookup::Book),
}

struct Setup {
    root: Root,
    private: Private,
    receiver: Receiver,
    locks: Pair,
}

/// Bound the number of large converter tapes in memory. Workers share
/// public topology only. Joining in slice order also fixes the wire order.
fn ordered_map<T: Sync, U: Send>(
    items: &[T],
    f: impl Fn(&T) -> Result<U> + Sync,
) -> Result<Vec<U>> {
    use std::thread;
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(4);
    let width = items.len().div_ceil(workers).max(1);
    thread::scope(|scope| {
        let tasks: Vec<_> = items
            .chunks(width)
            .map(|chunk| scope.spawn(|| chunk.iter().map(&f).collect::<Result<Vec<_>>>()))
            .collect();
        let mut out = Vec::with_capacity(items.len());
        for task in tasks {
            out.extend(
                task.join()
                    .map_err(|_| anyhow!("converter worker panicked"))??,
            );
        }
        Ok(out)
    })
}

fn setup(plan: &Plan, bytes: usize, all: bool) -> Result<Setup> {
    let dir = tempfile::tempdir()?;
    let inputs: Vec<_> = plan.iter().flatten().enumerate().collect();
    let prepared = ordered_map(&inputs, |&(i, input)| {
        ensure!(input.slots.len() == 1, "expected a single inner slot");
        let slot = input.slots[0];
        let profile = Profile::new(input.method)?;
        let signer = Signer::new(profile.clone());
        let (tape, locks) = if all || i + 1 == inputs.len() {
            let conv = Translation::generate(&signer, slot.bits)?;
            let data = bincode::serialize(&conv)?;
            fs::write(dir.path().join(slot.start.to_string()), &data)?;
            (Some(Sha512::digest(&data).into()), Some(conv.first()))
        } else {
            (None, None) // diagnostic replay authenticates the final converter only
        };
        let public = PublicSlot {
            slot,
            profile,
            ends: signer.ends.clone(),
            tape,
        };
        Ok((public, signer, locks))
    })?;
    let mut public = vec![];
    let mut signers = vec![];
    let mut locks = None;
    for (entry, signer, pair) in prepared {
        locks = pair;
        signers.push((signer, entry.slot));
        public.push(entry);
    }
    Ok(Setup {
        root: manifest(bytes, &public)?,
        private: Private::Chains(signers),
        receiver: Receiver::Chains(public, dir),
        locks: locks.context("missing verifier locks")?,
    })
}

fn translate(
    public: &[PublicSlot],
    dir: &Path,
    plain: &[u8],
    bytes: usize,
    labels_out: Option<&Path>,
) -> Result<(Vec<u8>, usize, usize, Key)> {
    let mut packet = plain;
    let mut jobs = vec![];
    for s in public {
        let len = 32 * crate::sealed::openings(&s.profile);
        let (raw, next) = packet
            .split_at_checked(len)
            .context("truncated sealed slot")?;
        jobs.push((s, raw));
        packet = next;
    }
    ensure!(packet.is_empty(), "trailing sealed nodes");
    let decoded = ordered_map(&jobs, |&(s, mut raw)| {
        let op = read_slot(s, &mut raw)?;
        ensure!(raw.is_empty(), "trailing slot nodes");
        let v = logical_value(&op.rank, s.profile.method, s.slot.bits)?;
        let active = if let Some(expected) = s.tape {
            let file = dir.join(s.slot.start.to_string());
            let data = fs::read(&file)?;
            ensure!(
                Sha512::digest(&data)[..] == expected,
                "wrong converter commitment"
            );
            let conv: Translation = bincode::deserialize(&data)?;
            let active = conv.recover(&op)?;
            ensure!(active.len() == s.slot.bits, "incorrect number of labels");
            fs::remove_file(file)?;
            active
        } else {
            vec![]
        };
        Ok((s.slot, v, active))
    })?;
    let mut assembled = Assembler::new(bytes)?;
    let mut labels = vec![];
    let mut selected = None;
    for (slot, v, active) in decoded {
        selected = active
            .first()
            .map(|&key| (v.bit((slot.bits - 1) as u64) as usize, key));
        labels.extend(active);
        assembled.insert(slot, v)?;
    }
    let stream = assembled.finish()?;
    if let Some(path) = labels_out {
        ensure!(labels.len() == bytes * 8, "incomplete label stream");
        fs::write(path, labels.as_flattened())?;
    }
    let (bit, key) = selected.context("missing last label")?;
    Ok((stream, labels.len(), bit, key))
}

pub fn replay(
    bin: &Path,
    data: &[u8],
    budget: &Budget,
    recovered: Option<&Path>,
    labels_out: Option<&Path>,
    all: bool,
    receipt_to: Option<&Path>,
) -> Result<ReplayResult> {
    let receipt = if let Some(path) = receipt_to {
        ensure!(
            matches!(budget.inner, Inner::Direct(_)) && budget.release_inputs() == 8,
            "receipts require sealed-direct with a P2WSH release"
        );
        ensure!(!path.try_exists()?, "receipt directory already exists");
        Some(tempfile::tempdir_in(
            path.parent().unwrap_or(Path::new(".")),
        )?)
    } else {
        None
    };
    // Everything funded here depends only on parameters and fresh setup
    // randomness. The signer consumes the proof after funding confirms.
    let Setup {
        root,
        private,
        receiver,
        locks,
    } = match &budget.inner {
        Inner::Chains(plan) => setup(plan, data.len(), all || labels_out.is_some())?,
        Inner::Direct(bits) => {
            ensure!(
                data.len().checked_mul(8) == Some(*bits),
                "wrong direct proof length"
            );
            lookup::setup(*bits)?
        }
    };
    let signers: Vec<_> = budget.release.iter().cloned().map(Signer::new).collect();
    let ends: Vec<_> = signers.iter().map(|s| s.ends.clone()).collect();
    let pad = PadKey::new();
    let pin = pad.pin();
    let mut release = vec![];
    for (i, profile) in budget.release.iter().enumerate() {
        let script = release_script(&root, &pin, profile, &ends[i], i == 0)?;
        release.push(if budget.release_inputs() == 1 {
            path(vec![script], 0)?
        } else {
            p2wsh(script)
        });
    }
    let fee_secret = random_key();
    let fee = sponsor(&fee_secret);
    let locks = locks.map(|k| p2wsh([&[0xa8, 32][..], &k, &[0x87]].concat()));
    let node = Node::start(bin, false)?;
    node.rpc("createwallet", &["encoding"])?;
    let mining = node.rpc("getnewaddress", &[])?;
    let mining = string(&mining)?;
    node.mine(mining, 101)?;
    let value = budget.carriers.iter().map(|&w| page_value(w)).sum::<u64>()
        + 2 * budget.parent_wu.div_ceil(4) as u64;
    let mut payments: Vec<(&str, u64)> = vec![
        (&fee.address, value),
        (&locks[0].address, 150_000),
        (&locks[1].address, 150_000),
    ];
    payments.extend(release.iter().map(|r| (r.address.as_str(), 10_000)));
    let coins = fund_values(&node, mining, &payments)?;
    let mut measured = Measured::default();
    let pending = match private {
        Private::Chains(signers) => pad.seal(&root, data, signers)?,
        Private::Direct(master) => pad.encrypt(&root, &master.sign(data)?),
    };
    ensure!(
        pending.ciphertext().len() == budget.packet,
        "packet price mismatch"
    );
    let mut tx = spend(&[(&fee, &[fee_secret.to_vec()])], &coins);
    let pages = commitment(&mut tx, pending.ciphertext())?;
    ensure!(
        tx.weight().to_wu() as usize == budget.parent_wu,
        "parent price mismatch"
    );
    let parent = measured.mine(&node, mining, &[tx])?.remove(0);
    // The agreed setup fee outpoint identifies the parent independently
    // of the release. Its txid is authenticated by the signed digest.
    ensure!(
        parent.input.len() == 1 && parent.input[0].previous_output == coins[&fee.address],
        "wrong data commitment"
    );
    let parent_id = parent.compute_txid();
    let carriers = reveals(parent_id, pages, budget)?;
    // A changed page cannot satisfy the confirmed script commitment.
    let mut bad = carriers[0].clone();
    let mut page = bad.input[0].witness.to_vec();
    page[0][5] ^= 1;
    bad.input[0].witness = TxWitness::from_slice(&page);
    reject(&node, serialize_hex(&bad))?;
    let confirmed = measured.mine(&node, mining, &carriers)?;
    let packet = collect(&parent, &confirmed, budget.packet)?;
    let id = parent_id.to_byte_array();
    let witnesses = pending.release(&id, &packet, signers)?;
    let release_tx = |parts: &[Witness]| {
        let inputs: Vec<_> = release
            .iter()
            .zip(parts)
            .map(|(p, w)| (p, w.as_slice()))
            .collect();
        spend(&inputs, &coins)
    };
    let mut wrong_key = witnesses.clone();
    wrong_key[0].last_mut().context("missing pad key")?[0] ^= 1;
    reject(&node, serialize_hex(&release_tx(&wrong_key)))?;
    let mut damaged = witnesses.clone();
    damaged
        .last_mut()
        .context("missing release input")?
        .iter_mut()
        .find(|v| v.len() == 32)
        .context("missing release opening")?
        .pop();
    reject(&node, serialize_hex(&release_tx(&damaged)))?;
    let tx = release_tx(&witnesses);
    ensure!(
        tx.weight().to_wu() as usize <= budget.release_wu,
        "release exceeds ceiling"
    );
    let signed = measured.mine(&node, mining, &[tx])?.remove(0);
    let witness = confirmed_release(&signed, &release, &coins)?;
    let plain = unseal(&root, &id, &packet, &pin, &budget.release, &ends, &witness)?;
    let (proof, labels, bit, label) = match receiver {
        Receiver::Chains(public, dir) => {
            translate(&public, dir.path(), &plain, data.len(), labels_out)?
        }
        Receiver::Direct(book) => {
            book.translate(&plain, labels_out, receipt.as_ref().map(TempDir::path))?
        }
    };
    ensure!(proof == data, "recovered proof differs");
    let witness = [label.to_vec()];
    reject(
        &node,
        serialize_hex(&spend(&[(&locks[1 - bit], &witness)], &coins)),
    )?;
    let live = spend(&[(&locks[bit], &witness)], &coins);
    let id = node.rpc("sendrawtransaction", &[&serialize_hex(&live)])?;
    let h = node.mine(mining, 1)?;
    node.rpc("getrawtransaction", &[string(&id)?, "1", &h])?;
    if let Some(path) = recovered {
        fs::write(path, proof)?;
    }
    if let (Some(temp), Some(out)) = (receipt, receipt_to) {
        // Include the funding and settlement blocks to verify the outpoints
        // and the active label spend. Only the intervening stages are billed.
        let funding = node.rpc("gettransaction", &[&coins[&fee.address].txid.to_string()])?;
        let first = string(&funding["blockhash"])?;
        let ids = std::iter::once(first)
            .chain(measured.blocks.iter().map(String::as_str))
            .chain([h.as_str()]);
        for (i, block) in ids.enumerate() {
            let raw = node.rpc("getblock", &[block, "0"])?;
            fs::write(
                temp.path().join(format!("{i:04}.block")),
                hex::decode(string(&raw)?)?,
            )?;
        }
        ensure!(!out.try_exists()?, "receipt directory already exists");
        fs::rename(temp.path(), out)?;
        let _ = temp.keep();
    }
    Ok(ReplayResult {
        bytes: data.len(),
        txs: measured.count,
        weight: measured.weight,
        vbytes: measured.vbytes,
        blocks: measured.blocks.len(),
        labels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uneven_worker_groups_preserve_order_and_propagate_failure() -> Result<()> {
        let input: Vec<_> = (0..17).collect();
        assert_eq!(
            ordered_map(&input, |&i| Ok(i * 2))?,
            (0..34).step_by(2).collect::<Vec<_>>()
        );
        assert!(
            ordered_map(&input, |&i| {
                ensure!(i != 13, "damaged tape");
                Ok(i)
            })
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn release_is_complete_and_ordered_by_its_funded_roster() -> Result<()> {
        let paths = [sponsor(&[1; 32]), sponsor(&[2; 32])];
        let coins = paths
            .iter()
            .enumerate()
            .map(|(i, p)| {
                (
                    p.address.clone(),
                    OutPoint::new(Txid::all_zeros(), i as u32),
                )
            })
            .collect();
        let a = vec![vec![3; 32]];
        let b = vec![vec![4; 32]];
        let mut tx = spend(&[(&paths[1], &b), (&paths[0], &a)], &coins);
        assert_eq!(confirmed_release(&tx, &paths, &coins)?, vec![a, b]);
        tx.input[1].previous_output = tx.input[0].previous_output;
        assert!(confirmed_release(&tx, &paths, &coins).is_err());
        tx.input.pop();
        assert!(confirmed_release(&tx, &paths, &coins).is_err());
        Ok(())
    }

    #[test]
    fn consistent_page_lengths_and_canonical_pushes() -> Result<()> {
        for n in [1, 2, 75, 76, 255, 256, 519, 520, 521, PAGE - 1, PAGE] {
            let data = vec![1; n];
            let page = program(&data)?;
            assert_eq!(page.len(), crate::sealed::program_len(n));
            assert_eq!(read_page(page.as_bytes())?, data);
            let mut invalid = page.into_bytes();
            invalid[0] = 0x51;
            assert!(read_page(&invalid).is_err());
        }
        assert_eq!(crate::sealed::carrier_weight(PAGE), STANDARD);
        assert_eq!(crate::sealed::carrier_weight(PAGE + 1), STANDARD + 1);
        assert!(program(&vec![1; PAGE + 1]).is_err());
        assert!(program(&[]).is_err());
        Ok(())
    }

    #[test]
    fn every_outpoint_must_be_present_exactly_once() -> Result<()> {
        let budget = Budget::candidate(65104)?.unwrap();
        let ciphertext: Vec<_> = (0..budget.packet).map(|i| i as u8).collect();
        let mut tx = spend(&[], &HashMap::new());
        // Give the dummy parent a real input, so its serialization has
        // the same witness-marker and txid conventions as a funded one.
        tx.input.push(TxIn::default());
        let pages = commitment(&mut tx, &ciphertext)?;
        let mut mined = reveals(tx.compute_txid(), pages, &budget)?;
        mined.reverse();
        let read = |txs: &[Transaction]| collect(&tx, txs, budget.packet);
        assert_eq!(read(&mined)?, ciphertext);
        assert!(read(&mined[1..]).is_err());
        mined.push(mined[0].clone());
        assert!(read(&mined).is_err());
        mined.pop();
        let mut data = mined[0].input[0].witness.to_vec();
        data[0][5] ^= 1;
        mined[0].input[0].witness = TxWitness::from_slice(&data);
        assert!(read(&mined).is_err());
        data[0][5] ^= 1;
        data[1][0] ^= 1;
        mined[0].input[0].witness = TxWitness::from_slice(&data);
        assert!(read(&mined).is_err());
        mined[0].input[0].witness = TxWitness::from_slice(&[[0; 64]]);
        assert!(read(&mined).is_err());
        Ok(())
    }
}
