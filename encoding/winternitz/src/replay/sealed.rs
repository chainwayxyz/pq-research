//! Regtest publication with a pre-funded, strict Winternitz release.
//! The data fee coin is separate from the release. No proof-dependent
//! commitment or reveal is part of the excluded initial funding step.
use super::*;
use crate::{
    plan::STANDARD,
    random_key,
    sealed::{Budget, PAGE, PadKey, PublicSlot, manifest, read_slot, release_script, unseal},
};
use bitcoin::{
    Txid,
    consensus::deserialize,
    hashes::Hash as BitcoinHash,
    opcodes::all::{OP_ENDIF, OP_IF},
    script::{Builder, Instruction, PushBytes},
};
use sha2::{Digest, Sha512};

const PAGE_VALUE: u64 = 2000;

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
    ensure!(script.len() <= 3600, "oversized P2WSH script");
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

fn sponsor(secret: &Key) -> PathSpend {
    let script =
        ScriptBuf::from_bytes([&[0xa8, 32][..], &crate::hash(&[secret]), &[0x87]].concat());
    PathSpend {
        address: Address::p2wsh(&script, Network::Regtest).to_string(),
        script: script.into_bytes(),
        control: vec![],
    }
}

fn commitment(tx: &mut Transaction, ciphertext: &[u8]) -> Result<Vec<ScriptBuf>> {
    let pages = ciphertext
        .chunks(PAGE)
        .map(program)
        .collect::<Result<Vec<_>>>()?;
    tx.output = pages
        .iter()
        .map(|p| TxOut {
            value: Amount::from_sat(PAGE_VALUE),
            script_pubkey: p.to_p2wsh(),
        })
        .collect();
    Ok(pages)
}

fn reveals(parent: Txid, pages: &[ScriptBuf], budget: &Budget) -> Result<Vec<Transaction>> {
    let mut txs = vec![];
    let mut start = 0;
    for &(n, weight) in &budget.carriers {
        let mut tx = spend(&[], &HashMap::new());
        let chunk = pages
            .get(start..start + n)
            .context("missing carrier pages")?;
        for (index, p) in chunk.iter().enumerate() {
            tx.input.push(TxIn {
                previous_output: OutPoint::new(parent, (start + index) as u32),
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xffff_fffd),
                witness: TxWitness::from_slice(&[p.as_bytes()]),
            });
        }
        ensure!(
            tx.weight().to_wu() as usize == weight,
            "carrier price mismatch"
        );
        txs.push(tx);
        start += n;
    }
    ensure!(start == pages.len(), "incomplete carrier plan");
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
                    && i.witness.len() == 1,
                "incorrect data outpoint"
            );
            let script = i.witness.last().context("empty page")?;
            ensure!(
                bitcoin::Script::from_bytes(script).to_p2wsh() == parent.output[at].script_pubkey,
                "wrong witness program"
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
    blocks: usize,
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
            self.blocks += 1;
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

struct Setup {
    public: Vec<PublicSlot>,
    signers: Vec<(Signer, Slot)>,
    locks: Pair,
    dir: TempDir,
}

fn setup(plan: &Plan, all: bool) -> Result<Setup> {
    let dir = tempfile::tempdir()?;
    let mut public = vec![];
    let mut signers = vec![];
    let mut locks = None;
    let mut inputs = plan.iter().flatten().peekable();
    while let Some(input) = inputs.next() {
        ensure!(input.slots.len() == 1, "expected a single inner slot");
        let slot = input.slots[0];
        let profile = Profile::new(input.method)?;
        let signer = Signer::new(profile.clone());
        let tape = if all || inputs.peek().is_none() {
            let conv = Translation::generate(&signer, slot.bits)?;
            locks = Some(conv.first());
            let data = bincode::serialize(&conv)?;
            fs::write(dir.path().join(slot.start.to_string()), &data)?;
            Some(Sha512::digest(&data).into())
        } else {
            None // diagnostic replay authenticates the final converter only
        };
        public.push(PublicSlot {
            slot,
            profile,
            ends: signer.ends.clone(),
            tape,
        });
        signers.push((signer, slot));
    }
    Ok(Setup {
        public,
        signers,
        locks: locks.context("missing verifier locks")?,
        dir,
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
    let mut assembled = Assembler::new(bytes)?;
    let mut labels = vec![];
    let mut selected = None;
    for s in public {
        let op = read_slot(s, &mut packet)?;
        let v = logical_value(&op.rank, s.profile.method, s.slot.bits)?;
        if let Some(expected) = s.tape {
            let file = dir.join(s.slot.start.to_string());
            let data = fs::read(&file)?;
            ensure!(
                Sha512::digest(&data)[..] == expected,
                "wrong converter commitment"
            );
            let conv: Translation = bincode::deserialize(&data)?;
            let active = conv.recover(&op)?;
            ensure!(active.len() == s.slot.bits, "incorrect number of labels");
            selected = Some((v.bit((s.slot.bits - 1) as u64) as usize, active[0]));
            labels.extend(active);
            fs::remove_file(file)?;
        }
        assembled.insert(s.slot, v)?;
    }
    ensure!(packet.is_empty(), "trailing sealed nodes");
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
) -> Result<ReplayResult> {
    // Everything funded here depends only on parameters and fresh setup
    // randomness. No proof bytes are read before the release is funded.
    let Setup {
        public,
        signers,
        locks,
        dir,
    } = setup(&budget.inner, all || labels_out.is_some())?;
    let root = manifest(data.len(), &public)?;
    let signer = Signer::new(budget.release.clone());
    let ends = signer.ends.clone();
    let pad = PadKey::new();
    let pin = pad.pin();
    let release = path(
        vec![release_script(&root, &pin, &budget.release, &ends)?],
        0,
    )?;
    let fee_secret = random_key();
    let fee = sponsor(&fee_secret);
    let locks: Vec<_> = locks
        .iter()
        .map(|k| path(vec![[&[0xa8, 32][..], k, &[0x87]].concat()], 0))
        .collect::<Result<_>>()?;
    let node = Node::start(bin, false)?;
    node.rpc("createwallet", &["encoding"])?;
    let mining = node.rpc("getnewaddress", &[])?;
    let mining = string(&mining)?;
    node.mine(mining, 101)?;
    let value = PAGE_VALUE * budget.packet.div_ceil(PAGE) as u64 + (budget.parent_wu / 2) as u64;
    let coins = fund_values(
        &node,
        mining,
        &[
            (&fee.address, value),
            (&release.address, 150_000),
            (&locks[0].address, 150_000),
            (&locks[1].address, 150_000),
        ],
    )?;

    let mut measured = Measured::default();
    let pending = pad.seal(&root, data, signers)?;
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
    let carriers = reveals(parent_id, &pages, budget)?;
    // A changed page cannot satisfy its confirmed P2WSH output.
    let mut bad = carriers[0].clone();
    let mut page = pages[0].to_bytes();
    page[5] ^= 1;
    bad.input[0].witness = TxWitness::from_slice(&[page]);
    reject(&node, serialize_hex(&bad))?;
    let confirmed = measured.mine(&node, mining, &carriers)?;
    let packet = collect(&parent, &confirmed, budget.packet)?;
    let id = parent_id.to_byte_array();
    let w = pending.release(&id, &packet, signer)?;
    let mut wrong_key = w.clone();
    wrong_key.last_mut().context("missing pad key")?[0] ^= 1;
    reject(
        &node,
        serialize_hex(&spend(&[(&release, &wrong_key)], &coins)),
    )?;
    let mut damaged = w.clone();
    damaged
        .iter_mut()
        .find(|v| v.len() == 32)
        .context("missing release opening")?
        .pop();
    reject(
        &node,
        serialize_hex(&spend(&[(&release, &damaged)], &coins)),
    )?;
    let tx = spend(&[(&release, &w)], &coins);
    ensure!(
        tx.weight().to_wu() as usize <= budget.release_wu,
        "release exceeds ceiling"
    );
    let signed = measured.mine(&node, mining, &[tx])?.remove(0);
    let mut witness = signed.input[0].witness.to_vec();
    ensure!(
        signed.input[0].previous_output == coins[&release.address]
            && witness.pop().as_ref() == Some(&release.control)
            && witness.pop().as_ref() == Some(&release.script),
        "wrong funded release"
    );

    let plain = unseal(&root, &id, &packet, &pin, &budget.release, &ends, &witness)?;
    let (proof, labels, bit, label) =
        translate(&public, dir.path(), &plain, data.len(), labels_out)?;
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
    Ok(ReplayResult {
        bytes: data.len(),
        txs: measured.count,
        weight: measured.weight,
        vbytes: measured.vbytes,
        blocks: measured.blocks,
        labels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(program(&[0; PAGE])?.len(), 3600);
        assert!(program(&[1; PAGE + 1]).is_err());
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
        let mut mined = reveals(tx.compute_txid(), &pages, &budget)?;
        mined.reverse();
        let read = |txs: &[Transaction]| collect(&tx, txs, budget.packet);
        assert_eq!(read(&mined)?, ciphertext);
        assert!(read(&mined[1..]).is_err());
        mined.push(mined[0].clone());
        assert!(read(&mined).is_err());
        mined.pop();
        let mut data = mined[0].input[0].witness.last().unwrap().to_vec();
        data[5] ^= 1;
        mined[0].input[0].witness = TxWitness::from_slice(&[data]);
        assert!(read(&mined).is_err());
        Ok(())
    }
}
