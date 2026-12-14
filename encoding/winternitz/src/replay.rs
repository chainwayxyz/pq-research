//! Fund, publish and read back ordinary script-path spends on an isolated regtest node.
use crate::{
    Key, Pair,
    codec::{Method, Opening, Profile, Signer, Witness, open, scriptnum},
    converter::Converter,
    direct::Dictionary,
    plan::{Assembler, Input, Plan, Slot, logical_value},
    script::{leaves, tx_weight},
    variable,
};
use anyhow::{Context, Result, anyhow, ensure};
use bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Witness as TxWitness, absolute,
    consensus::encode::serialize_hex,
    secp256k1::{Secp256k1, XOnlyPublicKey},
    taproot::{LeafVersion, TaprootBuilder},
    transaction,
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{BufReader, BufWriter, Seek, SeekFrom, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    str::FromStr,
};
use tempfile::TempDir;

pub mod sealed;

struct Node {
    cli: PathBuf,
    flags: Vec<String>,
    process: Child,
    _dir: TempDir,
}
impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
impl Node {
    fn start(bin: &Path, nonstandard: bool) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let flags = vec![
            "-regtest".into(),
            format!("-datadir={}", dir.path().display()),
            format!("-rpcport={port}"),
        ];
        let process = Command::new(bin.join("bitcoind"))
            .args(&flags)
            .args([
                "-server",
                "-listen=0",
                "-networkactive=0",
                "-fallbackfee=0.0001",
                "-printtoconsole=0",
            ])
            .arg(format!("-acceptnonstdtxn={}", u8::from(nonstandard)))
            .stdout(Stdio::null())
            .spawn()
            .context("start bitcoind")?;
        let n = Self {
            cli: bin.join("bitcoin-cli"),
            flags,
            process,
            _dir: dir,
        };
        ensure!(
            Command::new(&n.cli)
                .args(&n.flags)
                .args(["-rpcwait", "-rpcwaittimeout=30", "getblockcount"])
                .output()?
                .status
                .success(),
            "regtest startup failed"
        );
        Ok(n)
    }
    fn rpc(&self, method: &str, args: &[&str]) -> Result<Value> {
        let mut child = Command::new(&self.cli)
            .args(&self.flags)
            .args(["-stdin", "-rpcclienttimeout=120", method])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        {
            let mut stdin = child.stdin.take().unwrap();
            for arg in args {
                writeln!(stdin, "{arg}")?;
            }
        }
        let out = child.wait_with_output()?;
        ensure!(
            out.status.success(),
            "{method}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let s = std::str::from_utf8(&out.stdout)?.trim();
        Ok(serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.into())))
    }
    fn mine(&self, address: &str, n: usize) -> Result<String> {
        Ok(string(&self.rpc("generatetoaddress", &[&n.to_string(), address])?[0])?.into())
    }
}
fn string(v: &Value) -> Result<&str> {
    v.as_str().context("expected RPC string")
}
fn num(v: &Value) -> Result<usize> {
    Ok(v.as_u64().context("expected RPC integer")? as usize)
}
struct PathSpend {
    address: String,
    script: Vec<u8>,
    control: Vec<u8>,
}
fn path(scripts: Vec<Vec<u8>>, selected: usize) -> Result<PathSpend> {
    // Public, disposable regtest internal key (the generator).
    let internal = XOnlyPublicKey::from_str(
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )?;
    let script = scripts.get(selected).context("missing spend path")?.clone();
    let scriptbuf = ScriptBuf::from_bytes(script.clone());
    let depth = u8::try_from(scripts.len())?;
    let mut b = TaprootBuilder::new();
    for (i, bytes) in scripts.into_iter().enumerate() {
        b = b.add_leaf((i + 1) as u8, ScriptBuf::from_bytes(bytes))?;
    }
    b = b.add_leaf(depth, ScriptBuf::from_bytes(vec![0]))?;
    let tree = b
        .finalize(&Secp256k1::verification_only(), internal)
        .map_err(|_| anyhow!("incomplete Taproot tree"))?;
    let control = tree
        .control_block(&(scriptbuf, LeafVersion::TapScript))
        .context("missing script path")?
        .serialize();
    Ok(PathSpend {
        address: Address::p2tr_tweaked(tree.output_key(), Network::Regtest).to_string(),
        script,
        control,
    })
}
#[derive(serde::Serialize, serde::Deserialize)]
pub enum Translation {
    Dense(Converter),
    Direct(Dictionary),
}
impl Translation {
    pub fn generate(s: &Signer, width: usize) -> Result<Self> {
        Ok(if matches!(s.profile.method, Method::Direct(_)) {
            Self::Direct(Dictionary::generate(s, width)?)
        } else {
            Self::Dense(Converter::generate(s, width)?)
        })
    }
    pub fn bytes(&self) -> usize {
        match self {
            Self::Dense(c) => c.bytes(),
            Self::Direct(c) => c.bytes(),
        }
    }
    pub fn recover(&self, op: &Opening) -> Result<Vec<Key>> {
        match self {
            Self::Dense(c) => c.recover(op),
            Self::Direct(c) => c.recover(op),
        }
    }
    fn first(&self) -> Pair {
        match self {
            Self::Dense(c) => c.locks[c.locks.len() - 2],
            Self::Direct(c) => c.locks[0],
        }
    }
}
struct Prepared {
    p: Profile,
    slots: Vec<Slot>,
    ends: Vec<Vec<Key>>,
    reverse: bool,
    path: PathSpend,
    witness: Witness,
    weight: usize,
}
fn make_input(
    i: &Input,
    data: &[u8],
    all: bool,
    dir: &Path,
    last: &mut Option<Pair>,
) -> Result<Prepared> {
    let p = Profile::new(i.method)?;
    let mut ends = vec![];
    let mut witness = vec![];
    let mut reverse = false;
    for s in &i.slots {
        let signer = Signer::new(p.clone());
        let value = s.read(data)?;
        let final_slot = s.start + s.bits == data.len() * 8;
        if all || final_slot {
            let conv = Translation::generate(&signer, s.bits)?;
            if final_slot {
                *last = Some(conv.first());
            }
            let mut out = BufWriter::new(File::create(dir.join(s.start.to_string()))?);
            bincode::serialize_into(&mut out, &conv)?;
            out.flush()?;
        }
        ends.push(signer.ends.clone());
        let (w, r) = signer.sign(value, s.bits, i.mirror)?;
        witness.extend(w);
        reverse = r;
    }
    let options = leaves(&p, &ends, i.mirror)?;
    let index = options
        .iter()
        .position(|l| l.items == witness.len() && l.reverse == reverse)
        .context("missing funded leaf for witness")?;
    let path = path(options.into_iter().map(|l| l.script).collect(), index)?;
    Ok(Prepared {
        p,
        slots: i.slots.clone(),
        ends,
        reverse,
        path,
        witness,
        weight: i.weight,
    })
}
fn fund(node: &Node, mining: &str, addresses: &[&str]) -> Result<HashMap<String, OutPoint>> {
    let payments: Vec<_> = addresses.iter().map(|&a| (a, 150_000)).collect();
    fund_values(node, mining, &payments)
}
fn fund_values(
    node: &Node,
    mining: &str,
    payments: &[(&str, u64)],
) -> Result<HashMap<String, OutPoint>> {
    let mut coins = HashMap::new();
    for chunk in payments.chunks(75) {
        let outputs: serde_json::Map<_, _> = chunk
            .iter()
            .map(|&(s, n)| (s.to_string(), json!(Amount::from_sat(n).to_btc())))
            .collect();
        let id = node.rpc(
            "sendmany",
            &["", &Value::Object(outputs.clone()).to_string()],
        )?;
        node.mine(mining, 1)?;
        let raw = node.rpc("gettransaction", &[string(&id)?])?;
        let tx = node.rpc("decoderawtransaction", &[string(&raw["hex"])?])?;
        for out in tx["vout"].as_array().context("missing funding outputs")? {
            if let Some(a) = out["scriptPubKey"]["address"].as_str()
                && outputs.contains_key(a)
            {
                coins.insert(
                    a.into(),
                    OutPoint::new(string(&id)?.parse()?, num(&out["n"])? as u32),
                );
            }
        }
    }
    ensure!(coins.len() == payments.len(), "incomplete funding roster");
    Ok(coins)
}
fn spend(inputs: &[(&PathSpend, &[Vec<u8>])], coins: &HashMap<String, OutPoint>) -> Transaction {
    let input = inputs
        .iter()
        .map(|(s, w)| {
            let mut witness = TxWitness::from_slice(w);
            witness.push(&s.script);
            if !s.control.is_empty() {
                witness.push(&s.control);
            }
            TxIn {
                previous_output: coins[&s.address],
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xffff_fffd),
                witness,
            }
        })
        .collect();
    let anchor = ScriptBuf::from_bytes(vec![0x51]).wscript_hash();
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input,
        output: vec![TxOut {
            value: Amount::from_sat(330),
            script_pubkey: ScriptBuf::new_p2wsh(&anchor),
        }],
    }
}
fn reject(node: &Node, raw: String) -> Result<()> {
    let res = node.rpc("testmempoolaccept", &[&json!([raw]).to_string()])?;
    ensure!(
        res[0]["allowed"] == false && string(&res[0]["reject-reason"])?.contains("script"),
        "expected Script rejection: {res}"
    );
    Ok(())
}
pub struct ReplayResult {
    pub bytes: usize,
    pub txs: usize,
    pub weight: usize,
    pub vbytes: usize,
    pub blocks: usize,
    pub labels: usize,
}
pub fn replay(
    bin: &Path,
    data: &[u8],
    plan: &Plan,
    miner: bool,
    recovered: Option<&Path>,
    labels_out: Option<&Path>,
    all: bool,
) -> Result<ReplayResult> {
    let dir = tempfile::tempdir()?;
    let mut locks = None;
    let mut prepared = vec![];
    for i in plan.iter().flatten() {
        prepared.push(make_input(
            i,
            data,
            all || labels_out.is_some(),
            dir.path(),
            &mut locks,
        )?);
    }
    let locks = locks.context("empty stream")?;
    let lock_paths: Vec<_> = locks
        .iter()
        .map(|k| path(vec![[&[0xa8, 32][..], k, &[0x87]].concat()], 0))
        .collect::<Result<_>>()?;
    let node = Node::start(bin, false)?;
    node.rpc("createwallet", &["encoding"])?;
    let mining = node.rpc("getnewaddress", &[])?;
    let mining = string(&mining)?;
    node.mine(mining, 101)?;
    let addresses: Vec<_> = prepared
        .iter()
        .map(|p| p.path.address.as_str())
        .chain(lock_paths.iter().map(|p| p.address.as_str()))
        .collect();
    let coins = fund(&node, mining, &addresses)?;
    let mut manifest: HashMap<_, _> = prepared
        .iter()
        .enumerate()
        .map(|(i, p)| (coins[&p.path.address], i))
        .collect();
    let first = &prepared[0];
    let mut bad = first.witness.clone();
    bad.iter_mut()
        .find(|item| item.len() == 32)
        .context("missing chain opening")?
        .truncate(31);
    reject(&node, serialize_hex(&spend(&[(&first.path, &bad)], &coins)))?;
    if first.p.method.variable() {
        // A shift may not reach below the mobile digests into the pending
        // endpoint selectors, even though those are on the same stack.
        let mut bad = first.witness.clone();
        let mobile = variable::code(first.p.method).digits.len();
        bad[2 * mobile] = scriptnum(mobile);
        reject(&node, serialize_hex(&spend(&[(&first.path, &bad)], &coins)))?;
    }
    let mut pending = HashSet::new();
    let mut locations = vec![];
    let (mut weight, mut vbytes, mut blocks, mut offset) = (0, 0, 0, 0);
    for g in plan {
        let selected = &prepared[offset..offset + g.len()];
        offset += g.len();
        let inputs: Vec<_> = selected
            .iter()
            .map(|p| (&p.path, p.witness.as_slice()))
            .collect();
        let tx = spend(&inputs, &coins);
        let raw = serialize_hex(&tx);
        let id = tx.compute_txid().to_string();
        let budget = tx_weight(&selected.iter().map(|i| i.weight).collect::<Vec<_>>());
        let w = tx.weight().to_wu() as usize;
        ensure!(w <= budget, "exceeded signer budget");
        weight += w;
        vbytes += tx.vsize();
        if miner {
            let h = node.rpc("generateblock", &[mining, &json!([raw]).to_string()])?;
            locations.push((id, string(&h["hash"])?.into()));
            blocks += 1;
        } else {
            ensure!(
                node.rpc("sendrawtransaction", &[&raw])? == id,
                "transaction ID mismatch"
            );
            pending.insert(id);
        }
    }
    while !pending.is_empty() {
        let h = node.mine(mining, 1)?;
        blocks += 1;
        let block = node.rpc("getblock", &[&h])?;
        let before = pending.len();
        for id in block["tx"]
            .as_array()
            .context("missing block transactions")?
        {
            let id = string(id)?;
            if pending.remove(id) {
                locations.push((id.into(), h.clone()));
            }
        }
        ensure!(pending.len() < before, "no pending Asserts mined");
    }
    let mut assembled = Assembler::new(data.len())?;
    let mut selected = None;
    let mut nlabels = 0;
    let mut measured = (0, 0);
    let mut label_file = labels_out.map(|_| tempfile::tempfile()).transpose()?;
    for (id, h) in locations {
        let tx = node.rpc("getrawtransaction", &[&id, "1", &h])?;
        measured.0 += num(&tx["weight"])?;
        measured.1 += num(&tx["vsize"])?;
        for vin in tx["vin"].as_array().context("missing inputs")? {
            let point = OutPoint::new(string(&vin["txid"])?.parse()?, num(&vin["vout"])? as u32);
            let p = &prepared[manifest
                .remove(&point)
                .context("duplicate or unknown funded outpoint")?];
            let mut w: Witness = vin["txinwitness"]
                .as_array()
                .context("missing witness")?
                .iter()
                .map(|x| Ok(hex::decode(string(x)?)?))
                .collect::<Result<_>>()?;
            ensure!(
                w.pop() == Some(p.path.control.clone()) && w.pop() == Some(p.path.script.clone()),
                "incorrect funded script path"
            );
            let items = p.witness.len() / p.slots.len();
            ensure!(w.len() == items * p.slots.len(), "invalid witness count");
            for ((s, ends), w) in p.slots.iter().zip(&p.ends).zip(w.chunks_exact(items)) {
                let op = open(&p.p, ends, w, p.reverse)?;
                let v = logical_value(&op.rank, p.p.method, s.bits)?;
                let final_slot = s.start + s.bits == data.len() * 8;
                if all || label_file.is_some() || final_slot {
                    let piece = dir.path().join(s.start.to_string());
                    let conv: Translation =
                        bincode::deserialize_from(BufReader::new(File::open(&piece)?))?;
                    let labels = conv.recover(&op)?;
                    fs::remove_file(piece)?;
                    ensure!(labels.len() == s.bits, "wrong label count");
                    nlabels += labels.len();
                    if final_slot {
                        selected = Some((v.bit((s.bits - 1) as u64) as usize, labels[0]));
                    }
                    if let Some(f) = &mut label_file {
                        f.seek(SeekFrom::Start(s.start as u64 * 32))?;
                        f.write_all(labels.as_flattened())?;
                    }
                }
                assembled.insert(*s, v)?;
            }
        }
    }
    ensure!(
        manifest.is_empty() && measured == (weight, vbytes),
        "incomplete or inconsistent Core replay"
    );
    let stream = assembled.finish()?;
    ensure!(stream == data, "recovered proof differs");
    let (bit, label) = selected.context("missing final label")?;
    let witness = [label.to_vec()];
    reject(
        &node,
        serialize_hex(&spend(&[(&lock_paths[1 - bit], &witness)], &coins)),
    )?;
    let id = node.rpc(
        "sendrawtransaction",
        &[&serialize_hex(&spend(
            &[(&lock_paths[bit], &witness)],
            &coins,
        ))],
    )?;
    let block = node.mine(mining, 1)?;
    node.rpc("getrawtransaction", &[string(&id)?, "1", &block])?;
    if let Some(p) = recovered {
        fs::write(p, stream)?;
    }
    if let (Some(p), Some(mut f)) = (labels_out, label_file) {
        ensure!(nlabels == 8 * data.len(), "missing labels");
        f.rewind()?;
        std::io::copy(&mut f, &mut File::create(p)?)?;
    }
    Ok(ReplayResult {
        bytes: data.len(),
        txs: plan.len(),
        weight,
        vbytes,
        blocks,
        labels: nlabels,
    })
}
