//! Make the complete direct dictionary before funding. Commit contiguous
//! blocks so the receiver can stream the tables without trusting the disk.
use super::{Private, Receiver, Setup, ordered_map};
use crate::{
    Key, Pair, random_key,
    sealed::{
        Root,
        lookup::{BITS, GROUP, Master, count, positions, public_bytes, record, recover, table_len},
    },
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha512};
use std::{fs, path::Path};
use tempfile::TempDir;

// Align each block to a byte boundary and keep a worker under 40 MB of tape.
const BLOCK: usize = 32 * GROUP;
const SYMBOLS: usize = 32 * 3;

pub(super) struct Book {
    bits: usize,
    ctx: Key,
    locks: Root,
    hashes: Vec<Root>,
    dir: TempDir,
}

pub(super) fn setup(bits: usize) -> Result<Setup> {
    let dir = tempfile::tempdir()?;
    let ctx = random_key();
    let master = Master::new(bits);
    let starts: Vec<_> = (0..bits).step_by(BLOCK).collect();
    let hashes = ordered_map(&starts, |&start| {
        let width = BLOCK.min(bits - start);
        let mut tape = Vec::with_capacity(usize::try_from(public_bytes(width, 1)?)?);
        for (pos, n) in positions(width) {
            master.table(&ctx, start + pos, n, &mut tape)?;
        }
        fs::write(dir.path().join(start.to_string()), &tape)?;
        Ok(Sha512::digest(&tape).into())
    })?;
    let book = Book {
        bits,
        ctx,
        locks: master.lock_digest(&ctx),
        hashes,
        dir,
    };
    // The leftmost pair of locks belongs to the first bit.
    let first = book.read(0)?;
    let locks: Pair = [first[..32].try_into()?, first[32..64].try_into()?];
    Ok(Setup {
        root: book.root(),
        private: Private::Direct(master),
        receiver: Receiver::Direct(book),
        locks,
    })
}

impl Book {
    fn root(&self) -> Root {
        let mut h = Sha512::new();
        h.update(b"pq-research/sealed-direct/v3/manifest-locks");
        h.update(self.ctx);
        h.update((self.bits as u64).to_be_bytes());
        h.update([GROUP as u8, BITS as u8]);
        h.update((SYMBOLS as u64).to_be_bytes());
        h.update(self.locks);
        h.update(self.hashes.as_flattened());
        h.finalize().into()
    }

    fn read(&self, i: usize) -> Result<Vec<u8>> {
        let tape = fs::read(self.dir.path().join((i * BLOCK).to_string()))?;
        ensure!(
            Sha512::digest(&tape)[..] == self.hashes[i],
            "wrong direct dictionary commitment"
        );
        Ok(tape)
    }

    /// No proof bytes or master keys are available to this decoder.
    pub(super) fn translate(
        &self,
        plain: &[u8],
        labels_out: Option<&Path>,
        receipt: Option<&Path>,
    ) -> Result<(Vec<u8>, usize, usize, Key)> {
        let (tokens, rest) = plain.as_chunks::<32>();
        ensure!(
            rest.is_empty() && tokens.len() == count(self.bits),
            "incorrect direct packet length"
        );
        let groups: Vec<_> = tokens.chunks(SYMBOLS).enumerate().collect();
        ensure!(
            groups.len() == self.hashes.len(),
            "missing direct commitments"
        );
        let blocks = ordered_map(&groups, |&(index, chunk)| {
            let block = self.read(index)?;
            let mut tape = block.as_slice();
            let mut data = vec![0; BLOCK.min(self.bits - index * BLOCK) / 8];
            let mut path = vec![];
            let mut active = Vec::with_capacity(data.len() * 8);
            ensure!(
                chunk.len() == count(data.len() * 8),
                "incorrect direct block length"
            );
            for ((offset, n), token) in positions(data.len() * 8).zip(chunk) {
                let start = index * BLOCK + offset;
                let (table, next) = tape
                    .split_at_checked(table_len(n))
                    .context("truncated direct dictionary")?;
                tape = next;
                let (v, labels) = recover(&self.ctx, start, n, table, token)?;
                if receipt.is_some() {
                    record(table, n, v, &mut path);
                }
                for j in 0..n {
                    let bit = offset + j;
                    data[bit / 8] |= ((v >> (n - j - 1)) as u8 & 1) << (7 - bit % 8);
                }
                active.extend(labels);
            }
            ensure!(
                tape.is_empty() && active.len() == data.len() * 8,
                "incomplete direct translation"
            );
            Ok((data, active, path))
        })?;
        let mut proof = Vec::with_capacity(self.bits / 8);
        let mut labels = Vec::with_capacity(self.bits);
        let mut paths = vec![];
        for (block, active, path) in blocks {
            paths.extend(path);
            proof.extend(block);
            labels.extend(active);
        }
        ensure!(
            !proof.is_empty() && proof.len() * 8 == self.bits && labels.len() == self.bits,
            "incorrect direct output width"
        );
        if let Some(path) = labels_out {
            fs::write(path, labels.as_flattened())?;
        }
        if let Some(dir) = receipt {
            ensure!(
                paths.len() == 32 * (2 * self.bits - tokens.len()),
                "incomplete receipt"
            );
            let manifest = serde_json::json!({
                "format": "sealed-direct-receipt-v1",
                "context": hex::encode(self.ctx),
                "tables": self.hashes.iter().map(hex::encode).collect::<Vec<_>>(),
                "labels_sha256": hex::encode(crate::hash(&[labels.as_flattened()])),
            });
            fs::write(
                dir.join("manifest.json"),
                serde_json::to_vec_pretty(&manifest)?,
            )?;
            fs::write(dir.join("proof.bin"), &proof)?;
            fs::write(dir.join("paths.bin"), paths)?;
        }
        let bit = (proof[0] >> 7) as usize;
        Ok((proof, labels.len(), bit, labels[0]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_a_changed_tape_and_a_malformed_packet() -> Result<()> {
        let data = [0xff; 13];
        let s = setup(data.len() * 8)?;
        let Private::Direct(signer) = s.private else {
            panic!("direct setup")
        };
        let Receiver::Direct(book) = s.receiver else {
            panic!("direct decoder")
        };
        let token = signer.sign(&data)?;
        let (proof, n, bit, label) = book.translate(&token, None, None)?;
        assert_eq!(proof, data);
        assert_eq!((n, bit), (104, 1));
        assert_eq!(crate::hash(&[&label]), s.locks[bit]);
        assert!(book.translate(&token[1..], None, None).is_err());
        assert!(
            book.translate(&token[..token.len() - 32], None, None)
                .is_err()
        );
        let mut wrong = token.clone();
        wrong[0] ^= 1;
        assert!(book.translate(&wrong, None, None).is_err());
        let mut tape = book.read(0)?;
        tape[0] ^= 1;
        fs::write(book.dir.path().join("0"), tape)?;
        assert!(book.translate(&token, None, None).is_err());
        Ok(())
    }
}
