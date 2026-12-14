pub mod circuit;
pub mod codec;
pub mod converter;
pub mod direct;
pub mod plan;
pub mod replay;
pub mod script;
pub mod sealed;
pub mod translate;
mod variable;

use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

pub type Key = [u8; 32];
pub type Pair = [Key; 2];
pub fn random_key() -> Key {
    let mut key = [0; 32];
    OsRng.fill_bytes(&mut key);
    key
}
pub fn hash(parts: &[&[u8]]) -> Key {
    let mut h = Sha256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}
pub fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().read(out);
}
pub fn xkey(parts: &[&[u8]]) -> Key {
    let mut v = [0; 32];
    shake(parts, &mut v);
    v
}
pub fn xor(a: Key, b: Key) -> Key {
    std::array::from_fn(|i| a[i] ^ b[i])
}
