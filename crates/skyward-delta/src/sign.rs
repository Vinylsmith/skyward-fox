//! Who vouches for an update. Its signatures are of what names its head, and
//! through that of every byte of it, and are held against the phone's own
//! keys before anything else of the file is so much as unpacked.
//!
//! The keys that sign stay with whoever makes ROMs: this only says what is
//! to be signed ([`message`]) and puts the signatures in ([`put`]).

//!
//! An update is signed twice, with ECDSA on P-256 and with ML-DSA-87 (FIPS
//! 204), and both have to hold. A quantum computer that breaks the first
//! leaves the second, and a mistake found in the second, which is young,
//! leaves the first. What they sign goes by SHA-256, for which a quantum
//! computer finds no other file in any time that counts.

use crate::format::Before;
use anyhow::{ensure, Context, Result};
use base64::prelude::{Engine, BASE64_STANDARD};
use ml_dsa::MlDsa87;
use p256::ecdsa::signature::Verifier as _;
use p256::pkcs8::DecodePublicKey as _;
use std::io::{Read, Seek, SeekFrom, Write};

/// What the message signed starts with: a key that also signs other things
/// signs none of them as an update, nor an update as one of them.
const PURPOSE: &[u8] = b"Skyward ROM update\0";

/// How long a signature with ML-DSA-87 is.
const ML_DSA_LONG: usize = 4627;

/// The most an ECDSA signature in DER and one with ML-DSA-87 take together,
/// one after the other.
pub(crate) const SIGNATURES_MOST: usize = 72 + ML_DSA_LONG;

/// The two public keys of whoever signs updates.
#[derive(Debug, Clone, PartialEq)]
pub struct Key {
    p256: p256::ecdsa::VerifyingKey,
    ml_dsa: ml_dsa::VerifyingKey<MlDsa87>,
}

impl Key {
    /// From each key's SubjectPublicKeyInfo in DER, as `openssl pkey
    /// -pubout -outform DER` gives it.
    fn from_der(p256: &[u8], ml_dsa: &[u8]) -> Result<Key> {
        use ml_dsa::pkcs8::DecodePublicKey as _;
        Ok(Key {
            p256: p256::ecdsa::VerifyingKey::from_public_key_der(p256).context("read the P-256 key")?,
            ml_dsa: ml_dsa::VerifyingKey::from_public_key_der(ml_dsa).map_err(|e| anyhow::anyhow!("read the ML-DSA-87 key: {e}"))?,
        })
    }

    /// From the base64 of the same, as a phone's configuration holds them.
    pub fn from_base64(p256: &str, ml_dsa: &str) -> Result<Key> {
        let der = |text: &str| BASE64_STANDARD.decode(text).context("a key is no base64");
        Key::from_der(&der(p256)?, &der(ml_dsa)?)
    }
}

/// The base64 a phone's configuration holds of a public key in PEM.
pub fn base64_of_pem(pem: &str) -> Result<String> {
    let inside = pem.trim().strip_prefix("-----BEGIN PUBLIC KEY-----").and_then(|p| p.strip_suffix("-----END PUBLIC KEY-----"));
    Ok(inside.context("the file holds no public key in PEM")?.split_whitespace().collect())
}

/// What makes an update one to go by.
#[derive(Debug, Clone, Copy)]
pub enum Trust<'a> {
    /// Both signatures of one of these; with none of them, nothing.
    Signed(&'a [Key]),
    /// Its name, which came from somewhere that is trusted.
    Named(crate::format::Sum),
    /// Nothing: only to look at one, or to try one out on files.
    Anyone,
}

/// Why nobody vouches for an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Untrusted {
    Unsigned,
    /// Its signatures are not both by one of the keys, or not of this
    /// update.
    Unverified,
}

impl std::fmt::Display for Untrusted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Untrusted::Unsigned => "the update is not signed",
            Untrusted::Unverified => "the update is not signed with a key that is known, or was changed since",
        })
    }
}

impl std::error::Error for Untrusted {}

fn told(before: &Before) -> Vec<u8> {
    [PURPOSE, &before.signed()].concat()
}

/// Hold the signatures in `before` against `keys`.
pub(crate) fn verify(before: &Before, keys: &[Key]) -> Result<(), Untrusted> {
    use ml_dsa::signature::Verifier as _;
    if before.signatures.is_empty() {
        return Err(Untrusted::Unsigned);
    }
    let read = || {
        let (p256, ml_dsa) = before.signatures.split_at_checked(before.signatures.len().checked_sub(ML_DSA_LONG)?)?;
        Some((p256::ecdsa::Signature::from_der(p256).ok()?, ml_dsa::Signature::<MlDsa87>::try_from(ml_dsa).ok()?))
    };
    let (p256, ml_dsa) = read().ok_or(Untrusted::Unverified)?;
    let message = told(before);
    let by = |key: &Key| key.p256.verify(&message, &p256).is_ok() && key.ml_dsa.verify(&message, &ml_dsa).is_ok();
    if keys.iter().any(by) { Ok(()) } else { Err(Untrusted::Unverified) }
}

/// What to sign of the update `file` with both keys, as it is: with
/// ECDSA over its SHA-256, and with ML-DSA-87 and no context.
pub fn message(file: &mut (impl Read + Seek)) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(0))?;
    Ok(told(&Before::read(file)?))
}

/// Put the signatures, `p256` in DER, into the update `file`, once both
/// are by `key`.
pub fn put(file: &mut (impl Read + Write + Seek), p256: &[u8], ml_dsa: &[u8], key: &Key) -> Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let mut before = Before::read(file)?;
    before.signatures = [p256, ml_dsa].concat();
    ensure!(before.signatures.len() <= SIGNATURES_MOST, "the signatures take {} bytes", before.signatures.len());
    verify(&before, std::slice::from_ref(key)).context("the private keys are not those of the public ones")?;
    file.seek(SeekFrom::Start(0))?;
    before.write(file)?;
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::tests::file;
    use crate::format::Delta;
    use ml_dsa::KeyInit as _;
    use std::io::Cursor;

    struct Private {
        p256: p256::ecdsa::SigningKey,
        ml_dsa: ml_dsa::SigningKey<MlDsa87>,
    }

    impl Private {
        fn new(seed: u8) -> Private {
            Private { p256: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(), ml_dsa: ml_dsa::SigningKey::new(&[seed; 32].into()) }
        }

        fn public(&self) -> Key {
            use ml_dsa::signature::Keypair as _;
            Key { p256: *self.p256.verifying_key(), ml_dsa: self.ml_dsa.verifying_key() }
        }

        fn signatures(&self, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
            use ml_dsa::signature::Signer as _;
            let p256: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&self.p256, message);
            (p256.to_der().as_bytes().to_vec(), self.ml_dsa.sign(message).encode().to_vec())
        }

        fn sign(&self, file: &[u8]) -> Vec<u8> {
            let mut file = Cursor::new(file.to_vec());
            let (p256, ml_dsa) = self.signatures(&message(&mut file).unwrap());
            put(&mut file, &p256, &ml_dsa, &self.public()).unwrap();
            file.into_inner()
        }
    }

    fn untrusted(file: &[u8], keys: &[Key]) -> Option<Untrusted> {
        Delta::open(file, Trust::Signed(keys)).err().map(|e| e.downcast().unwrap())
    }

    #[test]
    fn only_an_update_signed_with_keys_that_are_known_opens() {
        let (ours, other) = (Private::new(1), Private::new(2));
        let (file, name) = file();
        assert_eq!(untrusted(&file, &[ours.public()]), Some(Untrusted::Unsigned));
        let signed = ours.sign(&file);
        assert_eq!(signed.len(), file.len());
        assert_eq!(untrusted(&signed, &[ours.public()]), None);
        assert_eq!(untrusted(&signed, &[other.public(), ours.public()]), None);
        assert_eq!(untrusted(&signed, &[other.public()]), Some(Untrusted::Unverified));
        assert_eq!(untrusted(&signed, &[]), Some(Untrusted::Unverified), "a phone that knows no key takes nothing");
        assert_eq!(untrusted(&other.sign(&signed), &[ours.public()]), Some(Untrusted::Unverified), "signed anew, only that counts");
        Delta::open(&signed[..], Trust::Named(name)).unwrap();
    }

    #[test]
    fn one_good_signature_of_the_two_is_none() {
        let (ours, other) = (Private::new(1), Private::new(2));
        let mut file = Cursor::new(file().0);
        let told = message(&mut file).unwrap();
        let ((p256, ml_dsa), (p256_other, ml_dsa_other)) = (ours.signatures(&told), other.signatures(&told));
        let mut try_with = |p256: &[u8], ml_dsa: &[u8]| {
            file.set_position(0);
            let mut before = Before::read(&mut file).unwrap();
            before.signatures = [p256, ml_dsa].concat();
            verify(&before, &[ours.public(), other.public()])
        };
        assert_eq!(try_with(&p256, &ml_dsa), Ok(()));
        assert_eq!(try_with(&p256_other, &ml_dsa_other), Ok(()));
        for (p256, ml_dsa) in [(&p256, &ml_dsa_other), (&p256_other, &ml_dsa), (&p256, &vec![]), (&vec![], &ml_dsa), (&p256, &vec![0; ML_DSA_LONG])] {
            assert_eq!(try_with(p256, ml_dsa), Err(Untrusted::Unverified), "of two keys, or missing");
        }
        // Each half is held on its own: a wrong key for either is enough.
        let half = |p256: &Private, ml_dsa: &Private| Key { p256: p256.public().p256, ml_dsa: ml_dsa.public().ml_dsa };
        let signed = ours.sign(file.get_ref());
        for key in [half(&ours, &other), half(&other, &ours)] {
            assert_eq!(untrusted(&signed, &[key]), Some(Untrusted::Unverified));
        }
    }

    #[test]
    fn nothing_of_a_signed_update_can_be_changed() {
        let ours = Private::new(1);
        let signed = ours.sign(&file().0);
        let keys = [ours.public()];
        let read = |file: &[u8]| -> Result<Vec<Vec<u8>>> {
            let mut delta = Delta::open(file, Trust::Signed(&keys))?;
            std::iter::from_fn(|| delta.chunk().transpose()).collect()
        };
        let whole = read(&signed).unwrap();
        let chunks = signed.len() - Delta::open(&signed[..], Trust::Anyone).unwrap().head.chunks.iter().map(|c| c.stored as usize).sum::<usize>();
        let signatures = 56 + 72..56 + SIGNATURES_MOST;
        for at in (0..signed.len()).filter(|at| !signatures.contains(at) || at % 41 == 0) {
            let mut changed = signed.clone();
            changed[at] ^= 1;
            let read = read(&changed);
            assert!(read.is_err() || at >= chunks && read.unwrap() == whole, "byte {at} changed");
        }
    }

    #[test]
    fn signatures_of_something_else_count_for_nothing() {
        let ours = Private::new(1);
        let mut file = Cursor::new(file().0);
        let all = message(&mut file).unwrap();
        for wrong in [&all[PURPOSE.len()..], b"{\"serial\":1}"] {
            let (p256, ml_dsa) = ours.signatures(wrong);
            assert!(put(&mut file, &p256, &ml_dsa, &ours.public()).is_err());
        }
        assert!(put(&mut file, &[0; 100], &[0; ML_DSA_LONG], &ours.public()).is_err());
        assert_eq!(untrusted(file.get_ref(), &[ours.public()]), Some(Untrusted::Unsigned), "nothing was put in");
    }
}
