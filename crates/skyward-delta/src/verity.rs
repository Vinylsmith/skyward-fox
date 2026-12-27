//! A partition's check of itself, as avbtool puts it behind its files: the
//! hash tree dm-verity reads, and the Reed-Solomon codes that correct what
//! it finds wrong. Both hang on every block of the partition and on a salt,
//! so they change whole with every build, a hundredth and a half of its
//! size; the phone works them out for itself from the salt.

use crate::{threads, BLOCK};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};

const DIGEST: u64 = 32;

/// How many bytes one codeword checks, and how many it adds: 255 in all.
const CHECKED: u64 = 253;
const ADDED: u64 = 2;

/// Reads whole blocks of a partition, from the block given on.
pub type Reader<'a> = dyn Fn(u64, &mut [u8]) -> Result<()> + Sync + 'a;

/// How many blocks each level of the tree over `data` blocks takes, from
/// the one over the data to the one block at the top.
fn levels(data: u64) -> Vec<u64> {
    let mut levels = Vec::new();
    let mut below = data;
    while below > 1 {
        below = (below * DIGEST).div_ceil(BLOCK);
        levels.push(below);
    }
    levels
}

pub fn tree_blocks(data: u64) -> u64 {
    levels(data).iter().sum()
}

pub fn fec_blocks(checked: u64) -> u64 {
    checked.div_ceil(CHECKED) * ADDED
}

/// Do `work` for every one of `count` parts, `of` output bytes each, on
/// several threads, each given some of them in a row and where their output
/// goes.
fn split(out: &mut [u8], of: usize, work: &(dyn Fn(u64, &mut [u8]) -> Result<()> + Sync)) -> Result<()> {
    let each = (out.len() / of).div_ceil(threads()).max(1) * of;
    std::thread::scope(|scope| {
        let running: Vec<_> = out
            .chunks_mut(each)
            .enumerate()
            .map(|(k, part)| scope.spawn(move || work((k * each / of) as u64, part)))
            .collect();
        running.into_iter().try_for_each(|thread| thread.join().expect("a thread that works out blocks does not panic"))
    })
}

/// The hash tree over the first `data` blocks `read` gives: the levels as
/// they lie on the partition, the top one first.
pub fn tree(read: &Reader, data: u64, salt: &[u8]) -> Result<Vec<u8>> {
    let salted = Sha256::new_with_prefix(salt);
    let digest = |block: &[u8]| -> [u8; 32] { salted.clone().chain_update(block).finalize().into() };
    let mut tree: Vec<Vec<u8>> = Vec::new();
    for blocks in levels(data) {
        let mut level = vec![0; (blocks * BLOCK) as usize];
        let count = tree.last().map_or(data, |below| below.len() as u64 / BLOCK);
        let below = tree.last();
        split(&mut level[..(count * DIGEST) as usize], DIGEST as usize, &|first, out| {
            const AT_ONCE: usize = 256;
            let mut held = vec![0; AT_ONCE * BLOCK as usize];
            let mut at = first;
            for digests in out.chunks_mut(AT_ONCE * DIGEST as usize) {
                let count = digests.len() / DIGEST as usize;
                let blocks = match below {
                    Some(below) => &below[(at * BLOCK) as usize..][..count * BLOCK as usize],
                    None => {
                        read(at, &mut held[..count * BLOCK as usize])?;
                        &held[..count * BLOCK as usize]
                    }
                };
                for (block, to) in blocks.as_chunks::<{ BLOCK as usize }>().0.iter().zip(digests.as_chunks_mut().0) {
                    *to = digest(block);
                }
                at += count as u64;
            }
            Ok(())
        })?;
        tree.push(level);
    }
    tree.reverse();
    Ok(tree.concat())
}

/// Twice `x` in the field the codes are worked out in.
fn twice(x: u8) -> u8 {
    (x << 1) ^ (0x1d & 0u8.wrapping_sub(x >> 7))
}

/// The codes over the first `checked` blocks `read` gives. A codeword takes
/// one byte of every `rounds`th block, so that a run of bad blocks takes
/// only a byte or two from each: the codewords of round r are over the
/// blocks r, r + rounds, r + 2 rounds and so on, and past the end zeros.
pub fn fec(read: &Reader, checked: u64) -> Result<Vec<u8>> {
    const AT_ONCE: u64 = 256;
    let rounds = checked.div_ceil(CHECKED);
    let of = (ADDED * BLOCK) as usize;
    let mut out = vec![0; rounds as usize * of];
    split(&mut out, of, &|first, out| {
        let mut held = vec![0; (AT_ONCE * BLOCK) as usize];
        let (mut high, mut low) = (vec![0u8; held.len()], vec![0u8; held.len()]);
        let mut round = first;
        for codes in out.chunks_mut(AT_ONCE as usize * of) {
            let count = (codes.len() / of) as u64;
            let bytes = (count * BLOCK) as usize;
            let (high, low) = (&mut high[..bytes], &mut low[..bytes]);
            high.fill(0);
            low.fill(0);
            for step in 0..CHECKED {
                let at = round + step * rounds;
                let there = checked.saturating_sub(at).min(count);
                let held = &mut held[..bytes];
                if there != 0 {
                    read(at, &mut held[..(there * BLOCK) as usize])?;
                }
                held[(there * BLOCK) as usize..].fill(0);
                // Dividing by x² + 3x + 2, whose roots are the field's
                // first two powers of 2.
                for ((high, low), byte) in high.iter_mut().zip(low.iter_mut()).zip(held.iter()) {
                    let over = byte ^ *high;
                    let two = twice(over);
                    *high = *low ^ two ^ over;
                    *low = two;
                }
            }
            for ((code, high), low) in codes.as_chunks_mut::<2>().0.iter_mut().zip(high.iter()).zip(low.iter()) {
                code[0] = *high;
                code[1] = *low;
            }
            round += count;
        }
        Ok(())
    })?;
    Ok(out)
}

/// What the footer avbtool leaves in a partition's last bytes says of its
/// check of itself: how many blocks it checks, and the salt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    pub data: u64,
    pub salt: Vec<u8>,
}

/// Read what a partition of `blocks` says of its check of itself. None
/// where it has none, or one laid out otherwise than [`tree`] and [`fec`]
/// lay it out, which is then like any other of its blocks.
pub fn told(read: &Reader, blocks: u64) -> Result<Option<Told>> {
    let mut last = vec![0; BLOCK as usize];
    read(blocks.checked_sub(1).context("a partition of no blocks")?, &mut last)?;
    let footer = &last[last.len() - 64..];
    if &footer[..4] != b"AVBf" {
        return Ok(None);
    }
    let (at, size) = (long(footer, 20)?, long(footer, 28)?);
    if !at.is_multiple_of(BLOCK) || size > 1 << 20 || at / BLOCK + size.div_ceil(BLOCK) > blocks {
        return Ok(None);
    }
    let mut vbmeta = vec![0; size.next_multiple_of(BLOCK) as usize];
    read(at / BLOCK, &mut vbmeta)?;
    vbmeta.truncate(size as usize);
    // A partition whose footer leads to anything unexpected has its check
    // brought along; that is all that comes of it.
    Ok(hashtree(&vbmeta, blocks).unwrap_or(None))
}

fn long(from: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_be_bytes(from.get(at..at + 8).context("cut short")?.try_into().expect("eight bytes")))
}

fn word(from: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(from.get(at..at + 4).context("cut short")?.try_into().expect("four bytes")))
}

/// The descriptor of a hash tree in `vbmeta`, where there is one.
fn hashtree(vbmeta: &[u8], blocks: u64) -> Result<Option<Told>> {
    ensure!(vbmeta.get(..4) == Some(b"AVB0"), "no vbmeta");
    let start = 256u64.checked_add(long(vbmeta, 12)?).and_then(|s| s.checked_add(long(vbmeta, 96).ok()?)).context("overflows")?;
    let end = start.checked_add(long(vbmeta, 104)?).context("overflows")?;
    let mut rest = vbmeta.get(start as usize..end as usize).context("descriptors past the end")?;
    while rest.len() >= 16 {
        let length = (long(rest, 8)? as usize).checked_add(16).context("overflows")?;
        let this = rest.get(..length).context("a descriptor past the end")?;
        if long(this, 0)? == 1 {
            let (image, tree_at, tree_size) = (long(this, 20)?, long(this, 28)?, long(this, 36)?);
            let (data_block, hash_block, roots) = (word(this, 44)?, word(this, 48)?, word(this, 52)?);
            let (fec_at, fec_size) = (long(this, 56)?, long(this, 64)?);
            let algorithm = this.get(72..104).context("cut short")?;
            let (name, salt) = (word(this, 104)? as usize, word(this, 108)? as usize);
            let data = image / BLOCK;
            let known = word(this, 16)? == 1
                && u64::from(data_block) == BLOCK
                && u64::from(hash_block) == BLOCK
                && u64::from(roots) == ADDED
                && image.is_multiple_of(BLOCK)
                && (1..blocks).contains(&data)
                && tree_at == image
                && tree_size == tree_blocks(data) * BLOCK
                && fec_at == tree_at + tree_size
                && fec_size == fec_blocks(data + tree_blocks(data)) * BLOCK
                && algorithm.strip_prefix(b"sha256").is_some_and(|rest| rest.iter().all(|b| *b == 0));
            let salt = this.get(180 + name..180 + name + salt).context("a salt past the end")?;
            return Ok(known.then(|| Told { data, salt: salt.to_vec() }));
        }
        rest = &rest[length..];
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Codes worked out a codeword at a time, by long division with the
    /// field's own multiplication, as libfec's tables do it.
    fn slowly(data: &[u8], checked: u64) -> Vec<u8> {
        fn times(mut a: u8, mut b: u8) -> u8 {
            let mut product = 0;
            while b != 0 {
                if b & 1 != 0 {
                    product ^= a;
                }
                a = twice(a);
                b >>= 1;
            }
            product
        }
        let rounds = checked.div_ceil(CHECKED);
        let mut out = Vec::new();
        for i in 0..rounds * BLOCK {
            let mut word: Vec<u8> = (0..CHECKED).map(|j| data.get((i + j * rounds * BLOCK) as usize).copied().unwrap_or(0)).collect();
            word.extend([0, 0]);
            for k in 0..CHECKED as usize {
                let lead = word[k];
                word[k + 1] ^= times(lead, 3);
                word[k + 2] ^= times(lead, 2);
            }
            out.extend(&word[CHECKED as usize..]);
        }
        out
    }

    #[test]
    fn codes_are_the_remainders_of_every_rounds_bytes() {
        for checked in [1, 2, 252, 253, 254, 700] {
            let data: Vec<u8> = (0..checked * BLOCK).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
            let read = |at: u64, buf: &mut [u8]| {
                let len = buf.len();
                buf.copy_from_slice(&data[(at * BLOCK) as usize..][..len]);
                Ok(())
            };
            assert!(fec(&read, checked).unwrap() == slowly(&data, checked), "{checked} blocks");
        }
    }

    #[test]
    fn a_tree_has_its_top_first_and_one_block_there() {
        assert_eq!(levels(1), [0u64; 0]);
        assert_eq!(levels(2), [1]);
        assert_eq!(levels(128), [1]);
        assert_eq!(levels(129), [2, 1]);
        assert_eq!(levels(128 * 128 + 1), [129, 2, 1]);
        let data: Vec<u8> = (0..200 * BLOCK).map(|i| (i / 4096 + i % 251) as u8).collect();
        let read = |at: u64, buf: &mut [u8]| {
            let len = buf.len();
            buf.copy_from_slice(&data[(at * BLOCK) as usize..][..len]);
            Ok(())
        };
        let tree = tree(&read, 200, b"salt").unwrap();
        assert_eq!(tree.len() as u64, 3 * BLOCK);
        let hash = |block: &[u8]| Sha256::new().chain_update(b"salt").chain_update(block).finalize();
        let (top, low) = tree.split_at(BLOCK as usize);
        assert_eq!(top[..32], hash(&low[..4096])[..]);
        assert_eq!(top[32..64], hash(&low[4096..])[..]);
        assert!(top[64..].iter().all(|b| *b == 0));
        assert_eq!(low[199 * 32..200 * 32], hash(&data[199 * 4096..])[..]);
        assert!(low[200 * 32..].iter().all(|b| *b == 0));
    }
}
