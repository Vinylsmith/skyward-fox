//! A partition as the metadata of super makes it up: block for block, as
//! the system would see it, without the kernel having to map it.

use crate::format::{sampled, Held, Span, Sum};
use crate::BLOCK;
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use skyward_lp::{Extent, Metadata, Partition, Store, SECTOR_SIZE};

const PER_BLOCK: u64 = BLOCK / SECTOR_SIZE;

/// How many blocks are read or written at once.
pub const AT_ONCE: u64 = 256;

/// The blocks of super a partition's extents name, in the partition's order.
pub fn spans(partition: &Partition) -> Result<Vec<Span>> {
    let mut spans = Vec::new();
    for extent in &partition.extents {
        let &Extent::Linear { sectors, device: 0, sector } = extent else { bail!("{} has {extent:?}", partition.name) };
        let whole = sectors.is_multiple_of(PER_BLOCK) && sector.is_multiple_of(PER_BLOCK);
        ensure!(whole, "{} has {sectors} sectors from {sector} on, which are not whole blocks", partition.name);
        push(&mut spans, Span(sector / PER_BLOCK, sectors / PER_BLOCK));
    }
    Ok(spans)
}

/// Add `span` to the end of `spans`, to the last one where it goes on.
pub fn push(spans: &mut Vec<Span>, span: Span) {
    match spans.last_mut() {
        _ if span.1 == 0 => {}
        Some(last) if last.end() == span.0 => last.1 += span.1,
        _ => spans.push(span),
    }
}

/// The extents that name `spans`.
pub fn extents(spans: &[Span]) -> Vec<Extent> {
    spans.iter().map(|s| Extent::Linear { sectors: s.1 * PER_BLOCK, device: 0, sector: s.0 * PER_BLOCK }).collect()
}

/// The parts of `spans`, taken for one row of blocks, that hold its `count`
/// blocks from `block` on.
pub fn within(spans: &[Span], block: u64, count: u64) -> impl Iterator<Item = Span> + '_ {
    let mut at = 0;
    spans.iter().filter_map(move |span| {
        let start = at;
        at += span.1;
        let (first, end) = (block.max(start), (block + count).min(at));
        (first < end).then(|| Span(span.0 + first - start, end - first))
    })
}

/// Blocks of a store that count as one row of them.
pub struct View<'a, S> {
    store: &'a S,
    /// Each span of the store, and where in the row it begins.
    parts: Vec<(u64, Span)>,
    blocks: u64,
}

impl<'a, S: Store> View<'a, S> {
    pub fn new(store: &'a S, spans: &[Span]) -> View<'a, S> {
        let mut blocks = 0;
        let parts = spans
            .iter()
            .map(|span| {
                blocks += span.1;
                (blocks - span.1, *span)
            })
            .collect();
        View { store, parts, blocks }
    }

    /// The partition `name` of the super `store`, as `md` makes it up.
    pub fn of(store: &'a S, md: &Metadata, name: &str) -> Result<View<'a, S>> {
        let partition = md.partition(name).with_context(|| format!("super holds no {name}"))?;
        Ok(View::new(store, &spans(partition)?))
    }

    /// Give `each` every piece of the `bytes` bytes from `block` on: where
    /// it is on the store, and which of the bytes it is.
    fn pieces(&self, block: u64, bytes: usize, mut each: impl FnMut(u64, std::ops::Range<usize>) -> Result<()>) -> Result<()> {
        let count = bytes as u64 / BLOCK;
        ensure!((bytes as u64).is_multiple_of(BLOCK) && block.checked_add(count).is_some_and(|end| end <= self.blocks), "{bytes} bytes from block {block} on, of {}", self.blocks);
        let (mut at, end) = (block, block + count);
        let mut part = self.parts.partition_point(|(first, _)| *first <= block).saturating_sub(1);
        while at < end {
            let (first, span) = self.parts[part];
            let upto = end.min(first + span.1);
            each((span.0 + at - first) * BLOCK, ((at - block) * BLOCK) as usize..((upto - block) * BLOCK) as usize)?;
            at = upto;
            part += 1;
        }
        Ok(())
    }

    pub fn read(&self, block: u64, buf: &mut [u8]) -> Result<()> {
        self.pieces(block, buf.len(), |at, range| self.store.read_at(&mut buf[range], at))
    }

    pub fn write(&self, block: u64, buf: &[u8]) -> Result<()> {
        self.pieces(block, buf.len(), |at, range| self.store.write_at(&buf[range], at))
    }

    /// The SHA-256 of all of it, with what `holes` names taken for zeros.
    /// `done` is told how many blocks were read each time.
    pub fn sum(&self, holes: &[Span], done: &dyn Fn(u64)) -> Result<Sum> {
        let mut sha = Sha256::new();
        let mut buf = vec![0; (AT_ONCE * BLOCK) as usize];
        let mut at = 0;
        while at < self.blocks {
            let count = AT_ONCE.min(self.blocks - at);
            let buf = &mut buf[..(count * BLOCK) as usize];
            self.read(at, buf)?;
            for hole in holes {
                let (from, to) = (hole.0.max(at), hole.end().min(at + count));
                if from < to {
                    buf[((from - at) * BLOCK) as usize..((to - at) * BLOCK) as usize].fill(0);
                }
            }
            sha.update(&*buf);
            at += count;
            done(count);
        }
        Ok(Sum(sha.finalize().into()))
    }

    /// The SHA-256 of the few blocks that tell one build from another.
    pub fn sample(&self, holes: &[Span]) -> Result<Sum> {
        let mut sha = Sha256::new();
        let mut buf = vec![0; BLOCK as usize];
        for block in sampled(self.blocks, holes) {
            self.read(block, &mut buf)?;
            sha.update(&buf);
        }
        Ok(Sum(sha.finalize().into()))
    }

    /// Whether the few blocks looked at are those of `held`.
    pub fn looks_like(&self, held: &Held) -> Result<bool> {
        Ok(self.blocks == held.blocks && self.sample(&held.holes)? == held.sample)
    }
}
