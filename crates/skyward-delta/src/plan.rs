//! Where everything goes, worked out before anything is written: which
//! blocks of the installed ROM stay in their places as part of the new one,
//! which free ones take what comes, and the metadata that makes the new
//! ROM's partitions of both.
//!
//! No block the installed ROM is made of is ever written to, and none ends
//! up in two places of the new ROM: one it has twice is copied. Every place
//! where a partition goes on elsewhere in super takes room in the metadata
//! and a step in every read across it, so where there are too many, the
//! shortest stretches are copied to lie next to their neighbours.

use crate::format::{Head, Run, Span, Sum};
use crate::view::{extents, push, spans, within};
use crate::BLOCK;
use anyhow::{ensure, Context, Result};
use skyward_lp::{Metadata, SECTOR_SIZE};

/// How many extents the partitions are kept to where copying can do it.
const EXTENTS_WANTED: usize = 1000;

/// Why an update cannot go onto this phone as it is. Nothing was written
/// then, and the whole ROM can still be installed.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// What is installed is not the ROM the update starts from.
    OtherRom(String),
    /// The new ROM is installed already.
    Installed,
    /// Super has too little free: blocks needed, and free.
    NoRoom { needed: u64, free: u64 },
    /// The new ROM would lie in more pieces than the metadata can name.
    Pieces(usize),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::OtherRom(why) => write!(f, "the update does not start from the installed ROM: {why}"),
            Refused::Installed => write!(f, "the update is installed already"),
            Refused::NoRoom { needed, free } => write!(f, "the update needs {} bytes of super, and {} are free", needed * BLOCK, free * BLOCK),
            Refused::Pieces(pieces) => write!(f, "the new ROM would lie in {pieces} pieces, more than super's metadata can name"),
        }
    }
}

impl std::error::Error for Refused {}

pub struct Plan {
    /// Super's metadata as it is, and as it makes the new ROM.
    pub before: Metadata,
    pub after: Metadata,
    /// Where the blocks the update brings along go, in their order.
    pub brought: Vec<Span>,
    /// Blocks copied: from where, and to where.
    pub copies: Vec<(u64, Span)>,
    /// The partitions outside super that get another image, from this update
    /// or one before it.
    pub images: Vec<Outside>,
}

/// A partition outside super that gets another image.
#[derive(Debug, Clone)]
pub struct Outside {
    pub name: String,
    pub sha256: Sum,
    /// Where in super the new image waits, and where what it takes the
    /// place of is kept.
    pub waiting: Vec<Span>,
    pub kept: Vec<Span>,
}

/// What super holds that the metadata an update is planned with does not
/// tell of: where several go in one after the other, and only the last is
/// switched to, the ROM that is still installed and what waits by then.
#[derive(Default)]
pub struct Aside {
    pub installed: Vec<Span>,
    pub images: Vec<Outside>,
}

impl Aside {
    fn spans(&self) -> impl Iterator<Item = &Span> {
        self.installed.iter().chain(self.images.iter().flat_map(|i| i.waiting.iter().chain(&i.kept)))
    }
}

fn blocks(spans: &[Span]) -> u64 {
    spans.iter().map(|s| s.1).sum()
}

#[derive(Clone, Copy)]
enum From {
    /// Stays where it is; its place among those that do, shortest first.
    Stays(u64, usize),
    Copied(u64),
    Brought,
    Made,
}

#[derive(Clone, Copy)]
struct Piece {
    blocks: u64,
    from: From,
}

struct Free {
    /// The free regions, the last the largest.
    regions: Vec<Span>,
}

impl Free {
    fn take(&mut self, mut blocks: u64) -> Vec<Span> {
        let mut taken = Vec::new();
        while blocks != 0 {
            let region = self.regions.last_mut().expect("what is taken was held against what is free");
            let some = blocks.min(region.1);
            push(&mut taken, Span(region.0, some));
            *region = Span(region.0 + some, region.1 - some);
            if region.1 == 0 {
                self.regions.pop();
            }
            blocks -= some;
        }
        taken
    }
}

/// The free regions of super as `md` and `aside` have it, smallest first.
fn free(md: &Metadata, aside: &Aside) -> Result<Vec<Span>> {
    let device = &md.block_devices[0];
    let mut used = Vec::new();
    for partition in &md.partitions {
        used.extend(spans(partition)?);
    }
    used.sort_unstable_by_key(|s| s.0);
    let last = device.size / BLOCK;
    let mut at = (device.first_logical_sector * SECTOR_SIZE).div_ceil(BLOCK);
    let mut end = at;
    for span in &used {
        ensure!(span.0 >= end && span.end() <= last, "blocks {} to {} of super are used twice, or not its own", span.0, span.end());
        end = span.end();
    }
    // The ROMs share most of their blocks.
    used.extend(aside.spans());
    used.sort_unstable_by_key(|s| s.0);
    let mut free = Vec::new();
    for span in used.into_iter().chain([Span(last, 0)]) {
        push(&mut free, Span(at, span.0.saturating_sub(at)));
        at = at.max(span.end());
    }
    free.sort_by_key(|s| (s.1, std::cmp::Reverse(s.0)));
    Ok(free)
}

/// Hold the partitions `md` has against the ones `head` starts from.
fn known(md: &Metadata, head: &Head) -> Result<()> {
    ensure!(md.block_devices.len() == 1, "super lies on {} devices", md.block_devices.len());
    ensure!(md.geometry.logical_block_size as u64 == BLOCK, "super has blocks of {} bytes", md.geometry.logical_block_size);
    for old in &head.old {
        let have = md.partition(&old.name).with_context(|| Refused::OtherRom(format!("super holds no {}", old.name)))?.bytes();
        ensure!(have == old.blocks * BLOCK, Refused::OtherRom(format!("{} has {have} bytes, not {}", old.name, old.blocks * BLOCK)));
    }
    // One the update knows nothing of could be laid over the system, and
    // would not fit the new one.
    if let Some(other) = md.partitions.iter().find(|p| !p.extents.is_empty() && !head.old.iter().any(|o| o.name == p.name)) {
        return Err(Refused::OtherRom(format!("super also holds {}", other.name)).into());
    }
    Ok(())
}

impl Plan {
    pub fn new(md: &Metadata, head: &Head, aside: &Aside) -> Result<Plan> {
        let before = Metadata { damaged: Vec::new(), ..md.clone() };
        known(&before, head)?;
        let free = free(&before, aside)?;
        let mut partitions = pieces(&before, head)?;

        // Those that stay, shortest first, and what copying the first of
        // them, the first two and so on adds to what is needed.
        let mut stay: Vec<&mut Piece> = partitions.iter_mut().flatten().filter(|p| matches!(p.from, From::Stays(..))).collect();
        stay.sort_by_key(|p| p.blocks);
        let mut needed = vec![0; 1];
        for (at, piece) in stay.into_iter().enumerate() {
            if let From::Stays(_, place) = &mut piece.from {
                *place = at;
            }
            needed.push(needed[at] + piece.blocks);
        }
        let moved: u64 = partitions.iter().flatten().filter(|p| !matches!(p.from, From::Stays(..))).map(|p| p.blocks).sum();
        let raw: u64 = head.raw.iter().map(|r| r.blocks).sum();
        let room: u64 = free.iter().map(|s| s.1).sum();
        // What an earlier update found in a partition's place is kept already.
        let found: u64 = head.raw.iter().filter(|r| !keeps(&aside.images, &r.name, r.blocks)).map(|r| r.blocks).sum();
        let least = moved + raw + found;
        ensure!(least <= room, Refused::NoRoom { needed: least, free: room });

        // The more is copied, the fewer extents there are; as few copies as
        // do are made.
        let most = needed.partition_point(|n| least + n <= room) - 1;
        let build = |copied: usize| build(&before, head, aside, &partitions, copied, Free { regions: free.clone() });
        let fits = |plan: &Plan| skyward_lp::to_bytes(&plan.after).is_ok();
        let count = |plan: &Plan| plan.after.partitions.iter().map(|p| p.extents.len()).sum::<usize>();
        let fewest = |good: &dyn Fn(&Plan) -> bool| -> Option<Plan> {
            let mut found = Some(build(most)).filter(|p| good(p))?;
            let (mut low, mut high) = (0, most);
            while low < high {
                let middle = (low + high) / 2;
                let plan = build(middle);
                if good(&plan) {
                    (found, high) = (plan, middle);
                } else {
                    low = middle + 1;
                }
            }
            Some(found)
        };
        let plan = fewest(&|p| count(p) <= EXTENTS_WANTED && fits(p)).or_else(|| fewest(&fits));
        let plan = plan.ok_or_else(|| Refused::Pieces(count(&build(most))))?;
        for group in plan.after.groups.iter().enumerate().filter(|(_, g)| g.maximum_size != 0) {
            let holds: u64 = plan.after.partitions.iter().filter(|p| p.group == group.0).map(|p| p.bytes()).sum();
            let (needed, free) = (holds / BLOCK, group.1.maximum_size / BLOCK);
            ensure!(needed <= free, Refused::NoRoom { needed, free });
        }
        Ok(plan)
    }

    /// How many blocks the update writes in all but the metadata.
    pub fn copied(&self) -> u64 {
        self.copies.iter().map(|(_, to)| to.1).sum()
    }
}

/// What each partition of the new ROM is made of. Of the pieces that take
/// the same block of super the longest has it, and the others copy it.
fn pieces(before: &Metadata, head: &Head) -> Result<Vec<Vec<Piece>>> {
    let old = head
        .old
        .iter()
        .map(|o| spans(before.partition(&o.name).expect("known has found it")))
        .collect::<Result<Vec<_>>>()?;
    let mut partitions: Vec<Vec<Piece>> = Vec::new();
    for new in &head.new {
        let mut pieces = Vec::new();
        for run in &new.runs {
            match *run {
                Run::Old(of, block, blocks) => {
                    for span in within(&old[of], block, blocks) {
                        pieces.push(Piece { blocks: span.1, from: From::Stays(span.0, 0) });
                    }
                }
                Run::New(blocks) => pieces.push(Piece { blocks, from: From::Brought }),
                Run::Made(blocks) => pieces.push(Piece { blocks, from: From::Made }),
            }
        }
        partitions.push(pieces);
    }
    let mut order: Vec<(u64, usize, usize)> = Vec::new();
    for (k, pieces) in partitions.iter().enumerate() {
        order.extend(pieces.iter().enumerate().filter(|(_, p)| matches!(p.from, From::Stays(..))).map(|(i, p)| (p.blocks, k, i)));
    }
    order.sort_by_key(|&(blocks, k, i)| (std::cmp::Reverse(blocks), k, i));
    let mut taken = vec![false; (before.block_devices[0].size / BLOCK) as usize];
    let mut split: Vec<Vec<Vec<Piece>>> = partitions.iter().map(|p| p.iter().map(|piece| vec![*piece]).collect()).collect();
    for (blocks, k, i) in order {
        let From::Stays(at, _) = partitions[k][i].from else { unreachable!("only those that stay are in order") };
        let mut parts: Vec<Piece> = Vec::new();
        for block in at..at + blocks {
            let twice = std::mem::replace(&mut taken[block as usize], true);
            match parts.last_mut() {
                Some(last) if matches!(last.from, From::Copied(_)) == twice => last.blocks += 1,
                _ => parts.push(Piece { blocks: 1, from: if twice { From::Copied(block) } else { From::Stays(block, 0) } }),
            }
        }
        split[k][i] = parts;
    }
    Ok(split.into_iter().map(|p| p.concat()).collect())
}

/// Whether `images` has room for `blocks` blocks of what is in the partition
/// `name` now.
fn keeps(images: &[Outside], name: &str, needed: u64) -> bool {
    images.iter().any(|i| i.name == name && blocks(&i.kept) >= needed)
}

/// The plan in which the `copied` shortest pieces that could stay do not.
fn build(before: &Metadata, head: &Head, aside: &Aside, partitions: &[Vec<Piece>], copied: usize, mut free: Free) -> Plan {
    let mut plan =
        Plan { before: before.clone(), after: before.clone(), brought: Vec::new(), copies: Vec::new(), images: aside.images.clone() };
    for (new, pieces) in head.new.iter().zip(partitions) {
        let mut made_of = Vec::new();
        for piece in pieces {
            let from = match piece.from {
                From::Stays(at, place) if place >= copied => {
                    push(&mut made_of, Span(at, piece.blocks));
                    continue;
                }
                From::Stays(at, _) | From::Copied(at) => Some(at),
                From::Brought | From::Made => None,
            };
            let mut from = from;
            for to in free.take(piece.blocks) {
                push(&mut made_of, to);
                if let Some(at) = &mut from {
                    plan.copies.push((*at, to));
                    *at += to.1;
                }
                if matches!(piece.from, From::Brought) {
                    push(&mut plan.brought, to);
                }
            }
        }
        let partition = plan.after.partitions.iter_mut().find(|p| p.name == new.held.name).expect("known has found it");
        partition.extents = extents(&made_of);
    }
    for raw in &head.raw {
        let waiting = free.take(raw.blocks);
        waiting.iter().for_each(|span| push(&mut plan.brought, *span));
        let kept = (!keeps(&plan.images, &raw.name, raw.blocks)).then(|| free.take(raw.blocks));
        match plan.images.iter_mut().find(|i| i.name == raw.name) {
            Some(image) => {
                (image.sha256, image.waiting) = (raw.sha256, waiting);
                image.kept = kept.unwrap_or(std::mem::take(&mut image.kept));
            }
            None => plan.images.push(Outside { name: raw.name.clone(), sha256: raw.sha256, waiting, kept: kept.unwrap_or_default() }),
        }
    }
    plan
}
