//! The file an update comes in: a head that says what the new ROM's
//! partitions are made of, and the blocks the old ROM lacks, compressed.
//!
//! The head is named by its SHA-256, and holds the SHA-256 of every chunk
//! of blocks and of every partition, so whoever vouches for that one number
//! vouches for all of the update; [`crate::sign`] is how. Nothing of a file is used that has not
//! been held against it, and no number in it is believed: a head that says
//! anything that does not fit together is turned down whole.

use crate::sign::{self, Trust, SIGNATURES_MOST};
use crate::BLOCK;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};

/// What an update's file starts with.
pub const MAGIC: &[u8; 8] = b"SKYDELTA";
const VERSION: u32 = 2;

/// The most updates a file holds, one after the other.
const UPDATES_MOST: usize = 64;

/// How long what comes before the head is.
const BEFORE_HEAD: usize = 56 + SIGNATURES_MOST;

/// The longest head that is read, compressed or not.
const HEAD_MOST: usize = 32 << 20;

/// The most blocks a chunk holds, all of which are in memory at once.
pub const CHUNK_MOST: u64 = 4096;

/// The most blocks a partition may have: 1 TiB, past which nothing here
/// could overflow a sum of a few of them.
const BLOCKS_MOST: u64 = 1 << 28;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sum(pub [u8; 32]);

impl Sum {
    pub fn of(data: &[u8]) -> Sum {
        Sum(Sha256::digest(data).into())
    }
}

impl std::fmt::Debug for Sum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::fmt::Display for Sum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl std::str::FromStr for Sum {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Sum> {
        let mut sum = [0; 32];
        hex::decode_to_slice(text, &mut sum).with_context(|| format!("{text:?} is no SHA-256"))?;
        Ok(Sum(sum))
    }
}

impl Serialize for Sum {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Sum {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Sum, D::Error> {
        String::deserialize(from)?.parse().map_err(serde::de::Error::custom)
    }
}

/// So many blocks from one on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span(pub u64, pub u64);

impl Span {
    pub fn end(&self) -> u64 {
        self.0 + self.1
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    /// The phone both ROMs are for, by its codename.
    pub device: String,
    /// The versions of the ROM it starts from and of the one it makes.
    pub from: String,
    pub to: String,
    /// The partitions in super of the ROM it starts from.
    pub old: Vec<Held>,
    /// The same partitions as the ROM it makes has them.
    pub new: Vec<New>,
    /// Partitions of their own, outside super, that are written whole.
    pub raw: Vec<Raw>,
    pub chunks: Vec<Chunk>,
}

/// A partition in super as a ROM's own install leaves it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Held {
    pub name: String,
    pub blocks: u64,
    /// Blocks the install leaves unwritten, so that they hold whatever the
    /// phone had there. In what follows they count as zeros, and an update
    /// writes zeros there.
    pub holes: Vec<Span>,
    pub sha256: Sum,
    /// The SHA-256 of the blocks [`sampled`] names, which tells one build
    /// from another at once.
    pub sample: Sum,
}

/// A partition in super as the update makes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct New {
    pub held: Held,
    /// What it is made of, from its first block to its last.
    pub runs: Vec<Run>,
    pub verity: Option<Verity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Run {
    /// Blocks of the partition in `old` the first number counts to: from
    /// the second on, as many as the third.
    Old(usize, u64, u64),
    /// The next so many blocks of the update's own.
    New(u64),
    /// Blocks the phone works out: the partition's check of itself.
    Made(u64),
}

impl Run {
    pub fn blocks(&self) -> u64 {
        match *self {
            Run::Old(_, _, blocks) | Run::New(blocks) | Run::Made(blocks) => blocks,
        }
    }
}

/// A partition's check of itself: a hash tree over its first `data` blocks,
/// right behind them, and behind it the codes that correct both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verity {
    pub data: u64,
    pub salt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Raw {
    pub name: String,
    pub blocks: u64,
    pub sha256: Sum,
}

/// So many of the update's own blocks, compressed by themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chunk {
    pub blocks: u64,
    /// How many bytes they take in the file.
    pub stored: u64,
    /// The SHA-256 of the blocks themselves.
    pub sha256: Sum,
}

/// The blocks whose content tells which build of a ROM a partition of
/// `blocks` is from: 256 spread over it, or all where it has fewer, but for
/// those in `holes`.
pub fn sampled(blocks: u64, holes: &[Span]) -> impl Iterator<Item = u64> + '_ {
    let count = blocks.min(256);
    (0..count).map(move |i| i * blocks / count).filter(move |b| !holes.iter().any(|h| (h.0..h.end()).contains(b)))
}

fn plain(name: &str) -> bool {
    !name.is_empty() && name.len() <= 36 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl Head {
    /// How many blocks the update brings along.
    pub fn payload(&self) -> u64 {
        self.chunks.iter().map(|c| c.blocks).sum()
    }

    /// Hold everything the head says against everything else it says.
    pub fn check(&self) -> Result<()> {
        let sized = |name: &str, blocks: u64| {
            ensure!(plain(name), "{name:?} is no partition's name");
            ensure!((1..=BLOCKS_MOST).contains(&blocks), "{name} has {blocks} blocks");
            Ok(())
        };
        let held = |held: &Held| {
            sized(&held.name, held.blocks)?;
            let mut from = 0;
            for hole in &held.holes {
                let fits = hole.1 != 0 && hole.0 >= from && hole.0 <= held.blocks && hole.1 <= held.blocks - hole.0;
                ensure!(fits, "{} is unwritten at {hole:?}", held.name);
                from = hole.end();
            }
            Ok(())
        };
        let mut named = HashSet::new();
        for old in &self.old {
            held(old)?;
            ensure!(named.insert(&old.name), "{} is in the old ROM twice", old.name);
        }
        ensure!(!self.new.is_empty() && self.new.len() == self.old.len(), "{} partitions become {}", self.old.len(), self.new.len());
        let mut brought = 0u64;
        for (new, old) in self.new.iter().zip(&self.old) {
            held(&new.held)?;
            let (name, blocks) = (&new.held.name, new.held.blocks);
            ensure!(*name == old.name, "{} becomes {name}", old.name);
            let mut at = 0u64;
            for run in &new.runs {
                let takes = run.blocks();
                ensure!(takes != 0 && takes <= blocks - at, "{name} has {blocks} blocks, and {run:?} at {at}");
                match *run {
                    Run::Old(index, block, _) => {
                        let of = self.old.get(index).with_context(|| format!("{name} is made of partition {index}"))?;
                        ensure!(block <= of.blocks && takes <= of.blocks - block, "{name} is made of {} past its end: {run:?}", of.name);
                        let written = of.holes.iter().all(|h| h.end() <= block || block + takes <= h.0);
                        ensure!(written, "{name} is made of what {} leaves unwritten: {run:?}", of.name);
                    }
                    Run::New(_) => brought += takes,
                    Run::Made(_) => {
                        let verity = new.verity.as_ref().with_context(|| format!("{name} has made blocks and no check of itself"))?;
                        verity.salt()?;
                        ensure!(verity.data != 0 && at == verity.data, "{name} checks {} blocks and has the check at {at}", verity.data);
                        ensure!(takes == verity.blocks(), "{name} has a check of {takes} blocks where {} are made", verity.blocks());
                    }
                }
                at += takes;
            }
            ensure!(at == blocks, "{name} has {blocks} blocks, {at} of them told");
            let made = new.runs.iter().filter(|r| matches!(r, Run::Made(_))).count();
            ensure!(made == usize::from(new.verity.is_some()), "{name} has {made} checks of itself");
        }
        for raw in &self.raw {
            sized(&raw.name, raw.blocks)?;
            ensure!(named.insert(&raw.name), "{} is told twice", raw.name);
            brought += raw.blocks;
        }
        let mut packed = 0u64;
        for chunk in &self.chunks {
            ensure!((1..=CHUNK_MOST).contains(&chunk.blocks), "a chunk holds {} blocks", chunk.blocks);
            ensure!(chunk.stored != 0 && chunk.stored <= stored_most(chunk.blocks), "a chunk of {} blocks takes {} bytes", chunk.blocks, chunk.stored);
            packed += chunk.blocks;
        }
        ensure!(packed == brought, "the update brings {packed} blocks along and has places for {brought}");
        Ok(())
    }
}

/// The most bytes so many blocks take compressed: what does not compress
/// grows by next to nothing.
fn stored_most(blocks: u64) -> u64 {
    zstd::zstd_safe::compress_bound((blocks * BLOCK) as usize) as u64
}

impl Verity {
    pub fn salt(&self) -> Result<Vec<u8>> {
        ensure!(self.salt.len() <= 512, "a salt of {} digits", self.salt.len());
        hex::decode(&self.salt).with_context(|| format!("{:?} is no salt", self.salt))
    }

    /// How many blocks the tree and the codes take.
    pub fn blocks(&self) -> u64 {
        let tree = crate::verity::tree_blocks(self.data);
        tree + crate::verity::fec_blocks(self.data + tree)
    }
}

/// What comes before the head: the magic, the version, how long the head is
/// compressed and not, how long the signatures are, the head's SHA-256, and
/// room for the signatures, zeros past their end.
pub(crate) struct Before {
    packed: u32,
    raw: u32,
    name: Sum,
    /// Empty where there are none.
    pub signatures: Vec<u8>,
}

impl Before {
    pub fn read(from: &mut impl Read) -> Result<Before> {
        let mut before = [0; BEFORE_HEAD];
        from.read_exact(&mut before).context("the file ends before its head")?;
        ensure!(&before[..8] == MAGIC, "the file is no Skyward update");
        let number = |i: usize| u32::from_le_bytes(before[8 + i * 4..12 + i * 4].try_into().expect("four bytes"));
        ensure!(number(0) == VERSION, "the update is of version {}, and version {VERSION} is known", number(0));
        let (packed, raw, signature) = (number(1), number(2), number(3) as usize);
        ensure!(packed as usize <= HEAD_MOST && raw as usize <= HEAD_MOST, "the head takes {packed} bytes, {raw} unpacked");
        let fits = signature <= SIGNATURES_MOST && before[56 + signature..].iter().all(|b| *b == 0);
        ensure!(fits, "the file says something unknown before its head");
        let name = Sum(before[24..56].try_into().expect("32 bytes"));
        Ok(Before { packed, raw, name, signatures: before[56..56 + signature].to_vec() })
    }

    pub fn write(&self, to: &mut impl Write) -> Result<()> {
        let mut before = [0; BEFORE_HEAD];
        before[..8].copy_from_slice(MAGIC);
        before[8..20].copy_from_slice(&self.signed()[..12]);
        before[20..24].copy_from_slice(&(self.signatures.len() as u32).to_le_bytes());
        before[24..56].copy_from_slice(&self.name.0);
        before[56..56 + self.signatures.len()].copy_from_slice(&self.signatures);
        Ok(to.write_all(&before)?)
    }

    /// All of it but the signatures, which are of this.
    pub fn signed(&self) -> Vec<u8> {
        [&VERSION.to_le_bytes()[..], &self.packed.to_le_bytes(), &self.raw.to_le_bytes(), &self.name.0].concat()
    }
}

/// Write `head`, which the chunks follow, and give what names it. Nobody
/// has signed it yet.
pub fn write_head(to: &mut impl Write, head: &Head) -> Result<Sum> {
    head.check()?;
    let raw = serde_json::to_vec(head)?;
    let packed = zstd::bulk::compress(&raw, 19)?;
    ensure!(raw.len() <= HEAD_MOST, "the head takes {} bytes", raw.len());
    let name = Sum::of(&packed);
    Before { packed: packed.len() as u32, raw: raw.len() as u32, name, signatures: Vec::new() }.write(to)?;
    to.write_all(&packed)?;
    Ok(name)
}

/// An update as it is read, from its first byte to its last.
pub struct Delta<R> {
    from: R,
    pub head: Head,
    /// What names it: the SHA-256 of its head.
    pub name: Sum,
    /// Whether it has signatures, whoever's they are.
    pub signed: bool,
    next: usize,
    /// Whether the file ends with it.
    last: bool,
}

impl<R: Read + Seek> Delta<R> {
    /// Every update in the file that `open` opens, once for each: the files
    /// of updates put one after the other are a file of all of them. `trust`
    /// has to vouch for each by itself.
    pub fn all(open: impl Fn() -> Result<R>, trust: Trust) -> Result<Vec<Delta<R>>> {
        let mut all = Vec::new();
        let mut start = 0;
        loop {
            ensure!(all.len() < UPDATES_MOST, "the file holds more than {UPDATES_MOST} updates");
            let mut from = open()?;
            let size = from.seek(SeekFrom::End(0))?;
            from.seek(SeekFrom::Start(start))?;
            let mut delta = Delta::open(from, trust)?;
            start = delta.from.stream_position()? + delta.head.chunks.iter().map(|c| c.stored).sum::<u64>();
            // One cut short is the last, too, and reading it tells.
            delta.last = start >= size;
            let last = delta.last;
            all.push(delta);
            if last {
                return Ok(all);
            }
        }
    }

    /// Read every chunk and hold it against its SHA-256, then go back to
    /// the first: a file that is damaged anywhere is known to be before
    /// any of it is used.
    pub fn prove(&mut self, mut done: impl FnMut(u64)) -> Result<()> {
        let first = self.from.stream_position()?;
        while let Some(blocks) = self.chunk()? {
            done(blocks.len() as u64 / BLOCK);
        }
        self.from.seek(SeekFrom::Start(first))?;
        self.next = 0;
        Ok(())
    }
}

impl<R: Read> Delta<R> {
    /// Read the head of the one update `from` holds, once `trust` has been
    /// found to vouch for it: an error that is a [`sign::Untrusted`] says
    /// nobody does.
    pub fn open(mut from: R, trust: Trust) -> Result<Delta<R>> {
        let before = Before::read(&mut from)?;
        match trust {
            Trust::Signed(keys) => sign::verify(&before, keys)?,
            Trust::Named(name) => ensure!(before.name == name, "the update is {}, not the one asked for", before.name),
            Trust::Anyone => {}
        }
        let (name, raw) = (before.name, before.raw as usize);
        let mut head = vec![0; before.packed as usize];
        from.read_exact(&mut head).context("the file ends inside its head")?;
        ensure!(Sum::of(&head) == name, "the head is damaged");
        let head = zstd::bulk::decompress(&head, raw).context("unpack the head")?;
        ensure!(head.len() == raw, "the head is {} bytes long and says {raw}", head.len());
        let head: Head = serde_json::from_slice(&head).context("read the head")?;
        head.check().context("the head does not fit together")?;
        Ok(Delta { from, head, name, signed: !before.signatures.is_empty(), next: 0, last: true })
    }

    /// The next chunk's blocks, held against their SHA-256; none past the
    /// last, where the file has to end unless another update follows.
    pub fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let index = self.next;
        let Some(chunk) = self.head.chunks.get(index) else {
            ensure!(!self.last || self.from.read(&mut [0])? == 0, "the file goes on past its last chunk");
            return Ok(None);
        };
        let mut stored = vec![0; chunk.stored as usize];
        self.from.read_exact(&mut stored).with_context(|| format!("the file ends inside chunk {index}"))?;
        let bytes = (chunk.blocks * BLOCK) as usize;
        let blocks = zstd::bulk::decompress(&stored, bytes).with_context(|| format!("unpack chunk {index}"))?;
        ensure!(blocks.len() == bytes && Sum::of(&blocks) == chunk.sha256, "chunk {index} is damaged");
        self.next += 1;
        Ok(Some(blocks))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn head() -> Head {
        let sum = Sum([7; 32]);
        let held = |name: &str, blocks, holes| Held { name: name.into(), blocks, holes, sha256: sum, sample: sum };
        Head {
            device: "r8q".into(),
            from: "1".into(),
            to: "2".into(),
            old: vec![
                held("system", 100, vec![Span(90, 5)]),
                held("odm", 10, vec![]),
            ],
            new: vec![
                New {
                    held: held("system", 60, vec![Span(43, 17)]),
                    runs: vec![Run::Old(0, 10, 20), Run::New(5), Run::Old(1, 0, 10), Run::New(5), Run::Made(1 + 2), Run::New(17)],
                    verity: Some(Verity { data: 40, salt: "00ff".into() }),
                },
                New { held: held("odm", 5, vec![]), runs: vec![Run::Old(0, 95, 5)], verity: None },
            ],
            raw: vec![Raw { name: "boot".into(), blocks: 3, sha256: sum }],
            chunks: vec![Chunk { blocks: 30, stored: 9, sha256: sum }],
        }
    }

    fn blocks() -> Vec<u8> {
        (0..30 * BLOCK).map(|i| (i / BLOCK) as u8).collect()
    }

    /// An update, unsigned, and its name.
    pub fn file() -> (Vec<u8>, Sum) {
        let blocks = blocks();
        let stored = zstd::bulk::compress(&blocks, 3).unwrap();
        let mut head = head();
        head.chunks = vec![Chunk { blocks: 30, stored: stored.len() as u64, sha256: Sum::of(&blocks) }];
        let mut file = Vec::new();
        let name = write_head(&mut file, &head).unwrap();
        file.extend(&stored);
        (file, name)
    }

    #[test]
    fn a_head_that_does_not_fit_together_is_turned_down() {
        head().check().unwrap();
        type Change = fn(&mut Head);
        let wrong: Vec<(&str, Change)> = vec![
            ("a partition with a path for a name", |h| h.raw[0].name = "../boot".into()),
            ("a partition told twice", |h| h.raw[0].name = "odm".into()),
            ("no partitions", |h| {
                h.old.clear();
                h.new.clear()
            }),
            ("another partition in one's place", |h| h.new[1].held.name = "vendor".into()),
            ("an unwritten part past the end", |h| h.old[0].holes = vec![Span(99, 2)]),
            ("an unwritten part whose end overflows", |h| h.old[0].holes = vec![Span(50, u64::MAX)]),
            ("an unwritten part past the new end", |h| h.new[1].held.holes = vec![Span(4, 2)]),
            ("unwritten parts out of order", |h| h.old[0].holes = vec![Span(50, 5), Span(40, 5)]),
            ("blocks of an unwritten part", |h| h.new[1].runs = vec![Run::Old(0, 94, 5)]),
            ("blocks past the old partition's end", |h| h.new[1].runs = vec![Run::Old(0, 96, 5)]),
            ("blocks whose end overflows", |h| h.new[1].runs = vec![Run::Old(0, u64::MAX - 1, 5)]),
            ("blocks of no partition", |h| h.new[1].runs = vec![Run::Old(2, 0, 5)]),
            ("a run of nothing", |h| h.new[1].runs.push(Run::New(0))),
            ("a run past the new partition's end", |h| h.new[1].runs = vec![Run::Old(0, 0, 6)]),
            ("a run that overflows", |h| h.new[1].runs.push(Run::New(u64::MAX))),
            ("a partition not told to its end", |h| h.new[1].runs = vec![Run::Old(0, 0, 4)]),
            ("a check of itself in another place", |h| h.new[0].verity.as_mut().unwrap().data = 39),
            ("a check of itself nobody made", |h| h.new[1].verity = Some(Verity { data: 1, salt: String::new() })),
            ("made blocks and no check", |h| h.new[0].verity = None),
            ("a salt that is none", |h| h.new[0].verity.as_mut().unwrap().salt = "xy".into()),
            ("more blocks than places", |h| h.chunks[0].blocks = 31),
            ("a chunk too long to hold", |h| h.chunks[0].blocks = CHUNK_MOST + 1),
            ("a chunk that takes too much", |h| h.chunks[0].stored = 1 << 40),
            ("a partition too large to count", |h| h.raw[0].blocks = u64::MAX),
        ];
        for (what, change) in wrong {
            let mut head = head();
            change(&mut head);
            assert!(head.check().is_err(), "{what}");
        }
    }

    #[test]
    fn an_update_reads_back_as_written_or_not_at_all() {
        let (mut file, name) = file();
        let read = |file: &[u8], wanted| -> Result<(Head, Vec<u8>)> {
            let mut delta = Delta::open(file, Trust::Named(wanted))?;
            let mut all = Vec::new();
            while let Some(chunk) = delta.chunk()? {
                all.extend(chunk);
            }
            Ok((delta.head, all))
        };
        let whole = read(&file, name).unwrap();
        assert_eq!(whole.1, blocks());
        assert_eq!(Head { chunks: head().chunks, ..whole.0.clone() }, head());
        let stored = whole.0.chunks[0].stored as usize;
        assert!(read(&file, Sum([0; 32])).is_err(), "another update than the one asked for");
        for at in 0..file.len() {
            for flip in [1, 0x80] {
                let mut changed = file.clone();
                changed[at] ^= flip;
                // Asked for by name, the signatures count for nothing, and
                // a bit zstd has no use for may change: nothing else with
                // either.
                let free = (20..24).contains(&at) || (56..BEFORE_HEAD).contains(&at) || at >= file.len() - stored;
                let read = read(&changed, name);
                assert!(read.is_err() || free && read.unwrap() == whole, "byte {at} of {} changed", file.len());
            }
            assert!(read(&file[..at], name).is_err(), "cut off at {at}");
        }
        file.push(0);
        assert!(read(&file, name).is_err(), "a byte too many");
    }

    #[test]
    fn updates_one_after_the_other_are_read_each_by_itself() {
        let one = file().0;
        let read = |file: &[u8]| -> Result<Vec<Vec<u8>>> {
            let all = Delta::all(|| Ok(std::io::Cursor::new(file)), Trust::Anyone)?;
            all.into_iter()
                .map(|mut delta| {
                    delta.prove(|_| {})?;
                    let mut blocks = Vec::new();
                    while let Some(chunk) = delta.chunk()? {
                        blocks.extend(chunk);
                    }
                    Ok(blocks)
                })
                .collect()
        };
        for count in 1..=3 {
            assert_eq!(read(&one.repeat(count)).unwrap(), vec![blocks(); count]);
        }
        let three = one.repeat(3);
        for cut in [1, 9, one.len() - 1, one.len() + 1, 2 * one.len() - 1] {
            assert!(read(&three[..three.len() - cut]).is_err(), "{cut} bytes short");
        }
        assert!(read(&[&three[..], &[0]].concat()).is_err(), "a byte too many");
        assert!(read(&one.repeat(UPDATES_MOST + 1)).is_err());
    }
}
