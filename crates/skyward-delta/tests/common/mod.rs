//! ROMs of a few hundred blocks, and a phone whose power can go at any
//! moment, taking with it any part of what was not synced.

// Each test file is built with all of this, and none uses all.
#![allow(dead_code)]

use anyhow::{bail, Result};
use skyward_delta::format::Span;
use skyward_delta::make::install_whole;
use skyward_delta::phone::Phone;
use skyward_delta::rom::{Image, Rom};
use skyward_delta::view::View;
use skyward_delta::{verity, BLOCK};
use skyward_lp::{BlockDevice, Geometry, Group, Metadata, Partition, Store, ATTR_READONLY};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }

    pub fn below(&mut self, end: u64) -> u64 {
        self.next() % end
    }
}

/// A block told from all others by `id`; that of 0 holds zeros.
pub fn block(id: u64) -> Vec<u8> {
    let mut random = Random(id.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    (0..BLOCK / 8).flat_map(|_| if id == 0 { [0; 8] } else { random.next().to_le_bytes() }).collect()
}

pub fn image(name: &str, bytes: &[u8], holes: &[Span]) -> Image {
    let file = tempfile::tempfile().unwrap();
    file.write_at(bytes, 0).unwrap();
    Image { name: name.into(), blocks: bytes.len() as u64 / BLOCK, holes: holes.to_vec(), file }
}

/// An image of the blocks `ids`, with nothing behind them.
pub fn plain(name: &str, ids: &[u64]) -> Image {
    image(name, &ids.iter().flat_map(|id| block(*id)).collect::<Vec<_>>(), &[])
}

/// An image of the blocks `ids` and, as avbtool makes it, its check of
/// itself, what describes that, `gap` blocks nobody writes and the footer.
pub fn checked(name: &str, ids: &[u64], salt: &[u8], gap: u64) -> Image {
    let mut bytes: Vec<u8> = ids.iter().flat_map(|id| block(*id)).collect();
    let data = ids.len() as u64;
    let add = |bytes: &mut Vec<u8>, make: &dyn Fn(&verity::Reader) -> Vec<u8>| {
        let more = make(&|at, buf| {
            let from = (at * BLOCK) as usize;
            buf.copy_from_slice(&bytes[from..from + buf.len()]);
            Ok(())
        });
        bytes.extend(&more);
        more.len() as u64
    };
    let tree = add(&mut bytes, &|read| verity::tree(read, data, salt).unwrap());
    let codes = add(&mut bytes, &|read| verity::fec(read, data + tree / BLOCK).unwrap());

    let mut told = [1u64.to_be_bytes(), [0; 8]].concat();
    told.extend(1u32.to_be_bytes());
    for long in [data * BLOCK, data * BLOCK, tree] {
        told.extend(long.to_be_bytes());
    }
    for word in [4096u32, 4096, 2] {
        told.extend(word.to_be_bytes());
    }
    for long in [data * BLOCK + tree, codes] {
        told.extend(long.to_be_bytes());
    }
    told.extend(b"sha256");
    told.resize(104, 0);
    for word in [name.len(), salt.len(), 32, 0] {
        told.extend((word as u32).to_be_bytes());
    }
    told.resize(180, 0);
    told.extend(name.as_bytes());
    told.extend(salt);
    told.extend(&bytes[(data * BLOCK) as usize..][..32]);
    told.resize(told.len().next_multiple_of(8), 0);
    let size = told.len() as u64;
    told[8..16].copy_from_slice(&(size - 16).to_be_bytes());
    let mut vbmeta = vec![0; 256];
    vbmeta[..4].copy_from_slice(b"AVB0");
    vbmeta[20..28].copy_from_slice(&size.to_be_bytes());
    vbmeta[104..112].copy_from_slice(&size.to_be_bytes());
    vbmeta.extend(told);

    let at = bytes.len() as u64;
    let mut footer = vec![0; BLOCK as usize];
    footer[4032..4036].copy_from_slice(b"AVBf");
    footer[4052..4060].copy_from_slice(&at.to_be_bytes());
    footer[4060..4068].copy_from_slice(&(vbmeta.len() as u64).to_be_bytes());
    vbmeta.resize(BLOCK as usize, 0);
    bytes.extend(vbmeta);
    let hole = Span(bytes.len() as u64 / BLOCK, gap);
    bytes.resize(bytes.len() + (gap * BLOCK) as usize, 0);
    bytes.extend(footer);
    image(name, &bytes, if gap == 0 { &[] } else { std::slice::from_ref(&hole) })
}

/// The empty super of a phone that has `blocks` of it.
pub fn empty(names: &[&str], blocks: u64) -> Metadata {
    Metadata {
        geometry: Geometry { metadata_max_size: 16384, metadata_slot_count: 2, logical_block_size: 4096 },
        major_version: 10,
        minor_version: 0,
        header_flags: 0,
        partitions: names.iter().map(|n| Partition { name: (*n).into(), attributes: ATTR_READONLY, group: 1, extents: Vec::new() }).collect(),
        groups: vec![
            Group { name: "default".into(), maximum_size: 0 },
            Group { name: "dynamic".into(), maximum_size: (blocks - 32) * BLOCK },
        ],
        block_devices: vec![BlockDevice {
            partition_name: "super".into(),
            first_logical_sector: 256,
            alignment: 16384,
            alignment_offset: 0,
            size: blocks * BLOCK,
        }],
        damaged: Vec::new(),
    }
}

pub fn rom(version: &str, partitions: Vec<Image>, raw: Vec<Image>, super_blocks: u64) -> Rom {
    let names: Vec<_> = partitions.iter().map(|p| p.name.clone()).collect();
    let empty = empty(&names.iter().map(String::as_str).collect::<Vec<_>>(), super_blocks);
    Rom { device: "r8q".into(), version: version.into(), partitions, raw, other: Vec::new(), empty }
}

/// How many more writes there are until the power goes, and whether it has.
pub struct Power(Mutex<(u64, bool)>);

impl Power {
    /// Whether the one that asks still gets done.
    fn use_up(&self) -> Result<()> {
        let mut left = self.0.lock().unwrap();
        if left.0 == 0 {
            left.1 = true;
            bail!("the power went");
        }
        left.0 -= 1;
        Ok(())
    }

    fn there(&self) -> Result<()> {
        if self.0.lock().unwrap().1 {
            bail!("the power is gone");
        }
        Ok(())
    }
}

pub struct Disk {
    power: Arc<Power>,
    /// What is read, and what of it is sure to outlast a loss of power.
    now: Mutex<Vec<u8>>,
    sure: Mutex<Vec<u8>>,
    /// What was written and not synced, sector by sector.
    loose: Mutex<Vec<(usize, Vec<u8>)>>,
    /// How many of the next writes fail, with the power on.
    pub failing: AtomicU64,
}

impl Store for Disk {
    fn size(&self) -> Result<u64> {
        Ok(self.now.lock().unwrap().len() as u64)
    }

    fn read_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        self.power.there()?;
        let now = self.now.lock().unwrap();
        match now.get(offset as usize..offset as usize + buf.len()) {
            Some(bytes) => buf.copy_from_slice(bytes),
            None => bail!("read past the end"),
        }
        Ok(())
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> Result<()> {
        if self.failing.load(Ordering::Relaxed) > 0 {
            self.failing.fetch_sub(1, Ordering::Relaxed);
            bail!("the storage failed");
        }
        let cut = self.power.use_up();
        let at = offset as usize;
        let mut now = self.now.lock().unwrap();
        if at + buf.len() > now.len() {
            bail!("write past the end");
        }
        now[at..at + buf.len()].copy_from_slice(buf);
        let mut loose = self.loose.lock().unwrap();
        loose.extend(buf.chunks(512).enumerate().map(|(i, sector)| (at + i * 512, sector.to_vec())));
        cut
    }

    fn sync(&self) -> Result<()> {
        self.power.use_up()?;
        self.loose.lock().unwrap().clear();
        self.sure.lock().unwrap().clone_from(&self.now.lock().unwrap());
        Ok(())
    }

    fn reread(&self) -> Result<()> {
        self.sync()
    }
}

impl Disk {
    fn new(bytes: Vec<u8>, power: &Arc<Power>) -> Disk {
        Disk { power: power.clone(), sure: Mutex::new(bytes.clone()), now: Mutex::new(bytes), loose: Mutex::default(), failing: AtomicU64::new(0) }
    }

    fn after_a_loss(&self, random: &mut Random, power: &Arc<Power>) -> Disk {
        let mut bytes = self.sure.lock().unwrap().clone();
        // From nearly nothing to nearly all of it made it to the storage.
        let share = random.below(11);
        for (at, sector) in self.loose.lock().unwrap().iter() {
            if random.below(10) < share {
                bytes[*at..*at + sector.len()].copy_from_slice(sector);
            }
        }
        Disk::new(bytes, power)
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.now.lock().unwrap().clone()
    }

    /// Change a byte behind everybody's back.
    pub fn decay(&self, at: usize) {
        for bytes in [&self.now, &self.sure] {
            bytes.lock().unwrap()[at] ^= 1;
        }
    }
}

/// What is changed whole: what it is, and what it would be had the last
/// change not made it, where the power went during that.
#[derive(Default, Clone)]
struct Kept<T> {
    now: T,
    instead: Option<T>,
}

impl<T: Clone> Kept<T> {
    fn set(&mut self, to: T, cut: &Result<()>) {
        let before = std::mem::replace(&mut self.now, to);
        if cut.is_err() {
            self.instead = Some(before);
        }
    }

    fn after_a_loss(&self, random: &mut Random) -> Mutex<Kept<T>> {
        let other = self.instead.as_ref().filter(|_| random.below(2) == 0);
        Mutex::new(Kept { now: other.unwrap_or(&self.now).clone(), instead: None })
    }
}

pub struct Fake {
    power: Arc<Power>,
    pub super_device: Disk,
    pub raw: BTreeMap<String, Disk>,
    note: Mutex<Kept<Option<Vec<u8>>>>,
    held: Mutex<Kept<bool>>,
}

impl Phone for Fake {
    type Disk = Disk;

    fn super_device(&self) -> &Disk {
        &self.super_device
    }

    fn raw(&self, name: &str) -> Result<impl std::ops::Deref<Target = Disk>> {
        self.raw.get(name).ok_or_else(|| anyhow::anyhow!("no {name}"))
    }

    fn note(&self) -> Result<Option<Vec<u8>>> {
        self.power.there()?;
        Ok(self.note.lock().unwrap().now.clone())
    }

    fn set_note(&self, note: Option<&[u8]>) -> Result<()> {
        let cut = self.power.use_up();
        self.note.lock().unwrap().set(note.map(<[u8]>::to_vec), &cut);
        cut
    }

    fn hold(&self, hold: bool) -> Result<()> {
        let cut = self.power.use_up();
        self.held.lock().unwrap().set(hold, &cut);
        cut
    }
}

impl Fake {
    /// A phone with `rom` installed whole and power for as long as it takes.
    pub fn new(rom: &Rom) -> Fake {
        let power = Arc::new(Power(Mutex::new((u64::MAX, false))));
        let super_device = Disk::new(vec![0x5a; rom.empty.block_devices[0].size as usize], &power);
        install_whole(rom, &super_device).unwrap();
        let raw = rom
            .raw
            .iter()
            .map(|r| {
                // The partitions are larger than what is in them.
                let mut bytes = read(r);
                bytes.extend(block(77));
                (r.name.clone(), Disk::new(bytes, &power))
            })
            .collect();
        Fake { power, super_device, raw, note: Mutex::default(), held: Mutex::default() }
    }

    /// Make the partition `name`, outside super, hold `blocks` blocks.
    pub fn widen(&mut self, name: &str, blocks: usize) {
        let mut bytes = self.raw[name].bytes();
        while bytes.len() < blocks * BLOCK as usize {
            bytes.extend(block(77));
        }
        self.raw.insert(name.into(), Disk::new(bytes, &self.power));
    }

    pub fn cut_after(&self, writes: u64) {
        *self.power.0.lock().unwrap() = (writes, false);
    }

    pub fn writes(&self) -> u64 {
        u64::MAX - self.power.0.lock().unwrap().0
    }

    pub fn went_out(&self) -> bool {
        self.power.0.lock().unwrap().1
    }

    /// The phone as it is once the power is back.
    pub fn restarted(&self, random: &mut Random) -> Fake {
        let power = Arc::new(Power(Mutex::new((u64::MAX, false))));
        Fake {
            super_device: self.super_device.after_a_loss(random, &power),
            raw: self.raw.iter().map(|(n, d)| (n.clone(), d.after_a_loss(random, &power))).collect(),
            note: self.note.lock().unwrap().after_a_loss(random),
            held: self.held.lock().unwrap().after_a_loss(random),
            power,
        }
    }

    pub fn held(&self) -> bool {
        self.held.lock().unwrap().now
    }

    pub fn has_note(&self) -> bool {
        self.note.lock().unwrap().now.is_some()
    }

    pub fn metadata(&self) -> Metadata {
        skyward_lp::read_from(&self.super_device, 0).unwrap()
    }

    /// Whether the phone would start `rom`, all of it.
    pub fn has(&self, rom: &Rom) -> bool {
        let md = self.metadata();
        rom.partitions.iter().all(|image| {
            let view = View::of(&self.super_device, &md, &image.name).unwrap();
            md.partition(&image.name).unwrap().bytes() == image.blocks * BLOCK
                && view.sum(&image.holes, &|_| {}).unwrap() == image.view().sum(&image.holes, &|_| {}).unwrap()
        }) && rom.raw.iter().all(|image| {
            let holds = self.raw[&image.name].bytes();
            let ours = (image.blocks * BLOCK) as usize;
            holds.starts_with(&read(image)) && holds.len() > ours && holds[ours..].chunks(BLOCK as usize).all(|b| b == block(77))
        })
    }
}

pub fn read(image: &Image) -> Vec<u8> {
    let mut bytes = vec![0; (image.blocks * BLOCK) as usize];
    image.view().read(0, &mut bytes).unwrap();
    bytes
}
