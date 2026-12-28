//! Making an update out of two ROMs.

use crate::format::{sampled, write_head, Chunk, Delta, Head, Held, New, Raw, Run, Span, Sum, Verity, CHUNK_MOST};
use crate::rom::{Image, Rom};
use crate::sign::Trust;
use crate::view::{push, within, View, AT_ONCE};
use crate::{threads, verity, BLOCK};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use skyward_lp::Store;
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// What a block is known by while the two ROMs are compared. What comes of
/// it is held against the ROM itself in the end.
type Key = [u8; 16];

/// No old block is known for a new one.
const NONE: u32 = u32::MAX;

/// How many of the places a block is found in are looked at.
const PLACES: usize = 64;

/// The shortest stretches each round of matching looks for: the longest are
/// matched first, so that no short one takes a block out of them.
const ROUNDS: [usize; 4] = [256, 32, 4, 1];

/// Make the update that turns `old` into `new`, write it to `to`, read it
/// back and build `new` out of it and `old`. Gives its head and its name.
pub fn make(old: &Rom, new: &Rom, to: &Path, level: i32) -> Result<(Head, Sum)> {
    ensure!(old.device == new.device, "one ROM is for {}, and the other for {}", old.device, new.device);
    ensure!(old.version != new.version, "both ROMs call themselves {}", new.version);
    for ours in &new.other {
        ensure!(old.other.contains(ours), "the new ROM's install also does this, which an update does not:\n{ours}");
    }
    let mut order = Vec::new();
    for image in &old.partitions {
        let at = new.partitions.iter().position(|p| p.name == image.name);
        order.push(&new.partitions[at.with_context(|| format!("the new ROM has no {}", image.name))?]);
    }
    ensure!(order.len() == new.partitions.len(), "the new ROM has partitions the old one lacks");

    let checks = order.iter().map(|image| check(image)).collect::<Result<Vec<_>>>()?;
    let runs = runs(&old.partitions, &order, &checks)?;
    let mut brought: Vec<(&Image, Vec<Span>)> = Vec::new();
    for (image, runs) in order.iter().zip(&runs) {
        let (mut at, mut spans) = (0, Vec::new());
        for run in runs {
            if matches!(run, Run::New(_)) {
                push(&mut spans, Span(at, run.blocks()));
            }
            at += run.blocks();
        }
        brought.push((image, spans));
    }
    // An image that did not change is left out, and with it whatever the
    // phone's owner put in its place.
    let mut raw = Vec::new();
    for image in &new.raw {
        let sha256 = image.view().sum(&[], &|_| {})?;
        let before = old.raw.iter().find(|r| r.name == image.name).with_context(|| format!("the old ROM writes no {}", image.name))?;
        if before.view().sum(&[], &|_| {})? != sha256 {
            raw.push(Raw { name: image.name.clone(), blocks: image.blocks, sha256 });
            brought.push((image, vec![Span(0, image.blocks)]));
        }
    }
    let packed = pack(&brought, level)?;
    let head = Head {
        device: new.device.clone(),
        from: old.version.clone(),
        to: new.version.clone(),
        old: old.partitions.iter().map(held).collect::<Result<_>>()?,
        new: order
            .iter()
            .zip(runs)
            .zip(checks)
            .map(|((image, runs), verity)| Ok(New { held: held(image)?, runs, verity }))
            .collect::<Result<_>>()?,
        raw,
        chunks: packed.iter().map(|(chunk, _)| *chunk).collect(),
    };
    let file = File::create(to).with_context(|| format!("make {}", to.display()))?;
    let mut out = BufWriter::new(file);
    let name = write_head(&mut out, &head)?;
    for (_, stored) in &packed {
        out.write_all(stored)?;
    }
    out.into_inner().context("write the update")?.sync_all()?;
    prove(old, new, to, name).context("the update does not make the new ROM")?;
    Ok((head, name))
}

fn held(image: &Image) -> Result<Held> {
    let view = image.view();
    Ok(Held {
        name: image.name.clone(),
        blocks: image.blocks,
        holes: image.holes.clone(),
        sha256: view.sum(&image.holes, &|_| {})?,
        sample: view.sample(&image.holes)?,
    })
}

/// An image's check of itself, where the phone would make the very same.
fn check(image: &Image) -> Result<Option<Verity>> {
    let view = image.view();
    let read = |block: u64, buf: &mut [u8]| view.read(block, buf);
    let Some(told) = verity::told(&read, image.blocks)? else { return Ok(None) };
    let mut made = verity::tree(&read, told.data, &told.salt)?;
    let checked = told.data + made.len() as u64 / BLOCK;
    made.extend(verity::fec(&read, checked)?);
    let mut there = vec![0; made.len()];
    view.read(told.data, &mut there)?;
    Ok((there == made).then(|| Verity { data: told.data, salt: hex::encode(told.salt) }))
}

fn keys(image: &Image) -> Result<Vec<Key>> {
    let mut keys = vec![Key::default(); image.blocks as usize];
    let each = keys.len().div_ceil(threads());
    let view = &image.view();
    std::thread::scope(|scope| {
        let running: Vec<_> = keys
            .chunks_mut(each)
            .enumerate()
            .map(|(k, keys)| {
                scope.spawn(move || -> Result<()> {
                    let mut buf = vec![0; (AT_ONCE * BLOCK) as usize];
                    for (i, keys) in keys.chunks_mut(AT_ONCE as usize).enumerate() {
                        let buf = &mut buf[..keys.len() * BLOCK as usize];
                        view.read((k * each) as u64 + i as u64 * AT_ONCE, buf)?;
                        for (key, block) in keys.iter_mut().zip(buf.as_chunks::<{ BLOCK as usize }>().0) {
                            key.copy_from_slice(&Sha256::digest(block)[..16]);
                        }
                    }
                    Ok(())
                })
            })
            .collect();
        running.into_iter().try_for_each(|thread| thread.join().expect("a thread that reads blocks does not panic"))
    })?;
    Ok(keys)
}

/// The old ROM's blocks as one row, with one that is nothing between its
/// partitions, and where each content is in it.
struct Blocks {
    keys: Vec<Option<Key>>,
    /// The first of each partition's.
    first: Vec<usize>,
    places: Vec<(Key, u32)>,
    /// Those the new ROM has been given.
    given: Vec<bool>,
}

impl Blocks {
    fn new(images: &[Image]) -> Result<Blocks> {
        let (mut all, mut first) = (Vec::new(), Vec::new());
        for image in images {
            first.push(all.len());
            all.extend(keys(image)?.into_iter().map(Some));
            for hole in &image.holes {
                all[first[first.len() - 1]..][hole.0 as usize..hole.end() as usize].fill(None);
            }
            all.push(None);
        }
        ensure!(all.len() < NONE as usize, "the old ROM has {} blocks", all.len());
        let mut places: Vec<_> = all.iter().enumerate().filter_map(|(i, key)| Some(((*key)?, i as u32))).collect();
        places.sort_unstable();
        Ok(Blocks { given: vec![false; all.len()], keys: all, first, places })
    }

    fn places(&self, key: &Key) -> impl Iterator<Item = usize> + '_ {
        let key = *key;
        let from = self.places.partition_point(|(k, _)| *k < key);
        self.places[from..].iter().take_while(move |(k, _)| *k == key).map(|(_, at)| *at as usize)
    }

    /// The place not given yet from which most blocks are as `wanted` has
    /// them, up to one that has its place, and how many.
    fn best(&self, wanted: &[Key], placed: &[u32]) -> (usize, usize) {
        let long = |from: usize| {
            let free = |i: usize| placed[i] == NONE && !self.given[from + i];
            (0..wanted.len()).take_while(|&i| free(i) && self.keys[from + i] == Some(wanted[i])).count()
        };
        let mut best = (0, 0);
        for place in self.places(&wanted[0]).filter(|p| !self.given[*p]).take(PLACES) {
            let blocks = long(place);
            if blocks > best.1 {
                best = (place, blocks);
            }
        }
        best
    }
}

/// What each new partition is made of.
fn runs(old: &[Image], new: &[&Image], checks: &[Option<Verity>]) -> Result<Vec<Vec<Run>>> {
    let mut blocks = Blocks::new(old)?;
    let wanted = new.iter().map(|image| keys(image)).collect::<Result<Vec<_>>>()?;
    // The old block each new one is, but where the phone makes them.
    let mut placed: Vec<Vec<u32>> = wanted.iter().map(|w| vec![NONE; w.len()]).collect();
    let ends: Vec<(usize, usize)> = checks
        .iter()
        .zip(&wanted)
        .map(|(check, w)| check.as_ref().map_or((w.len(), w.len()), |c| (c.data as usize, (c.data + c.blocks()) as usize)))
        .collect();
    for least in ROUNDS {
        for ((wanted, placed), &(made, after)) in wanted.iter().zip(&mut placed).zip(&ends) {
            for (from, to) in [(0, made), (after, wanted.len())] {
                let mut at = from;
                while at < to {
                    if placed[at] != NONE {
                        at += 1;
                        continue;
                    }
                    let (place, count) = blocks.best(&wanted[at..to], &placed[at..to]);
                    if count < least {
                        at += 1;
                        continue;
                    }
                    // What comes before it was not long enough by itself
                    // where it began, and may belong to it.
                    let before = (1..=(at - from).min(place))
                        .take_while(|i| {
                            placed[at - i] == NONE && !blocks.given[place - i] && blocks.keys[place - i] == Some(wanted[at - i])
                        })
                        .count();
                    for i in 0..before + count {
                        placed[at - before + i] = (place - before + i) as u32;
                        blocks.given[place - before + i] = true;
                    }
                    at += count;
                }
            }
        }
    }
    let mut all = Vec::new();
    for ((wanted, placed), &(made, after)) in wanted.iter().zip(&placed).zip(&ends) {
        let mut runs: Vec<Run> = Vec::new();
        let mut at = 0;
        while at < wanted.len() {
            if at == made && made < after {
                runs.push(Run::Made((after - made) as u64));
                at = after;
                continue;
            }
            // One the old ROM has fewer of than the new needs is still
            // cheaper copied on the phone than sent.
            let place = Some(placed[at]).filter(|p| *p != NONE).or_else(|| blocks.places(&wanted[at]).next().map(|p| p as u32));
            let run = place.map(|place| {
                let of = blocks.first.partition_point(|f| *f <= place as usize) - 1;
                (of, u64::from(place) - blocks.first[of] as u64)
            });
            match (runs.last_mut(), run) {
                (Some(Run::Old(of, block, count)), Some((from, next))) if *of == from && *block + *count == next && at != after => *count += 1,
                (Some(Run::New(count)), None) => *count += 1,
                (_, Some((of, block))) => runs.push(Run::Old(of, block, 1)),
                (_, None) => runs.push(Run::New(1)),
            }
            at += 1;
        }
        all.push(runs);
    }
    Ok(all)
}

/// The blocks the update brings along, a chunk at a time.
fn pack(brought: &[(&Image, Vec<Span>)], level: i32) -> Result<Vec<(Chunk, Vec<u8>)>> {
    let total: u64 = brought.iter().flat_map(|(_, spans)| spans).map(|s| s.1).sum();
    let chunk = |index: u64| -> Result<(Chunk, Vec<u8>)> {
        let (from, end) = (index * CHUNK_MOST, total.min((index + 1) * CHUNK_MOST));
        let mut blocks = vec![0; ((end - from) * BLOCK) as usize];
        let (mut before, mut filled) = (0, 0);
        for (image, spans) in brought {
            let count: u64 = spans.iter().map(|s| s.1).sum();
            let (first, last) = (from.max(before), end.min(before + count));
            if first < last {
                for span in within(spans, first - before, last - first) {
                    let bytes = (span.1 * BLOCK) as usize;
                    image.view().read(span.0, &mut blocks[filled..filled + bytes])?;
                    filled += bytes;
                }
            }
            before += count;
        }
        let stored = zstd::bulk::compress(&blocks, level)?;
        Ok((Chunk { blocks: end - from, stored: stored.len() as u64, sha256: Sum::of(&blocks) }, stored))
    };
    let count = total.div_ceil(CHUNK_MOST) as usize;
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads().min(count) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= count {
                    break;
                }
                let made = chunk(index as u64);
                done.lock().expect("no thread panics holding it").push((index, made));
            });
        }
    });
    let mut done = done.into_inner().expect("no thread panics holding it");
    done.sort_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, made)| made).collect()
}

/// Build the new ROM from the old one and the update at `path`, and hold
/// every byte of it against the new ROM itself.
fn prove(old: &Rom, new: &Rom, path: &Path, name: Sum) -> Result<()> {
    let mut delta = Delta::open(BufReader::new(File::open(path)?), Trust::Named(name))?;
    let head = delta.head.clone();
    let (mut chunk, mut used) = (Vec::new(), 0);
    let mut next = |buf: &mut [u8]| -> Result<()> {
        for block in buf.as_chunks_mut::<{ BLOCK as usize }>().0 {
            if used == chunk.len() {
                chunk = delta.chunk()?.context("the update ends early")?;
                used = 0;
            }
            block.copy_from_slice(&chunk[used..used + BLOCK as usize]);
            used += BLOCK as usize;
        }
        Ok(())
    };
    let mut held = vec![0; (AT_ONCE * BLOCK) as usize];
    let mut wanted = held.clone();
    let mut same = |to: &View<File>, at: u64, blocks: u64, from: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>| -> Result<()> {
        let mut done = 0;
        while done < blocks {
            let count = AT_ONCE.min(blocks - done);
            let bytes = (count * BLOCK) as usize;
            from(done, &mut held[..bytes])?;
            to.read(at + done, &mut wanted[..bytes])?;
            ensure!(held[..bytes] == wanted[..bytes], "blocks {} to {} differ", at + done, at + done + count);
            done += count;
        }
        Ok(())
    };
    for made in &head.new {
        let name = &made.held.name;
        let image = new.partitions.iter().find(|p| p.name == *name).with_context(|| format!("the new ROM has no {name}"))?;
        let mut at = 0;
        for run in &made.runs {
            match *run {
                Run::Old(of, block, blocks) => {
                    let from = old.partitions[of].view();
                    same(&image.view(), at, blocks, &mut |done, buf| from.read(block + done, buf))
                }
                Run::New(blocks) => same(&image.view(), at, blocks, &mut |_, buf| next(buf)),
                // Made and held against the image when it was looked for.
                Run::Made(_) => Ok(()),
            }
            .with_context(|| format!("{name}, {run:?}"))?;
            at += run.blocks();
        }
        ensure!(at == image.blocks, "{name} has {at} blocks, not {}", image.blocks);
    }
    for raw in &head.raw {
        let image = new.raw.iter().find(|r| r.name == raw.name).with_context(|| format!("the new ROM has no {}", raw.name))?;
        same(&image.view(), 0, raw.blocks, &mut |_, buf| next(buf)).with_context(|| raw.name.clone())?;
    }
    Ok(())
}

/// Put `rom` into the empty super `disk`, as its own install does. What it
/// leaves unwritten holds something no ROM has.
pub fn install_whole(rom: &Rom, disk: &impl Store) -> Result<()> {
    let mut md = rom.empty.clone();
    ensure!(disk.size()? == md.block_devices[0].size, "super holds {} bytes, not {}", disk.size()?, md.block_devices[0].size);
    for image in &rom.partitions {
        md.resize(&image.name, image.blocks * BLOCK)?;
    }
    skyward_lp::format(disk, &md)?;
    let mut buf = vec![0; (AT_ONCE * BLOCK) as usize];
    for image in &rom.partitions {
        let (from, to) = (image.view(), View::of(disk, &md, &image.name)?);
        let mut at = 0;
        while at < image.blocks {
            let count = AT_ONCE.min(image.blocks - at);
            let buf = &mut buf[..(count * BLOCK) as usize];
            from.read(at, buf)?;
            to.write(at, buf)?;
            at += count;
        }
        for hole in &image.holes {
            for block in hole.0..hole.end() {
                to.write(block, &[0xa5; BLOCK as usize])?;
            }
        }
    }
    disk.sync()
}

/// Whether what `sampled` names would tell the two ROMs apart, without
/// which the phone could not say which of them it has.
pub fn told_apart(head: &Head) -> bool {
    head.old.iter().zip(&head.new).any(|(old, new)| old.blocks != new.held.blocks || old.sample != new.held.sample)
        && head.old.iter().all(|old| sampled(old.blocks, &old.holes).next().is_some())
}
