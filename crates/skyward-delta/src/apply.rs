//! Turning the installed ROM into the new one.
//!
//! 1. The update is read whole and held against its sums, and the plan made.
//!    Until here nothing is written.
//! 2. What comes is written into super's free room, and what the phone
//!    works out for itself. The installed ROM is not touched; cut off here,
//!    it starts as ever, and the update begins anew.
//! 3. The new ROM is read back from the storage through the metadata that
//!    will make it, and has to be the one the update was made for, bit for
//!    bit.
//! 4. The switch: a note says what is about to change, the phone is held in
//!    the recovery, and super's metadata and the partitions outside super
//!    are written. Cut off here, [`finish`] goes on from the note.
//!
//! Several updates, each of which starts from the ROM the one before makes,
//! go in as one: the ROMs between are made in super's free room and never
//! switched to, so the phone has the first or the last.
//!
//! The old ROM stays in super until another update takes its room, and
//! [`undo`] switches back to it.

use crate::format::{Delta, Head, Held, Run, Span, Sum};
use crate::phone::Phone;
use crate::plan::{Aside, Outside, Plan, Refused};
use crate::verity;
use crate::view::{spans, View, AT_ONCE};
use crate::BLOCK;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use skyward_lp::{Metadata, Store};
use std::io::{Read, Seek};
use std::sync::atomic::{AtomicU64, Ordering};

/// One of the two ROMs of an update, all of which is in super.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    version: String,
    /// A copy of super's metadata that makes it, in hexadecimal.
    metadata: String,
    held: Vec<Held>,
    raw: Vec<Image>,
}

/// The image of a partition outside super, and where in super it lies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    name: String,
    sha256: Sum,
    at: Vec<Span>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    /// The switch to `to` has begun and not ended.
    going: bool,
    to: Side,
    from: Side,
}

impl Note {
    /// The note as it is kept: its SHA-256, then itself.
    fn bytes(&self) -> Result<Vec<u8>> {
        let text = serde_json::to_vec(self)?;
        Ok([Sum::of(&text).to_string().as_bytes(), b"\n", &text].concat())
    }

    fn read(phone: &impl Phone) -> Result<Option<Note>> {
        let Some(bytes) = phone.note()? else { return Ok(None) };
        let (sum, text) = bytes.split_at_checked(65).context("the note of the last update is cut short")?;
        ensure!(format!("{}\n", Sum::of(text)).as_bytes() == sum, "the note of the last update is damaged");
        Ok(Some(serde_json::from_slice(text).context("read the note of the last update")?))
    }
}

impl Side {
    fn metadata(&self, now: &Metadata) -> Result<Metadata> {
        let bytes = hex::decode(&self.metadata).context("the note holds no metadata")?;
        skyward_lp::from_bytes(&now.geometry, &bytes).context("read the metadata in the note")
    }
}

/// Tells how far the work is, in blocks read or written.
struct Meter<'a> {
    done: AtomicU64,
    total: u64,
    tell: &'a (dyn Fn(u64, u64) + Sync),
}

impl Meter<'_> {
    fn more(&self, blocks: u64) {
        let done = self.done.fetch_add(blocks, Ordering::Relaxed) + blocks;
        (self.tell)(done.min(self.total), self.total);
    }
}

/// What an update did, or would do, on this phone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub version: String,
    /// Blocks written that came with the update, that were copied, and that
    /// were worked out.
    pub brought: u64,
    pub copied: u64,
    pub made: u64,
    /// Blocks of the new ROM that stayed where they were.
    pub stayed: u64,
    /// The extents the new ROM's partitions lie in.
    pub extents: usize,
}

/// Where in super the partitions `md` makes lie, in super's order.
fn places(md: &Metadata) -> Result<Vec<Span>> {
    let mut all = Vec::new();
    for partition in &md.partitions {
        all.extend(spans(partition)?);
    }
    all.sort_unstable_by_key(|s: &Span| s.0);
    Ok(all)
}

/// How many blocks are in both, each in order.
fn in_both(one: &[Span], other: &[Span]) -> u64 {
    let (mut i, mut k, mut blocks) = (0, 0, 0);
    while let (Some(a), Some(b)) = (one.get(i), other.get(k)) {
        blocks += a.end().min(b.end()).saturating_sub(a.0.max(b.0));
        if a.end() <= b.end() {
            i += 1;
        } else {
            k += 1;
        }
    }
    blocks
}

/// What the updates `heads` do by `plans`, one for each.
fn report(heads: &[&Head], plans: &[Plan]) -> Result<Report> {
    let (Some(head), Some(first), Some(last)) = (heads.last(), plans.first(), plans.last()) else { bail!("there is no update") };
    let runs = heads.iter().flat_map(|h| &h.new).flat_map(|n| &n.runs);
    Ok(Report {
        version: head.to.clone(),
        brought: heads.iter().map(|h| h.payload()).sum(),
        copied: plans.iter().map(Plan::copied).sum(),
        made: runs.map(|r| if let Run::Made(blocks) = r { *blocks } else { 0 }).sum(),
        stayed: in_both(&places(&first.before)?, &places(&last.after)?),
        extents: last.after.partitions.iter().map(|p| p.extents.len()).sum(),
    })
}

/// Super's metadata, which counts whatever else its slots hold: a phone
/// without A/B slots starts from the first.
fn metadata(phone: &impl Phone) -> Result<Metadata> {
    let md = skyward_lp::read_from(phone.super_device(), 0).context("read super's metadata")?;
    Ok(Metadata { damaged: Vec::new(), ..md })
}

fn write_metadata(phone: &impl Phone, md: &Metadata) -> Result<()> {
    let slots: Vec<u32> = (0..md.geometry.metadata_slot_count).collect();
    skyward_lp::write_to(phone.super_device(), md, &slots).context("write super's metadata")
}

/// Whether the partitions `md` makes look like `held`.
fn look_like<'h>(phone: &impl Phone, md: &Metadata, held: impl IntoIterator<Item = &'h Held>) -> Result<Option<String>> {
    for held in held {
        if md.partition(&held.name).is_none() || !View::of(phone.super_device(), md, &held.name)?.looks_like(held)? {
            return Ok(Some(held.name.clone()));
        }
    }
    Ok(None)
}

/// Where the updates `heads`, one after the other, stand with this phone,
/// and what they would do; an error that is a [`Refused`] says why the whole
/// ROM is needed. Nothing is written.
pub fn check(phone: &impl Phone, heads: &[&Head]) -> Result<Report> {
    let (first, plans) = plan(phone, heads)?;
    report(&heads[first..], &plans)
}

/// How many of the updates `heads`, from the first on, super has the room
/// to install at once; the error is that of [`check`] where none are.
pub fn fitting(phone: &impl Phone, heads: &[&Head]) -> Result<usize> {
    let mut why = None;
    for count in (1..=heads.len()).rev() {
        let Err(e) = check(phone, &heads[..count]) else { return Ok(count) };
        let short = matches!(e.downcast_ref(), Some(Refused::NoRoom { .. } | Refused::Pieces(_)));
        why.get_or_insert(e);
        // Of fewer, all may be installed already: then the next one is what
        // there is no room for, as the first error says.
        if !short {
            break;
        }
    }
    Err(why.context("there is no update")?)
}

/// The plans for the updates `heads`, from the one that starts from the
/// installed ROM on, and how many come before that one.
fn plan(phone: &impl Phone, heads: &[&Head]) -> Result<(usize, Vec<Plan>)> {
    let last = heads.last().context("there is no update")?;
    for pair in heads.windows(2) {
        let follows = pair[0].device == pair[1].device && pair[0].new.iter().map(|n| &n.held).eq(&pair[1].old);
        ensure!(follows, "the update to {} does not start from what the one before it makes", pair[1].to);
    }
    let md = metadata(phone)?;
    let mut other = None;
    let mut first = 0;
    while let Some(head) = heads.get(first) {
        let Some(name) = look_like(phone, &md, &head.old)? else { break };
        other.get_or_insert(name);
        first += 1;
    }
    if let (true, Some(name)) = (first == heads.len(), other) {
        ensure!(look_like(phone, &md, last.new.iter().map(|n| &n.held))?.is_some(), Refused::Installed);
        return Err(Refused::OtherRom(format!("{name} is another build's")).into());
    }
    for raw in heads[first..].iter().flat_map(|h| &h.raw) {
        let holds = phone.raw(&raw.name)?.size()?;
        ensure!(raw.blocks * BLOCK <= holds, "{} holds {holds} bytes, and its image {}", raw.name, raw.blocks * BLOCK);
    }
    let mut plans: Vec<Plan> = Vec::new();
    for head in &heads[first..] {
        let plan = match (plans.first(), plans.last()) {
            (Some(start), Some(before)) => {
                let aside = Aside { installed: places(&start.before)?, images: before.images.clone() };
                Plan::new(&before.after, head, &aside)?
            }
            _ => Plan::new(&md, head, &Aside::default())?,
        };
        plans.push(plan);
    }
    Ok((first, plans))
}

/// Install the updates `deltas`, each of which starts from what the one
/// before makes, by one switch to the last; one an earlier restart cut off
/// is [`finish`]ed first. Those before the installed ROM are passed over.
pub fn install<R: Read + Seek>(phone: &impl Phone, deltas: &mut [Delta<R>], tell: &(dyn Fn(u64, u64) + Sync)) -> Result<Report> {
    // A note nobody can read says nothing of a switch to go on with; what
    // is installed then has to speak for itself.
    if Note::read(phone).is_ok_and(|note| note.is_some_and(|n| n.going)) {
        finish(phone, tell)?;
    }
    let heads: Vec<Head> = deltas.iter().map(|d| d.head.clone()).collect();
    let (first, plans) = plan(phone, &heads.iter().collect::<Vec<_>>())?;
    let (heads, deltas) = (&heads[first..], &mut deltas[first..]);
    let report = report(&heads.iter().collect::<Vec<_>>(), &plans)?;
    let ends = (heads.first(), heads.last(), plans.first(), plans.last());
    let (Some(old), Some(new), Some(start), Some(end)) = ends else { bail!("there is no update") };
    let checked: u64 = heads.iter().flat_map(|h| &h.new).filter_map(|n| n.verity.as_ref()).map(|v| v.data).sum();
    let rom: u64 = new.new.iter().map(|n| n.held.blocks).sum();
    let raw: u64 = end.images.iter().flat_map(|i| i.waiting.iter().chain(&i.kept)).map(|s| s.1).sum();
    let meter = Meter { done: AtomicU64::new(0), total: 2 * report.brought + report.copied + 2 * checked + rom + 3 * raw, tell };
    for delta in &mut *deltas {
        delta.prove(|blocks| meter.more(blocks)).with_context(|| format!("the update to {} is damaged", delta.head.to))?;
    }

    // From here on the room the old ROM of the last update lies in is taken.
    // Every copy of the metadata has to be the one its free room is that of.
    phone.set_note(None)?;
    write_metadata(phone, &start.before)?;
    for (delta, plan) in deltas.iter_mut().zip(&plans) {
        fill(phone, delta, plan, &meter)?;
    }
    let (to, from) = keep(phone, &end.images, &meter)?;
    phone.super_device().reread()?;
    let side = |version: &str, md: &Metadata, held, raw| -> Result<Side> {
        Ok(Side { version: version.to_owned(), metadata: hex::encode(skyward_lp::to_bytes(md)?), held, raw })
    };
    let note = Note {
        going: true,
        to: side(&new.to, &end.after, new.new.iter().map(|n| n.held.clone()).collect(), to)?,
        from: side(&old.from, &start.before, old.old.clone(), from)?,
    };
    prove(phone, &note.to, &end.after, &meter).context("the new ROM did not come out as it should")?;
    images(phone, &note.from.raw, &meter).context("what the update takes the place of was not kept as it is")?;
    if let Err(why) = switch(phone, note, &end.after, &meter) {
        // Half of it may be done, which the phone does not start with: on
        // to the end after all, or else back.
        return match settle(phone, tell) {
            Ok(Ended::Switched(_)) => Ok(report),
            // All that was left was to let the phone go.
            Ok(Ended::Nothing) if previous(phone)?.as_ref() == Some(&old.from) => Ok(report),
            Ok(_) => Err(why),
            Err(half) => Err(why.context(format!("{half:#}"))),
        };
    }
    Ok(report)
}

/// Write everything the new ROM is made of but its metadata.
fn fill<R: Read>(phone: &impl Phone, delta: &mut Delta<R>, plan: &Plan, meter: &Meter) -> Result<()> {
    let disk = phone.super_device();
    let places = View::new(disk, &plan.brought);
    let mut at = 0;
    while let Some(blocks) = delta.chunk()? {
        places.write(at, &blocks)?;
        at += blocks.len() as u64 / BLOCK;
        meter.more(blocks.len() as u64 / BLOCK);
    }
    for &(from, to) in &plan.copies {
        copy(&View::new(disk, &[Span(from, to.1)]), &View::new(disk, &[to]), to.1, meter)?;
    }
    for new in &delta.head.new {
        let Some(check) = &new.verity else { continue };
        let view = View::of(disk, &plan.after, &new.held.name)?;
        let read = |block: u64, buf: &mut [u8]| {
            view.read(block, buf)?;
            // Of the twice the data is read here, most is data.
            meter.more((buf.len() as u64 / BLOCK).min(check.data.saturating_sub(block)));
            Ok(())
        };
        let tree = verity::tree(&read, check.data, &check.salt()?)?;
        view.write(check.data, &tree)?;
        let checked = check.data + tree.len() as u64 / BLOCK;
        view.write(checked, &verity::fec(&read, checked)?)?;
    }
    Ok(())
}

/// Copy what the partitions of `images`, outside super, hold now into super.
/// Gives the images that wait for them, and the ones they have.
fn keep(phone: &impl Phone, images: &[Outside], meter: &Meter) -> Result<(Vec<Image>, Vec<Image>)> {
    let (mut to, mut from) = (Vec::new(), Vec::new());
    for Outside { name, sha256, waiting, kept } in images {
        let disk = phone.raw(name)?;
        let blocks = kept.iter().map(|s| s.1).sum();
        let now = View::new(&*disk, &[Span(0, blocks)]);
        let sum = now.sum(&[], &|blocks| meter.more(blocks))?;
        copy(&now, &View::new(phone.super_device(), kept), blocks, meter)?;
        to.push(Image { name: name.clone(), sha256: *sha256, at: waiting.clone() });
        from.push(Image { name: name.clone(), sha256: sum, at: kept.clone() });
    }
    Ok((to, from))
}

fn copy<S: Store>(from: &View<S>, to: &View<S>, blocks: u64, meter: &Meter) -> Result<()> {
    let mut buf = vec![0; (AT_ONCE.min(blocks) * BLOCK) as usize];
    let mut at = 0;
    while at < blocks {
        let count = AT_ONCE.min(blocks - at);
        let buf = &mut buf[..(count * BLOCK) as usize];
        from.read(at, buf)?;
        to.write(at, buf)?;
        at += count;
        meter.more(count);
    }
    Ok(())
}

/// Read all of a ROM through the metadata `md` that makes it, and hold it
/// against its sums.
fn prove(phone: &impl Phone, side: &Side, md: &Metadata, meter: &Meter) -> Result<()> {
    std::thread::scope(|scope| {
        let running: Vec<_> = side
            .held
            .iter()
            .map(|held| {
                scope.spawn(|| {
                    let sum = View::of(phone.super_device(), md, &held.name)?.sum(&held.holes, &|blocks| meter.more(blocks))?;
                    ensure!(sum == held.sha256, "{} is {sum}, not {}", held.name, held.sha256);
                    Ok(())
                })
            })
            .collect();
        running.into_iter().try_for_each(|thread| thread.join().expect("a thread that reads does not panic"))
    })?;
    images(phone, &side.raw, meter)
}

/// Hold the images super keeps for other partitions against their sums.
fn images(phone: &impl Phone, images: &[Image], meter: &Meter) -> Result<()> {
    for image in images {
        let sum = View::new(phone.super_device(), &image.at).sum(&[], &|blocks| meter.more(blocks))?;
        ensure!(sum == image.sha256, "{} is {sum}, not {}", image.name, image.sha256);
    }
    Ok(())
}

/// Switch to the ROM `note` goes to, which was proved, and `md` makes.
fn switch(phone: &impl Phone, mut note: Note, md: &Metadata, meter: &Meter) -> Result<()> {
    // Held first: a phone that is, and finds no note, is let go again; one
    // that has the note and is not could start half of each ROM.
    phone.hold(true)?;
    phone.set_note(Some(&note.bytes()?))?;
    write_metadata(phone, md)?;
    for image in &note.to.raw {
        let disk = phone.raw(&image.name)?;
        let blocks = image.at.iter().map(|s| s.1).sum();
        let to = View::new(&*disk, &[Span(0, blocks)]);
        copy(&View::new(phone.super_device(), &image.at), &to, blocks, meter)?;
        disk.sync()?;
        disk.reread()?;
        let sum = to.sum(&[], &|blocks| meter.more(blocks))?;
        ensure!(sum == image.sha256, "{} reads {sum} once written, not {}", image.name, image.sha256);
    }
    note.going = false;
    phone.set_note(Some(&note.bytes()?))?;
    phone.hold(false)
}

/// How a switch that had been cut off ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// None had been.
    Nothing,
    /// The ROM of this version is installed whole now.
    Switched(String),
    /// Something else was installed since, which stays.
    Superseded,
    /// It could not be gone on with, for this reason, and the ROM of this
    /// version is installed whole again.
    Back { version: String, why: String },
}

/// Whether a switch was cut off, so that the installed ROM may be half of
/// each: it is for [`settle`] to end, and until then the phone is held.
pub fn cut_off(phone: &impl Phone) -> Result<bool> {
    Ok(Note::read(phone)?.is_some_and(|n| n.going))
}

/// [`finish`], or where that cannot be, [`undo`]. An error leaves the
/// phone as it was, held in the recovery where a switch was cut off.
pub fn settle(phone: &impl Phone, tell: &(dyn Fn(u64, u64) + Sync)) -> Result<Ended> {
    finish(phone, tell).or_else(|why| match undo(phone, tell) {
        Ok(version) => Ok(Ended::Back { version, why: format!("{why:#}") }),
        Err(e) => Err(why.context(format!("neither ROM can be made whole; to go back failed: {e:#}"))),
    })
}

/// The whole ROM was installed: what the last update left is of no use,
/// and nothing of it holds the phone.
pub fn forget(phone: &impl Phone) -> Result<()> {
    phone.set_note(None)?;
    phone.hold(false)
}

/// Go on with a switch that was cut off, as the recovery does whenever it
/// starts, and let the phone start its system again.
pub fn finish(phone: &impl Phone, tell: &(dyn Fn(u64, u64) + Sync)) -> Result<Ended> {
    let Some(note) = Note::read(phone)?.filter(|n| n.going) else {
        phone.hold(false)?;
        return Ok(Ended::Nothing);
    };
    let now = metadata(phone)?;
    let (to, from) = (note.to.metadata(&now)?, note.from.metadata(&now)?);
    let meter = meter(&note.to, tell);
    let proved = if now == to || now == from { prove(phone, &note.to, &to, &meter) } else { Ok(()) };
    // Until the metadata is written nothing else is. Where it was not, and
    // what it would make is no longer whole, or it is neither ROM's, then
    // another ROM was installed over this.
    if now != to && (now != from || proved.is_err()) {
        phone.set_note(None)?;
        phone.hold(false)?;
        return Ok(Ended::Superseded);
    }
    proved.context("the ROM that was being switched to is damaged")?;
    let version = note.to.version.clone();
    switch(phone, note, &to, &meter)?;
    Ok(Ended::Switched(version))
}

fn meter<'a>(side: &Side, tell: &'a (dyn Fn(u64, u64) + Sync)) -> Meter<'a> {
    let raw: u64 = side.raw.iter().flat_map(|r| &r.at).map(|s| s.1).sum();
    Meter { done: AtomicU64::new(0), total: side.held.iter().map(|h| h.blocks).sum::<u64>() + 3 * raw, tell }
}

/// The version [`undo`] would go back to, where it could.
pub fn previous(phone: &impl Phone) -> Result<Option<String>> {
    let Some(note) = Note::read(phone)? else { return Ok(None) };
    let now = metadata(phone)?;
    let ours = now == note.to.metadata(&now)? || (note.going && now == note.from.metadata(&now)?);
    Ok(ours.then_some(note.from.version))
}

/// Switch back to the ROM the last update started from, which has to be
/// whole still. Undone, it can be done again the same way.
pub fn undo(phone: &impl Phone, tell: &(dyn Fn(u64, u64) + Sync)) -> Result<String> {
    let Some(version) = previous(phone)? else { bail!("there is no update to undo") };
    let note = Note::read(phone)?.context("the note is gone")?;
    let md = note.from.metadata(&metadata(phone)?)?;
    let meter = meter(&note.from, tell);
    prove(phone, &note.from, &md, &meter).context("the old ROM is no longer whole")?;
    switch(phone, Note { going: true, to: note.from, from: note.to }, &md, &meter)?;
    Ok(version)
}
