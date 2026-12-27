//! ROM updates that hold only what changed, on a phone without A/B slots:
//! what [`skyward_delta`] needs of the phone, and what the recovery does
//! about a switch from one ROM to the other that was cut off.

use crate::{release, CACHE_POINT};
use anyhow::{bail, ensure, Context, Result};
use skyward_block::{fstab, guard, mount, BY_NAME};
use skyward_delta::apply::{self, Ended};
use skyward_delta::phone::Files;
use skyward_sys::{bcb, kmsg};
use std::fs::{self, DirBuilder, File};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

/// The folder in the cache partition where the note of the last update is,
/// which says what was switched and how to switch back.
pub const FOLDER: &str = "skyward-update";
const NOTE: &str = "note";

/// This phone, to update it, or to end or undo an update: its cache
/// partition is to be mounted, writable for any of these, and what is in
/// super not in use.
pub fn phone() -> Result<Files> {
    guard::writes_allowed("updating the ROM")?;
    note_kept()?;
    let super_device = Path::new(BY_NAME).join("super");
    writable(&super_device)?;
    let misc = bcb::misc();
    guard::check(&misc)?;
    let hold = move |hold: bool| if hold { bcb::hold(&misc) } else { bcb::let_go(&misc) };
    Files::open(&super_device, partition, &Path::new(CACHE_POINT).join(FOLDER).join(NOTE), hold)
}

/// The partition `name`, which an update or its note names, to be written.
fn partition(name: &str) -> Result<PathBuf> {
    ensure!(!name.is_empty() && !name.starts_with('.') && !name.contains('/'), "{name:?} is no partition's name");
    let path = Path::new(BY_NAME).join(name);
    writable(&path)?;
    let mounted = mount::points_of(skyward_block::devnum(&path)?)?;
    ensure!(mounted.is_empty(), "{name} is mounted at {}", mounted[0].display());
    Ok(path)
}

/// Have the kernel take writes to the partition at `path`, where this
/// recovery may write it at all.
fn writable(path: &Path) -> Result<()> {
    guard::check(path)?;
    if skyward_block::read_only(path)? {
        skyward_block::set_read_only(path, false)?;
    }
    Ok(())
}

/// Whether there is a folder for the note, which has to be the recovery's
/// own: the note says what is written over super's metadata and the boot
/// partition, and Android lets some of its apps write in the cache
/// partition. None of them can make a folder that is root's.
fn note_kept() -> Result<bool> {
    let folder = Path::new(CACHE_POINT).join(FOLDER);
    match fs::symlink_metadata(&folder) {
        Ok(is) => {
            let ours = is.is_dir() && is.uid() == 0 && is.mode() & 0o022 == 0;
            ensure!(ours, "{} was not made by the recovery, and is not gone by", folder.display());
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("look at {}", folder.display())),
    }
}

/// Take away what is where the note's folder goes, made by who knows whom.
fn clear_folder() -> Result<()> {
    let folder = Path::new(CACHE_POINT).join(FOLDER);
    let is = fs::symlink_metadata(&folder).with_context(|| format!("look at {}", folder.display()))?;
    let removed = if is.is_dir() { fs::remove_dir_all(&folder) } else { fs::remove_file(&folder) };
    removed.with_context(|| format!("remove {}", folder.display()))
}

/// Mount the cache partition writable, with the folder for the note in it.
/// A phone that has none keeps no note across a restart, and without one
/// no update may switch anything.
pub fn note_folder() -> Result<()> {
    crate::cache_writable().context("mount the cache partition writable")?;
    let cache = Path::new(CACHE_POINT);
    ensure!(mount::is_mount_point(cache)?, "the phone has no cache partition to keep the update's note in");
    let folder = cache.join(FOLDER);
    let there = note_kept().or_else(|e| {
        let _ = kmsg(&format!("{e:#}; it is made anew"));
        clear_folder().map(|()| false)
    })?;
    if !there {
        DirBuilder::new().mode(0o700).create(&folder).with_context(|| format!("make {}", folder.display()))?;
    }
    File::open(cache).and_then(|d| d.sync_all()).with_context(|| format!("sync {}", cache.display()))
}

/// Have the cache partition mounted, read-only where it is not mounted yet.
/// Gives false on a phone whose table names none.
fn cache_mounted() -> Result<bool> {
    let cache = Path::new(CACHE_POINT);
    if !mount::is_mount_point(cache)? {
        let Some(entry) = fstab::read(CACHE_POINT)?.into_iter().next() else { return Ok(false) };
        fs::create_dir_all(cache).with_context(|| format!("make {}", cache.display()))?;
        mount::mount_ro(Path::new(&fstab::device(&entry)?), cache)?;
    }
    Ok(true)
}

/// End a switch that was cut off, as the recovery starts and before
/// anything in super is in use; `held` where misc says there may be one.
/// Gives nothing where there was none. An error leaves the phone held, for
/// the whole ROM to be installed.
pub fn settle(held: bool) -> Result<Option<Ended>> {
    if !held && guard::writes_allowed("ending an update").is_err() {
        return Ok(None);
    }
    let cache = Path::new(CACHE_POINT);
    if !cache_mounted()? {
        ensure!(!held, "the phone's table names no cache partition, where the note of the update would be");
        return Ok(None);
    }
    // The usual start: no update was ever made, or the last one ended.
    if !held && !cache.join(FOLDER).join(NOTE).exists() {
        return Ok(None);
    }
    let phone = phone()?;
    if !held && !apply::cut_off(&phone)? {
        return Ok(None);
    }
    let _ = kmsg("an update of the ROM was cut off while it was being switched to; ending it");
    crate::cache_writable()?;
    let ended = apply::settle(&phone, &|_, _| {});
    if let Err(e) = mount::remount_writable(cache, false) {
        let _ = kmsg(&format!("the cache partition is left writable: {e:#}"));
    }
    ended.map(Some)
}

/// The whole ROM was installed: what the last update left is of no use.
pub fn forget() -> Result<()> {
    let there = note_kept().or_else(|_| clear_folder().map(|()| false))?;
    if !there {
        return bcb::let_go(&bcb::misc());
    }
    apply::forget(&phone()?)
}

/// The version the last update can be undone to, where it can.
pub fn previous() -> Result<Option<String>> {
    if !cache_mounted()? {
        return Ok(None);
    }
    apply::previous(&phone()?)
}

/// Go back to the ROM the last update started from.
pub fn undo(tell: &(dyn Fn(u64, u64) + Sync)) -> Result<String> {
    note_folder()?;
    let phone = phone()?;
    match apply::undo(&phone, tell) {
        Ok(version) => Ok(version),
        Err(why) if apply::cut_off(&phone)? => match apply::settle(&phone, tell)? {
            Ended::Switched(version) => Ok(version),
            _ => bail!(why),
        },
        Err(why) => Err(why),
    }
}

/// Have the cache partition say which release this is, where the ramdisk
/// does. It is written only when it said another.
pub fn say_release() -> Result<()> {
    let ours = Path::new("/").join(skyward_config::ramdisk::RELEASE);
    let ours = match fs::read_to_string(&ours) {
        Ok(release) => release.trim().to_owned(),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("read {}", ours.display())),
    };
    let to = Path::new(CACHE_POINT).join(release::FILE);
    if guard::writes_allowed("saying which release this is").is_err() || !cache_mounted()? || release::says(&to, &ours) {
        return Ok(());
    }
    crate::cache_writable()?;
    let said = release::say(&to, &ours);
    let closed = mount::remount_writable(Path::new(CACHE_POINT), false);
    said.and(closed)
}
