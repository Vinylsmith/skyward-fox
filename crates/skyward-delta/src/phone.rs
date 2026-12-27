//! What an update needs of a phone: its super, the partitions it has
//! outside of it, and a place for a note that outlasts a restart.

use anyhow::{ensure, Context, Result};
use skyward_lp::Store;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::ops::Deref;
use std::path::{Path, PathBuf};

pub trait Phone: Sync {
    type Disk: Store;

    fn super_device(&self) -> &Self::Disk;

    /// The partition `name`, which lies outside super.
    fn raw(&self, name: &str) -> Result<impl Deref<Target = Self::Disk>>;

    fn note(&self) -> Result<Option<Vec<u8>>>;

    /// Put `note` in place of the one there is, or take that away. Once it
    /// returns, the change outlasts a loss of power, and at no moment is
    /// there anything but the one note or the other.
    fn set_note(&self, note: Option<&[u8]>) -> Result<()>;

    /// Whether the phone starts into the recovery whatever it is asked to
    /// start, from here on and across a loss of power.
    fn hold(&self, hold: bool) -> Result<()>;
}

/// Where the partition of a name is.
type Find = dyn Fn(&str) -> Result<PathBuf> + Sync;

/// A phone's block devices, or files that stand for them.
pub struct Files {
    super_device: File,
    find: Box<Find>,
    note: PathBuf,
    hold: Box<dyn Fn(bool) -> Result<()> + Sync>,
}

fn open(path: &Path) -> Result<File> {
    OpenOptions::new().read(true).write(true).open(path).with_context(|| format!("open {}", path.display()))
}

impl Files {
    /// `find` says where a partition outside super is, or why it is not to
    /// be written.
    pub fn open(
        super_device: &Path,
        find: impl Fn(&str) -> Result<PathBuf> + Sync + 'static,
        note: &Path,
        hold: impl Fn(bool) -> Result<()> + Sync + 'static,
    ) -> Result<Files> {
        Ok(Files { super_device: open(super_device)?, find: Box::new(find), note: note.to_owned(), hold: Box::new(hold) })
    }
}

impl Phone for Files {
    type Disk = File;

    fn super_device(&self) -> &File {
        &self.super_device
    }

    fn raw(&self, name: &str) -> Result<impl Deref<Target = File>> {
        Ok(Box::new(open(&(self.find)(name)?)?))
    }

    fn note(&self) -> Result<Option<Vec<u8>>> {
        match fs::read(&self.note) {
            Ok(note) => Ok(Some(note)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("read {}", self.note.display())),
        }
    }

    fn set_note(&self, note: Option<&[u8]>) -> Result<()> {
        let dir = self.note.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        if let Some(note) = note {
            let new = self.note.with_added_extension("new");
            let mut file = File::create(&new).with_context(|| format!("make {}", new.display()))?;
            file.write_all(note).and_then(|()| file.sync_all()).with_context(|| format!("write {}", new.display()))?;
            fs::rename(&new, &self.note).with_context(|| format!("put {} in place", self.note.display()))?;
        } else if let Err(e) = fs::remove_file(&self.note) {
            ensure!(e.kind() == ErrorKind::NotFound, "remove {}: {e}", self.note.display());
            return Ok(());
        }
        File::open(dir).and_then(|d| d.sync_all()).with_context(|| format!("sync {}", dir.display()))
    }

    fn hold(&self, hold: bool) -> Result<()> {
        (self.hold)(hold)
    }
}
