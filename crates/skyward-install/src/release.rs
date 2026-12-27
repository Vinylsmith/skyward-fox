//! Which release of the recovery the phone has, said in a file on the cache
//! partition: the app that sends updates reads it, as some need a newer
//! recovery than others.

use anyhow::{ensure, Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// The file, in the cache partition: a reset keeps what is named so.
pub const FILE: &str = "recovery/last_skyward";

fn said(release: &str) -> String {
    format!("{release}\n")
}

pub fn says(at: &Path, release: &str) -> bool {
    fs::symlink_metadata(at).is_ok_and(|is| is.is_file()) && fs::read(at).is_ok_and(|now| now == said(release).as_bytes())
}

/// Put `release` in the file `to`, whose folder Android's apps may write in:
/// whatever they left by its name, or by that it has until it is whole, is
/// replaced and never written through.
pub fn say(to: &Path, release: &str) -> Result<()> {
    let folder = to.parent().context("the file is in a folder")?;
    match fs::symlink_metadata(folder) {
        Ok(is) => ensure!(is.is_dir(), "{} is no folder", folder.display()),
        // The app makes it, with the owner and the label it needs.
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("look at {}", folder.display())),
    }
    let new = to.with_added_extension("new");
    match fs::remove_file(&new) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e).with_context(|| format!("remove {}", new.display())),
        _ => {}
    }
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o644).open(&new).with_context(|| format!("make {}", new.display()))?;
    file.set_permissions(fs::Permissions::from_mode(0o644))?;
    file.write_all(said(release).as_bytes()).and_then(|()| file.sync_all()).with_context(|| format!("write {}", new.display()))?;
    fs::rename(&new, to).with_context(|| format!("put {} in place", to.display()))?;
    File::open(folder).and_then(|d| d.sync_all()).with_context(|| format!("sync {}", folder.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn the_release_is_said_in_a_file_of_its_own_whatever_is_in_its_place() {
        let cache = tempfile::tempdir().unwrap();
        let (folder, other) = (cache.path().join("recovery"), cache.path().join("other"));
        let to = folder.join("last_skyward");
        say(&to, "1.1.0").unwrap();
        assert!(!folder.exists(), "the folder is the app's to make");
        fs::create_dir(&folder).unwrap();
        fs::write(&other, "kept").unwrap();
        for name in ["last_skyward", "last_skyward.new"] {
            std::os::unix::fs::symlink(&other, folder.join(name)).unwrap();
        }
        assert!(!says(&to, "1.1.0"));
        for release in ["1.1.0", "1.2.0"] {
            say(&to, release).unwrap();
            assert!(says(&to, release) && !says(&to, "1.3.0"));
            assert_eq!(fs::read_to_string(&to).unwrap(), format!("{release}\n"));
            assert_eq!(fs::symlink_metadata(&to).unwrap().mode() & 0o7777, 0o644);
        }
        assert_eq!(fs::read_to_string(&other).unwrap(), "kept", "nothing is written through a link");
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
    }
}
