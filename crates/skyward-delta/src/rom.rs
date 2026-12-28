//! A ROM as it comes, a zip that installs its partitions block by block:
//! what each partition holds once it is installed.

use crate::format::Span;
use crate::view::{push, View};
use crate::BLOCK;
use anyhow::{bail, ensure, Context, Result};
use skyward_lp::{Metadata, Store};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

/// An image unpacked to a file, which is as long as its partition; blocks
/// the ROM does not write read as zeros.
pub struct Image {
    pub name: String,
    pub blocks: u64,
    pub holes: Vec<Span>,
    pub file: File,
}

impl Image {
    pub fn view(&self) -> View<'_, File> {
        View::new(&self.file, &[Span(0, self.blocks)])
    }
}

pub struct Rom {
    pub device: String,
    pub version: String,
    /// The partitions in super, in the order they are made.
    pub partitions: Vec<Image>,
    /// The images written to partitions outside super.
    pub raw: Vec<Image>,
    /// What else its install does, a statement a line.
    pub other: Vec<String>,
    /// The metadata of a super that holds none of its partitions yet.
    pub empty: Metadata,
}

type Zip = zip::ZipArchive<BufReader<File>>;

fn whole(zip: &mut Zip, name: &str) -> Result<Vec<u8>> {
    let mut entry = zip.by_name(name).with_context(|| format!("find {name} in the ROM"))?;
    ensure!(entry.size() <= 16 << 20, "{name} is {} bytes long", entry.size());
    let mut bytes = Vec::new();
    entry.read_to_end(&mut bytes).with_context(|| format!("read {name}"))?;
    Ok(bytes)
}

fn text(zip: &mut Zip, name: &str) -> Result<String> {
    String::from_utf8(whole(zip, name)?).with_context(|| format!("{name} is not text"))
}

fn image(dir: &Path, name: &str, blocks: u64) -> Result<File> {
    let path = dir.join(format!("{name}.img"));
    let file = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path).with_context(|| format!("make {}", path.display()))?;
    file.set_len(blocks * BLOCK).with_context(|| format!("make {} hold {blocks} blocks", path.display()))?;
    Ok(file)
}

/// An image as the reader of its filesystem wants it.
struct Device(File, u64);

impl fs_core::BlockRead for Device {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> fs_core::Result<()> {
        Store::read_at(&self.0, buf, offset).map_err(|e| fs_core::Error::Io(std::io::Error::other(e)))
    }

    fn size_bytes(&self) -> u64 {
        self.1
    }
}

/// What the ROM whose system partition is `system` calls itself, which is
/// what the phone knows it by.
fn calls_itself(system: &File) -> Result<String> {
    const FILE: &str = "system/build.prop";
    const VERSION: &str = "ro.unica.version=";
    let size = system.metadata().context("ask for its size")?.len();
    let device = Device(system.try_clone().context("open it again")?, size);
    let filesystem = fs_erofs::Filesystem::open(Arc::new(device)).context("read the filesystem of the system partition")?;
    let inode = filesystem.lookup_path(FILE).with_context(|| format!("look for {FILE}"))?;
    ensure!(inode.size <= 1 << 20, "{FILE} is {} bytes long", inode.size);
    let mut bytes = vec![0; inode.size as usize];
    filesystem.read_file(&inode, 0, &mut bytes).with_context(|| format!("read {FILE}"))?;
    let text = String::from_utf8(bytes).with_context(|| format!("{FILE} is not text"))?;
    let mut said = text.lines().filter_map(|l| l.strip_prefix(VERSION));
    match (said.next(), said.next()) {
        (Some(version), None) => Ok(version.trim().to_owned()),
        (None, _) => bail!("{FILE} has no {VERSION}"),
        (Some(_), Some(_)) => bail!("{FILE} has {VERSION} twice"),
    }
}

impl Rom {
    /// Read the ROM at `path`, unpacking its images into `dir`.
    pub fn open(path: &Path, dir: &Path) -> Result<Rom> {
        std::fs::create_dir_all(dir).with_context(|| format!("make {}", dir.display()))?;
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let mut zip = Zip::new(BufReader::new(file)).with_context(|| format!("read {}", path.display()))?;
        let info = text(&mut zip, "build_info.txt")?;
        let told = |what: &str| -> Result<String> {
            let said = info.lines().find_map(|l| l.strip_prefix(what)?.strip_prefix('=')).map(str::trim);
            Ok(said.filter(|s| !s.is_empty()).with_context(|| format!("the ROM names no {what}"))?.to_owned())
        };
        // The version is what the installed ROM calls itself, whatever its zip is named.
        let (device, version) = (told("device")?, told("version")?);
        let empty = skyward_lp::from_image(&whole(&mut zip, "unsparse_super_empty.img")?).context("read the ROM's empty super")?;

        let mut partitions = Vec::new();
        for line in text(&mut zip, "dynamic_partitions_op_list")?.lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words[..] {
                [] | ["remove_all_groups" | "add_group" | "add", ..] => {}
                [comment, ..] if comment.starts_with('#') => {}
                ["resize", name, bytes] => {
                    let bytes: u64 = bytes.parse().with_context(|| format!("read {line:?}"))?;
                    ensure!(bytes != 0 && bytes.is_multiple_of(BLOCK), "{name} takes {bytes} bytes");
                    let blocks = bytes / BLOCK;
                    let file = image(dir, name, blocks)?;
                    let holes = unpack(&mut zip, name, blocks, &file).with_context(|| format!("unpack {name}"))?;
                    partitions.push(Image { name: name.to_owned(), blocks, holes, file });
                }
                _ => bail!("the ROM does {line:?} to super, which is not known"),
            }
        }

        // The phone goes by what the system partition says. A build that takes the partition over from an earlier one
        // has the new version beside it only.
        let system = partitions.iter().find(|p| p.name == "system").context("the ROM has no system")?;
        let says = calls_itself(&system.file).context("read what the installed ROM calls itself")?;
        ensure!(says == version, "the ROM's build_info.txt says {version}, and once installed it calls itself {says}");

        let (mut raw, mut other) = (Vec::new(), Vec::new());
        let script = text(&mut zip, "META-INF/com/google/android/updater-script")?;
        for line in script.lines().map(str::trim) {
            if let Some((entry, name)) = written(line) {
                let mut from = zip.by_name(entry).with_context(|| format!("find {entry} in the ROM"))?;
                let blocks = from.size().div_ceil(BLOCK);
                let mut file = image(dir, &format!("raw-{name}"), blocks)?;
                std::io::copy(&mut from, &mut file).with_context(|| format!("unpack {entry}"))?;
                raw.push(Image { name: name.to_owned(), blocks, holes: Vec::new(), file });
            } else if !line.is_empty() && !["#", "ui_print(", "show_progress(", "set_progress("].iter().any(|says| line.starts_with(says)) {
                other.push(line.to_owned());
            }
        }
        Ok(Rom { device, version, partitions, raw, other, empty })
    }
}

/// The entry and the partition of a statement that writes the one to the
/// other.
fn written(line: &str) -> Option<(&str, &str)> {
    let (entry, device) = line.strip_prefix("package_extract_file(\"")?.strip_suffix("\");")?.split_once("\", \"")?;
    let name = device.rsplit_once("/by-name/")?.1;
    (!entry.contains('"') && !name.contains(['"', '/'])).then_some((entry, name))
}

/// Write what the ROM's transfer list has written to `name`, which holds
/// `blocks`, to `to`. Gives the blocks it writes nothing to.
fn unpack(zip: &mut Zip, name: &str, blocks: u64, to: &File) -> Result<Vec<Span>> {
    let list = text(zip, &format!("{name}.transfer.list"))?;
    let patch = format!("{name}.patch.dat");
    ensure!(zip.by_name(&patch).with_context(|| format!("find {patch}"))?.size() == 0, "the ROM is itself an update of another");
    let packed = format!("{name}.new.dat.br");
    if zip.index_for_name(&packed).is_some() {
        let from = zip.by_name(&packed)?;
        transfer(&list, blocks, &mut brotli_decompressor::Decompressor::new(from, 1 << 20), to)
    } else {
        transfer(&list, blocks, &mut zip.by_name(&format!("{name}.new.dat"))?, to)
    }
}

fn ranges(text: &str, blocks: u64) -> Result<Vec<Span>> {
    let numbers = text.split(',').map(|n| n.parse::<u64>()).collect::<Result<Vec<_>, _>>().with_context(|| format!("read the ranges {text:?}"))?;
    let (count, ends) = numbers.split_first().context("no ranges")?;
    ensure!(*count == ends.len() as u64 && ends.len().is_multiple_of(2), "{count} numbers are told, and {} follow", ends.len());
    ends.as_chunks::<2>()
        .0
        .iter()
        .map(|&[from, to]| {
            ensure!(from < to && to <= blocks, "blocks {from} to {to} of {blocks}");
            Ok(Span(from, to - from))
        })
        .collect()
}

fn transfer(list: &str, blocks: u64, from: &mut impl Read, mut to: &File) -> Result<Vec<Span>> {
    let mut lines = list.lines();
    let version = lines.next().context("an empty transfer list")?;
    ensure!(["3", "4"].contains(&version), "a transfer list of version {version}");
    let mut written = Vec::new();
    for line in lines.skip(3).filter(|l| !l.is_empty()) {
        let (what, of) = line.split_once(' ').with_context(|| format!("read {line:?}"))?;
        match what {
            "erase" => drop(ranges(of, blocks)?),
            "zero" => written.extend(ranges(of, blocks)?),
            "new" => {
                for span in ranges(of, blocks)? {
                    to.seek(SeekFrom::Start(span.0 * BLOCK))?;
                    let copied = std::io::copy(&mut from.take(span.1 * BLOCK), &mut to)?;
                    ensure!(copied == span.1 * BLOCK, "the new data ends {} bytes early", span.1 * BLOCK - copied);
                    written.push(span);
                }
            }
            _ => bail!("the ROM does {what:?}, which one that installs whole does not"),
        }
    }
    ensure!(from.read(&mut [0])? == 0, "the ROM has new data it does not write");
    to.flush()?;
    written.sort_unstable_by_key(|s| s.0);
    let (mut holes, mut at) = (Vec::new(), 0);
    for span in written.into_iter().chain([Span(blocks, 0)]) {
        ensure!(span.0 >= at, "block {} is written twice", span.0);
        push(&mut holes, Span(at, span.0 - at));
        at = span.end();
    }
    Ok(holes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transfer_list_writes_what_it_says_and_names_what_it_leaves() {
        let data: Vec<u8> = (1..=4u8).flat_map(|b| vec![b; BLOCK as usize]).collect();
        let file = tempfile::tempfile().unwrap();
        file.set_len(12 * BLOCK).unwrap();
        let holes = transfer("4\n5\n0\n0\nerase 2,5,7\nnew 4,8,10,0,2\nzero 2,2,3\n", 12, &mut &data[..], &file).unwrap();
        assert_eq!(holes, [Span(3, 5), Span(10, 2)]);
        let mut all = Vec::new();
        (&file).seek(SeekFrom::Start(0)).unwrap();
        (&file).read_to_end(&mut all).unwrap();
        let first: Vec<u8> = all.chunks(BLOCK as usize).map(|b| b[0]).collect();
        assert_eq!(first, [3, 4, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0]);
        for (list, why) in [
            ("4\n5\n0\n0\nnew 2,0,5\n", "too little data"),
            ("4\n5\n0\n0\nnew 2,0,3\n", "too much data"),
            ("4\n5\n0\n0\nnew 4,0,2,1,3\n", "a block written twice"),
            ("4\n5\n0\n0\nnew 2,9,13\n", "past the end"),
            ("4\n5\n0\n0\nbsdiff 0 5\n", "an update of another ROM"),
            ("4\n5\n0\n0\nnew 3,0,4\n", "ranges cut short"),
            ("1\n5\nnew 2,0,4\n", "another version"),
        ] {
            assert!(transfer(list, 12, &mut &data[..], &file).is_err(), "{why}");
        }
    }

    #[test]
    fn a_rom_is_known_by_what_its_system_partition_says() {
        use fs_erofs::mkfs::{build_image, Node, NodeMeta};
        let system = |prop: &str| {
            let folder = |name: &str, node| Node::Dir { mode: 0o40755, entries: [(name.to_owned(), node)].into(), meta: NodeMeta::default(), xattrs: Vec::new() };
            let file = Node::File { mode: 0o100600, data: prop.into(), meta: NodeMeta::default(), xattrs: Vec::new() };
            let mut image = tempfile::tempfile().unwrap();
            image.write_all(&build_image(folder("system", folder("build.prop", file)), 12).unwrap()).unwrap();
            calls_itself(&image)
        };
        assert_eq!(system("ro.a=1\nro.unica.version=1.0.1\nro.unica.version_x=2\n").unwrap(), "1.0.1");
        for (prop, why) in [("ro.a=1\n", "no version"), ("#ro.unica.version=1.0.1\n", "no version"), ("ro.unica.version=1\nro.unica.version=2\n", "two")] {
            assert!(system(prop).is_err(), "{why}");
        }
    }

    #[test]
    fn only_images_written_to_partitions_are_taken_for_such() {
        assert_eq!(written(r#"package_extract_file("boot.img", "/dev/block/bootdevice/by-name/boot");"#), Some(("boot.img", "boot")));
        assert_eq!(written(r#"package_extract_file("boot.img", "/tmp/boot.img");"#), None);
        assert_eq!(written(r#"assert(update_dynamic_partitions(package_extract_file("a"), package_extract_file("b")));"#), None);
    }
}
