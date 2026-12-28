//! Makes updates, and tries them out on files that stand for a phone.

use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use skyward_delta::apply;
use skyward_delta::format::{Delta, Head, Run, Span, Sum};
use skyward_delta::make::{install_whole, make, told_apart};
use skyward_delta::phone::{Files, Phone};
use skyward_delta::rom::Rom;
use skyward_delta::sign::{self, Key, Trust};
use skyward_delta::view::View;
use skyward_delta::BLOCK;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Make and install ROM updates that hold only what changed.
#[derive(Parser)]
#[command(version)]
struct Args {
    #[command(subcommand)]
    what: What,
}

#[derive(Subcommand)]
enum What {
    /// Make the update that turns one ROM into another.
    Make {
        old: PathBuf,
        new: PathBuf,
        update: PathBuf,
        /// Where the ROMs are unpacked; takes the room of both.
        #[arg(long)]
        work: PathBuf,
        /// How hard zstd tries.
        #[arg(long, default_value_t = 22)]
        level: i32,
    },
    /// Sign an update, which no phone takes unsigned, in place. Only
    /// `openssl` (3.5 or later) reads the private keys, all in PEM; the
    /// public ones are what the signatures are held against.
    Sign {
        update: PathBuf,
        /// The private P-256 key.
        #[arg(long)]
        p256: PathBuf,
        /// The private ML-DSA-87 key, which `openssl genpkey -algorithm
        /// ML-DSA-87` makes.
        #[arg(long)]
        ml_dsa: PathBuf,
        #[command(flatten)]
        public: Public,
    },
    /// Say what a device's configuration holds to take updates signed with
    /// the private keys of these.
    Keys {
        #[command(flatten)]
        public: Public,
    },
    /// Hold an update's signatures against these keys, and the rest of it
    /// against them.
    Verify {
        update: PathBuf,
        #[command(flatten)]
        public: Public,
    },
    /// Say what an update holds.
    Show { update: PathBuf },
    /// Lay a ROM out in a file as large as the phone's super, and its other
    /// images in files beside it.
    Lay { rom: PathBuf, phone: PathBuf },
    /// Install an update on what `lay` made, or several at once: the files of
    /// updates put one after the other are a file of all of them.
    Install {
        phone: PathBuf,
        update: PathBuf,
        /// The name the update has to have.
        #[arg(long)]
        name: Option<Sum>,
    },
    /// Go on with a switch that was cut off.
    Finish { phone: PathBuf },
    /// Go back to the ROM before the last update.
    Undo { phone: PathBuf },
    /// Hold what is installed against a ROM, byte for byte.
    Same { phone: PathBuf, rom: PathBuf },
}

/// Two public keys, in PEM.
#[derive(clap::Args)]
struct Public {
    #[arg(long)]
    p256_public: PathBuf,
    #[arg(long)]
    ml_dsa_public: PathBuf,
}

impl Public {
    fn base64(&self) -> Result<[String; 2]> {
        let read = |path: &Path| {
            let pem = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
            sign::base64_of_pem(&pem).with_context(|| path.display().to_string())
        };
        Ok([read(&self.p256_public)?, read(&self.ml_dsa_public)?])
    }

    fn key(&self) -> Result<Key> {
        let [p256, ml_dsa] = self.base64()?;
        Key::from_base64(&p256, &ml_dsa)
    }
}

fn megabytes(blocks: u64) -> f64 {
    (blocks * BLOCK) as f64 / 1e6
}

fn show(name: Sum, head: &Head) {
    println!("{} for {}: {} becomes {}", name, head.device, head.from, head.to);
    for (new, old) in head.new.iter().zip(&head.old) {
        let count = |kind: fn(&Run) -> bool| megabytes(new.runs.iter().filter(|r| kind(r)).map(Run::blocks).sum());
        println!(
            "  {:8} {:7.1} MB, was {:7.1}: {:7.1} there, {:6.1} new, {:6.1} made, in {} runs",
            new.held.name,
            megabytes(new.held.blocks),
            megabytes(old.blocks),
            count(|r| matches!(r, Run::Old(..))),
            count(|r| matches!(r, Run::New(_))),
            count(|r| matches!(r, Run::Made(_))),
            new.runs.len(),
        );
    }
    for raw in &head.raw {
        println!("  {:8} {:7.1} MB, written whole", raw.name, megabytes(raw.blocks));
    }
    let stored: u64 = head.chunks.iter().map(|c| c.stored).sum();
    println!("  brings {:.1} MB, {:.1} compressed", megabytes(head.payload()), stored as f64 / 1e6);
}

/// The files a phone laid out in `dir` is made of.
fn phone(dir: &Path) -> Result<Files> {
    let held = dir.join("held");
    let hold = move |hold: bool| -> Result<()> {
        if hold {
            File::create(&held)?.sync_all()?;
        } else if held.exists() {
            std::fs::remove_file(&held)?;
        }
        Ok(())
    };
    let raw = dir.to_owned();
    Files::open(&dir.join("super"), move |name| Ok(raw.join(format!("{name}.raw"))), &dir.join("note"), hold)
}

fn sign(update: &Path, p256: &Path, ml_dsa: &Path, public: &Public) -> Result<()> {
    let key = public.key()?;
    let mut file = File::options().read(true).write(true).open(update).with_context(|| format!("open {}", update.display()))?;
    // openssl signs with ML-DSA only what is in a file.
    let told = update.with_added_extension("to-sign");
    std::fs::write(&told, sign::message(&mut file)?).with_context(|| format!("write {}", told.display()))?;
    let openssl = |what: &[&str], key: &Path, input: &[&str]| -> Result<Vec<u8>> {
        let made = Command::new("openssl").args(what).arg(key).args(input).arg(&told).stderr(Stdio::inherit()).output().context("start openssl")?;
        ensure!(made.status.success(), "openssl did not sign with {}: {}", key.display(), made.status);
        Ok(made.stdout)
    };
    let signed = openssl(&["dgst", "-sha256", "-sign"], p256, &[])
        .and_then(|p256| Ok((p256, openssl(&["pkeyutl", "-sign", "-rawin", "-inkey"], ml_dsa, &["-in"])?)));
    std::fs::remove_file(&told).with_context(|| format!("remove {}", told.display()))?;
    let (p256, ml_dsa) = signed?;
    sign::put(&mut file, &p256, &ml_dsa, &key)?;
    file.sync_all()?;
    println!("{} is signed", update.display());
    Ok(())
}

fn lay(rom: &Path, dir: &Path) -> Result<()> {
    ensure!(!dir.exists(), "{} is there already", dir.display());
    let work = dir.join("unpacked");
    let rom = Rom::open(rom, &work)?;
    let disk = File::create_new(dir.join("super"))?;
    disk.set_len(rom.empty.block_devices[0].size)?;
    drop(disk);
    for raw in &rom.raw {
        std::fs::rename(work.join(format!("raw-{}.img", raw.name)), dir.join(format!("{}.raw", raw.name)))?;
    }
    install_whole(&rom, phone(dir)?.super_device())?;
    std::fs::remove_dir_all(&work).with_context(|| format!("remove {}", work.display()))
}

fn same(dir: &Path, rom: &Path) -> Result<()> {
    let phone = phone(dir)?;
    let work = dir.join("unpacked");
    let rom = Rom::open(rom, &work)?;
    let md = skyward_lp::read_from(phone.super_device(), 0)?;
    ensure!(md.damaged.is_empty(), "super's metadata is damaged: {:?}", md.damaged);
    for image in &rom.partitions {
        let view = View::of(phone.super_device(), &md, &image.name)?;
        let (ours, theirs) = (view.sum(&image.holes, &|_| {})?, image.view().sum(&image.holes, &|_| {})?);
        ensure!(ours == theirs, "{} is {ours}, not {theirs}", image.name);
        println!("  {:8} {ours}, {} extents", image.name, md.partition(&image.name).map_or(0, |p| p.extents.len()));
    }
    for image in &rom.raw {
        let disk = phone.raw(&image.name)?;
        let view = View::new(&*disk, &[Span(0, image.blocks)]);
        let (ours, theirs) = (view.sum(&[], &|_| {})?, image.view().sum(&[], &|_| {})?);
        ensure!(ours == theirs, "{} is {ours}, not {theirs}", image.name);
        println!("  {:8} {ours}", image.name);
    }
    std::fs::remove_dir_all(&work).with_context(|| format!("remove {}", work.display()))
}

fn main() -> Result<()> {
    let start = Instant::now();
    let told = Mutex::new(Instant::now());
    let tell = |done: u64, total: u64| {
        let mut told = told.lock().expect("nothing panics holding it");
        if told.elapsed() > Duration::from_secs(2) {
            *told = Instant::now();
            eprintln!("  {}%", done * 100 / total.max(1));
        }
    };
    let updates = |path: &Path, trust: Trust| -> Result<_> {
        Delta::all(|| Ok(BufReader::new(File::open(path).with_context(|| format!("open {}", path.display()))?)), trust)
    };
    match Args::parse().what {
        What::Make { old, new, update, work, level } => {
            let (first, second) = std::thread::scope(|scope| {
                let old = scope.spawn(|| Rom::open(&old, &work.join("old")).context("read the old ROM"));
                let new = Rom::open(&new, &work.join("new")).context("read the new ROM");
                (old.join().expect("reading a ROM does not panic"), new)
            });
            eprintln!("both ROMs read after {:.0?}", start.elapsed());
            let (first, second) = (first?, second?);
            // It has its name only once it is known to be of use.
            let part = update.with_added_extension("part");
            let made = make(&first, &second, &part, level).and_then(|(head, name)| {
                show(name, &head);
                ensure!(told_apart(&head), "the phone could not tell the two ROMs apart");
                std::fs::rename(&part, &update).with_context(|| format!("make {}", update.display()))
            });
            if made.is_err() {
                let _ = std::fs::remove_file(&part);
            }
            made?;
        }
        What::Sign { update, p256, ml_dsa, public } => sign(&update, &p256, &ml_dsa, &public)?,
        What::Keys { public } => {
            public.key()?;
            let [p256, ml_dsa] = public.base64()?;
            println!("[[rom_updates]]\np256 = \"{p256}\"\nml_dsa_87 = \"{ml_dsa}\"");
        }
        What::Verify { update: path, public } => {
            for mut delta in updates(&path, Trust::Signed(&[public.key()?]))? {
                delta.prove(|_| {})?;
                println!("{} is signed with these keys, and whole", delta.name);
            }
        }
        What::Show { update: path } => {
            for delta in updates(&path, Trust::Anyone)? {
                show(delta.name, &delta.head);
                println!("  {}", if delta.signed { "signed; `verify` says whether with your keys" } else { "not signed" });
            }
        }
        What::Lay { rom, phone } => lay(&rom, &phone)?,
        What::Install { phone: dir, update: path, name } => {
            let report = apply::install(&phone(&dir)?, &mut updates(&path, name.map_or(Trust::Anyone, Trust::Named))?, &tell)?;
            println!(
                "{} installed: {:.1} MB stayed, {:.1} came, {:.1} copied, {:.1} made; {} extents",
                report.version,
                megabytes(report.stayed),
                megabytes(report.brought),
                megabytes(report.copied),
                megabytes(report.made),
                report.extents
            );
        }
        What::Finish { phone: dir } => println!("{:?}", apply::finish(&phone(&dir)?, &tell)?),
        What::Undo { phone: dir } => println!("back to {}", apply::undo(&phone(&dir)?, &tell)?),
        What::Same { phone: dir, rom } => same(&dir, &rom)?,
    }
    eprintln!("took {:.1?}", start.elapsed());
    Ok(())
}
