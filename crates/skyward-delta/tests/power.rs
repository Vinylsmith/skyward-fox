//! The power goes at every single write of an update, of a switch that is
//! gone on with and of an update that is undone, and each time the phone is
//! left with the one ROM or the other, whole.

mod common;

use common::{checked, plain, rom, Fake, Random};
use skyward_delta::apply::{cut_off, finish, forget, install, previous, settle, undo, Ended};
use skyward_delta::format::Delta;
use skyward_delta::make::make;
use skyward_delta::plan::Refused;
use skyward_delta::rom::Rom;
use skyward_delta::sign::Trust;
use std::io::Cursor;
use std::sync::atomic::Ordering;

const SUPER: u64 = 420;

/// Two builds of a ROM: blocks added, gone, moved, there twice, and
/// partitions that grow and shrink.
fn builds() -> (Rom, Rom) {
    let old: Vec<u64> = (1..=130).chain([0, 0, 0]).collect();
    let new: Vec<u64> = (1..=40).chain(500..512).chain(60..=130).chain([0, 0, 7, 7, 45, 46]).chain(600..603).collect();
    let old = vec![checked("system", &old, b"one", 5), checked("vendor", &(200..230).collect::<Vec<_>>(), b"two", 0), plain("odm", &[300, 301])];
    let vendor: Vec<u64> = (205..230).chain([100, 700]).collect();
    let new = vec![checked("system", &new, b"three", 3), checked("vendor", &vendor, b"four", 0), plain("odm", &[301, 300, 302])];
    let raw = |ids: &[u64]| vec![plain("dtbo", &[900, 901]), plain("boot", ids)];
    (rom("1", old, raw(&[910, 911, 912, 913]), SUPER), rom("2", new, raw(&[910, 921, 922, 913]), SUPER))
}

fn update(old: &Rom, new: &Rom) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("update");
    make(old, new, &path, 3).unwrap();
    std::fs::read(path).unwrap()
}

fn put(phone: &Fake, update: &[u8]) -> anyhow::Result<()> {
    install(phone, &mut Delta::all(|| Ok(Cursor::new(update)), Trust::Anyone)?, &|_, _| {}).map(|_| ())
}

/// Start the phone as often as it takes to come through, the power going
/// again each time but the last.
fn recover(mut phone: Fake, old: &Rom, new: &Rom, random: &mut Random) -> Fake {
    for round in 0.. {
        assert!(phone.held() || phone.has(old) || phone.has(new), "the system would start as half of each");
        phone.cut_after(if round < 3 { random.below(12) } else { u64::MAX });
        let ended = finish(&phone, &|_, _| {});
        if !phone.went_out() {
            assert_ne!(ended.unwrap(), Ended::Superseded);
            break;
        }
        phone = phone.restarted(random);
    }
    assert!(!phone.held(), "the phone is let go");
    phone.cut_after(u64::MAX);
    phone
}

/// Cut `what` off at every write it does to a phone that `ready` makes, some
/// times each; `then` is given every phone that came of it.
fn everywhere(old: &Rom, new: &Rom, ready: &dyn Fn() -> Fake, what: &dyn Fn(&Fake) -> anyhow::Result<()>, then: &dyn Fn(Fake)) {
    let mut writes = 0;
    loop {
        for seed in 1..=4 {
            let mut random = Random(writes * 8 + seed);
            let phone = ready();
            phone.cut_after(writes);
            let done = what(&phone);
            if !phone.went_out() {
                done.unwrap();
                assert!(writes > 20, "{writes} writes were all there was to cut");
                return;
            }
            done.unwrap_err();
            then(recover(phone.restarted(&mut random), old, new, &mut random));
        }
        writes += 1;
    }
}

#[test]
fn an_update_cut_off_anywhere_leaves_one_rom_or_the_other() {
    let (old, new) = builds();
    let update = update(&old, &new);
    everywhere(&old, &new, &|| Fake::new(&old), &|phone| put(phone, &update), &|phone| {
        // Asked for again, it installs, or already is.
        match put(&phone, &update) {
            Ok(()) => {}
            Err(e) => assert_eq!(e.downcast_ref(), Some(&Refused::Installed), "{e:#}"),
        }
        assert!(phone.has(&new) && !phone.held());
        assert_eq!(undo(&phone, &|_, _| {}).unwrap(), "1");
        assert!(phone.has(&old) && !phone.held());
    });
}

#[test]
fn an_undo_cut_off_anywhere_leaves_one_rom_or_the_other() {
    let (old, new) = builds();
    let update = update(&old, &new);
    let ready = || {
        let phone = Fake::new(&old);
        put(&phone, &update).unwrap();
        assert!(phone.has(&new));
        phone
    };
    everywhere_short(&old, &new, &ready, &|phone| undo(phone, &|_, _| {}).map(|_| ()));
}

/// [`everywhere`] for what does few writes.
fn everywhere_short(old: &Rom, new: &Rom, ready: &dyn Fn() -> Fake, what: &dyn Fn(&Fake) -> anyhow::Result<()>) {
    for writes in 0.. {
        for seed in 1..=16 {
            let mut random = Random(writes * 32 + seed);
            let phone = ready();
            phone.cut_after(writes);
            let done = what(&phone);
            if !phone.went_out() {
                done.unwrap();
                assert!(writes > 8 && phone.has(old), "{writes} writes were all there was to cut");
                return;
            }
            let phone = recover(phone.restarted(&mut random), old, new, &mut random);
            assert!(phone.has(old) || phone.has(new));
        }
    }
}

#[test]
fn an_update_over_an_update_cut_off_anywhere_leaves_one_of_the_two() {
    let (first, second) = builds();
    let ids: Vec<u64> = (1..=30).chain(505..512).chain(61..=130).chain(800..820).collect();
    let third = rom(
        "3",
        vec![checked("system", &ids, b"five", 2), checked("vendor", &(210..230).collect::<Vec<_>>(), b"six", 0), plain("odm", &[302])],
        vec![plain("dtbo", &[902, 901]), plain("boot", &[910, 921, 922, 914])],
        SUPER,
    );
    let (one, two) = (update(&first, &second), update(&second, &third));
    let ready = || {
        let phone = Fake::new(&first);
        put(&phone, &one).unwrap();
        phone
    };
    everywhere(&second, &third, &ready, &|phone| put(phone, &two), &|phone| {
        assert!(phone.has(&second) || phone.has(&third));
        // What can be gone back to is there: the first ROM until its room
        // was taken, then the second.
        if let Some(version) = previous(&phone).unwrap() {
            assert_eq!(undo(&phone, &|_, _| {}).unwrap(), version);
            assert!(phone.has(if version == "1" { &first } else { &second }));
        }
    });
}

#[test]
fn updates_that_go_in_as_one_cut_off_anywhere_leave_the_first_rom_or_the_last() {
    let (first, second) = builds();
    let ids: Vec<u64> = (1..=30).chain(505..512).chain(61..=130).chain(800..820).collect();
    let third = rom(
        "3",
        vec![checked("system", &ids, b"five", 2), checked("vendor", &(210..230).collect::<Vec<_>>(), b"six", 0), plain("odm", &[302])],
        vec![plain("dtbo", &[902, 901]), plain("boot", &[910, 921, 922, 914])],
        2 * SUPER,
    );
    let larger = |rom: Rom| Rom { empty: third.empty.clone(), ..rom };
    let (first, second) = (larger(first), larger(second));
    let both = [update(&first, &second), update(&second, &third)].concat();
    everywhere(&first, &third, &|| Fake::new(&first), &|phone| put(phone, &both), &|phone| {
        match put(&phone, &both) {
            Ok(()) => {}
            Err(e) => assert_eq!(e.downcast_ref(), Some(&Refused::Installed), "{e:#}"),
        }
        assert!(phone.has(&third) && !phone.held());
        assert_eq!(undo(&phone, &|_, _| {}).unwrap(), "1");
        assert!(phone.has(&first));
    });
}

#[test]
fn a_switch_the_storage_fails_goes_on_or_back_or_holds_the_phone() {
    let (old, new) = builds();
    let update = update(&old, &new);
    let failing = |writes: u64| {
        let phone = Fake::new(&old);
        phone.raw["boot"].failing.store(writes, Ordering::Relaxed);
        (put(&phone, &update), phone)
    };
    let (done, phone) = failing(1);
    done.unwrap();
    assert!(phone.has(&new) && !phone.held(), "gone on with");

    let (done, phone) = failing(2);
    assert!(format!("{:#}", done.unwrap_err()).contains("the storage failed"));
    assert!(phone.has(&old) && !phone.held() && !cut_off(&phone).unwrap(), "gone back");
    put(&phone, &update).unwrap();
    assert!(phone.has(&new));

    let (done, phone) = failing(u64::MAX);
    assert!(format!("{:#}", done.unwrap_err()).contains("neither ROM"));
    assert!(phone.held() && cut_off(&phone).unwrap());
    settle(&phone, &|_, _| {}).unwrap_err();
    assert!(phone.held() && cut_off(&phone).unwrap());
    phone.raw["boot"].failing.store(0, Ordering::Relaxed);
    assert!(matches!(settle(&phone, &|_, _| {}).unwrap(), Ended::Switched(_)));
    assert!((phone.has(&old) || phone.has(&new)) && !phone.held());

    // The whole ROM installed over one left half.
    let (_, phone) = failing(u64::MAX);
    forget(&phone).unwrap();
    assert!(!phone.held() && !cut_off(&phone).unwrap() && previous(&phone).unwrap().is_none());
}

#[test]
fn a_copy_of_the_metadata_that_another_rom_left_never_comes_to_count() {
    let (old, new) = builds();
    let update = update(&old, &new);
    let own = Fake::new(&old).metadata();
    // The second copy of the first slot, behind the geometry and the first
    // copies of both.
    let (first, second) = (12288, 12288 + 2 * 16384);
    for writes in 0..200 {
        let phone = Fake::new(&old);
        // Other partitions, in what is free as the first copy has it.
        let mut others = own.clone();
        others.resize("odm", 60 * 4096).unwrap();
        let bytes = skyward_lp::to_bytes(&others).unwrap();
        skyward_lp::Store::write_at(&phone.super_device, &bytes, second).unwrap();
        phone.cut_after(writes);
        if put(&phone, &update).is_ok() {
            assert!(writes > 20);
            return;
        }
        let phone = phone.restarted(&mut Random(writes + 1));
        if writes > 6 && !phone.held() {
            phone.super_device.decay(first + 100);
            assert!(phone.has(&old) || phone.has(&new), "cut off after {writes} writes, then the first copy was lost");
        }
    }
    panic!("the update never ended");
}
