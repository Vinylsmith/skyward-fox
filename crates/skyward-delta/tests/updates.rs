//! What an update does when nothing goes wrong, and what it refuses to do.

mod common;

use common::{block, checked, plain, read, rom, Fake, Random};
use skyward_delta::apply::{check, finish, fitting, install, previous, undo, Ended};
use skyward_delta::format::{Delta, Head, Run};
use skyward_delta::make::make;
use skyward_delta::plan::{Aside, Plan, Refused};
use skyward_delta::rom::Rom;
use skyward_delta::sign::Trust;
use skyward_delta::BLOCK;
use skyward_lp::{Partition, ATTR_READONLY};
use std::io::Cursor;

fn update(old: &Rom, new: &Rom) -> (Head, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("update");
    let (head, _) = make(old, new, &path, 3).unwrap();
    (head, std::fs::read(path).unwrap())
}

fn put(phone: &Fake, update: &[u8]) -> anyhow::Result<skyward_delta::apply::Report> {
    install(phone, &mut Delta::all(|| Ok(Cursor::new(update)), Trust::Anyone)?, &|_, _| {})
}

fn refused(error: anyhow::Error) -> Refused {
    error.downcast().unwrap_or_else(|e| panic!("{e:#} is not a refusal"))
}

/// Where in super the block told by `id` lies.
fn place(phone: &Fake, id: u64) -> usize {
    let wanted = block(id);
    phone.super_device.bytes().chunks(BLOCK as usize).position(|b| b == wanted).unwrap() * BLOCK as usize
}

fn small(version: &str, ids: &[u64], super_blocks: u64) -> Rom {
    rom(version, vec![checked("system", ids, version.as_bytes(), 4)], vec![plain("boot", &[900])], super_blocks)
}

#[test]
fn only_what_changed_is_brought_and_the_check_is_made_on_the_phone() {
    let old = small("1", &(1..=200).collect::<Vec<_>>(), 700);
    let ids: Vec<u64> = (1..=90).chain([1000, 1001]).chain(91..=200).collect();
    let new = small("2", &ids, 700);
    let (head, update) = update(&old, &new);
    let runs = &head.new[0].runs;
    assert_eq!(runs[..3], [Run::Old(0, 0, 90), Run::New(2), Run::Old(0, 90, 110)]);
    assert!(matches!(runs[3], Run::Made(_)));
    // What is described of the check, the gap that is written as zeros and
    // the footer.
    assert_eq!(head.payload(), 2 + 1 + 4 + 1);
    assert!(head.raw.is_empty(), "the kernel did not change, and whichever the phone has stays");

    let phone = Fake::new(&old);
    phone.cut_after(u64::MAX);
    check(&phone, &[&head]).unwrap();
    assert_eq!(phone.writes(), 0, "a look changes nothing");
    let report = put(&phone, &update).unwrap();
    assert!(phone.has(&new));
    assert_eq!((report.stayed, report.brought, report.copied), (200, 8, 0));
    assert_eq!(refused(put(&phone, &update).unwrap_err()), Refused::Installed);
    assert_eq!(previous(&phone).unwrap(), Some("1".into()));
    for (version, rom) in [("1", &old), ("2", &new), ("1", &old)] {
        assert_eq!(undo(&phone, &|_, _| {}).unwrap(), version);
        assert!(phone.has(rom) && !phone.held());
    }
    put(&phone, &update).unwrap();
    assert!(phone.has(&new));
}

#[test]
fn nothing_is_written_for_an_update_that_does_not_fit_the_phone() {
    let ids: Vec<u64> = (1..=100).collect();
    let (old, new) = (small("1", &ids, 300), small("2", &(50..170).collect::<Vec<_>>(), 300));
    let (_, update) = update(&old, &new);
    let untouched = |phone: &Fake, update: &[u8]| {
        phone.cut_after(u64::MAX);
        let before = phone.super_device.bytes();
        let error = put(phone, update).unwrap_err();
        assert!(phone.writes() == 0 && phone.super_device.bytes() == before && !phone.held(), "{error:#}");
        error
    };

    // Another build, of the same size; the same with a partition laid over
    // it; one with less room.
    let mut others = ids.clone();
    others[50] = 5000;
    let other = Fake::new(&small("1b", &others, 300));
    assert!(matches!(refused(untouched(&other, &update)), Refused::OtherRom(_)));
    let phone = Fake::new(&old);
    let mut md = phone.metadata();
    md.partitions.push(Partition { name: "scratch".into(), attributes: ATTR_READONLY, group: 0, extents: Vec::new() });
    md.resize("scratch", 8 * BLOCK).unwrap();
    skyward_lp::write_to(&phone.super_device, &md, &[0, 1]).unwrap();
    assert!(matches!(refused(untouched(&phone, &update)), Refused::OtherRom(_)));
    let tight = Fake::new(&small("1", &ids, 180));
    assert!(matches!(refused(untouched(&tight, &update)), Refused::NoRoom { .. }));

    // A file that is damaged anywhere, or ends early.
    let phone = Fake::new(&old);
    for at in (0..update.len()).step_by(update.len() / 97) {
        let mut damaged = update.clone();
        damaged[at] ^= 0x10;
        untouched(&phone, &damaged);
        untouched(&phone, &update[..at]);
    }
    put(&phone, &update).unwrap();
    assert!(phone.has(&new));
}

#[test]
fn a_block_of_the_old_rom_that_went_bad_is_found_before_the_switch() {
    let (old, new) = (small("1", &(1..=600).collect::<Vec<_>>(), 1500), small("2", &(3..=605).collect::<Vec<_>>(), 1500));
    let (_, update) = update(&old, &new);
    let phone = Fake::new(&old);
    // A block no sample looks at.
    let at = place(&phone, 301);
    let samples: Vec<u64> = skyward_delta::format::sampled(old.partitions[0].blocks, &old.partitions[0].holes).collect();
    assert!(!samples.contains(&300));
    phone.super_device.decay(at + 9);
    let before = phone.metadata();
    assert!(put(&phone, &update).unwrap_err().to_string().contains("did not come out as it should"));
    assert!(phone.metadata() == before && !phone.held() && !phone.has_note());
    phone.super_device.decay(at + 9);
    put(&phone, &update).unwrap();
    assert!(phone.has(&new));

    // Nor is an old ROM gone back to that is no longer whole.
    let at = place(&phone, 1);
    phone.super_device.decay(at);
    assert!(undo(&phone, &|_, _| {}).unwrap_err().to_string().contains("no longer whole"));
    assert!(phone.has(&new) && !phone.held());
}

#[test]
fn a_rom_installed_since_stays_whatever_the_note_says() {
    let ids: Vec<u64> = (1..=100).collect();
    let (old, new) = (small("1", &ids, 400), small("2", &(50..170).collect::<Vec<_>>(), 400));
    let (_, update) = update(&old, &new);
    let phone = Fake::new(&old);
    put(&phone, &update).unwrap();
    let other = small("9", &(2000..2080).collect::<Vec<_>>(), 400);
    skyward_delta::make::install_whole(&other, &phone.super_device).unwrap();
    assert_eq!(previous(&phone).unwrap(), None);
    assert!(undo(&phone, &|_, _| {}).is_err());
    assert_eq!(finish(&phone, &|_, _| {}).unwrap(), Ended::Nothing);
    assert!(phone.has(&other));

    // The same where the switch had been cut off, right after the note, and
    // the other ROM lies where the old one did.
    let twin = small("9", &(2000..2100).collect::<Vec<_>>(), 400);
    let mut superseded = 0;
    for writes in 0..200 {
        let phone = Fake::new(&old);
        phone.cut_after(writes);
        if put(&phone, &update).is_ok() {
            break;
        }
        let phone = phone.restarted(&mut Random(writes + 1));
        skyward_delta::make::install_whole(&twin, &phone.super_device).unwrap();
        superseded += u32::from(finish(&phone, &|_, _| {}).unwrap() == Ended::Superseded);
        assert!(phone.has(&twin) && !phone.held());
    }
    assert!(superseded > 0);
}

#[test]
fn a_damaged_note_does_not_stand_in_the_way_of_an_update() {
    use skyward_delta::phone::Phone;
    let (old, new) = (small("1", &(1..=100).collect::<Vec<_>>(), 400), small("2", &(50..170).collect::<Vec<_>>(), 400));
    let (_, update) = update(&old, &new);
    let phone = Fake::new(&old);
    phone.set_note(Some(b"nothing of the kind")).unwrap();
    assert!(finish(&phone, &|_, _| {}).is_err() && undo(&phone, &|_, _| {}).is_err());
    put(&phone, &update).unwrap();
    assert!(phone.has(&new));
}

/// Every plan keeps the installed ROM's blocks and every other's apart.
fn sound(phone: &Fake, head: &Head) {
    let md = phone.metadata();
    let plan = Plan::new(&md, head, &Aside::default()).unwrap();
    let mut owner = vec![0u8; (md.block_devices[0].size / BLOCK) as usize];
    let spans = |md: &skyward_lp::Metadata| -> Vec<_> { md.partitions.iter().flat_map(|p| skyward_delta::view::spans(p).unwrap()).collect() };
    for span in spans(&plan.before) {
        owner[span.0 as usize..span.end() as usize].fill(1);
    }
    let written = plan.brought.iter().chain(plan.copies.iter().map(|(_, to)| to)).chain(plan.images.iter().flat_map(|i| &i.kept));
    for span in written {
        for owner in &mut owner[span.0 as usize..span.end() as usize] {
            assert_eq!(std::mem::replace(owner, 2), 0, "a block is written twice, or is the old ROM's");
        }
    }
    let mut seen = vec![false; owner.len()];
    for span in spans(&plan.after) {
        for seen in &mut seen[span.0 as usize..span.end() as usize] {
            assert!(!std::mem::replace(seen, true), "a block is in the new ROM twice");
        }
    }
}

#[test]
fn update_after_update_goes_on_however_the_blocks_are_scattered() {
    let mut random = Random(42);
    let blocks = 4200;
    let mut next = 10_000;
    let mut ids: Vec<u64> = (1..=2400).collect();
    let mut old = small("0", &ids, blocks);
    let phone = Fake::new(&old);
    let mut most = 0;
    for version in 1..=25 {
        // Moves, repeats, changes and cuts, all over it.
        for _ in 0..60 {
            let (at, count) = (random.below(ids.len() as u64 - 40) as usize, 1 + random.below(12) as usize);
            match random.below(4) {
                0 => {
                    let moved: Vec<u64> = ids.drain(at..at + count).collect();
                    let to = random.below(ids.len() as u64) as usize;
                    ids.splice(to..to, moved);
                }
                1 => ids.copy_within(at..at + 2, at / 2),
                2 => ids[at..at + count].iter_mut().for_each(|id| {
                    next += 1;
                    *id = next;
                }),
                _ => {
                    ids.drain(at..at + count);
                    ids.extend((0..count).map(|_| random.below(2) * 5));
                }
            }
        }
        let new = small(&version.to_string(), &ids, blocks);
        let (head, update) = update(&old, &new);
        sound(&phone, &head);
        let report = put(&phone, &update).unwrap_or_else(|e| panic!("update {version}: {e:#}"));
        assert!(phone.has(&new), "update {version}");
        most = most.max(report.extents);
        old = new;
    }
    // A copy of the metadata here holds some 670 extents, and the ROM alone
    // would have come to lie in more.
    assert!(most > 300, "{most} extents were never many");
    let md = phone.metadata();
    assert_eq!(md, skyward_lp::read_from(&phone.super_device, 1).unwrap());
    assert!(md.damaged.is_empty());
}

#[test]
fn a_changed_kernel_is_put_in_place_and_the_phones_own_comes_back() {
    let ids: Vec<u64> = (1..=100).collect();
    let make_rom = |version: &str, boot: &[u64]| rom(version, vec![plain("system", &ids)], vec![plain("boot", boot)], 400);
    let (old, new) = (make_rom("1", &[900, 901]), make_rom("2", &[900, 902]));
    let (head, update) = update(&old, &new);
    assert_eq!(head.raw.len(), 1);
    // A kernel of the owner's own, which no ROM has.
    let own = make_rom("1", &[950, 951]);
    let phone = Fake::new(&own);
    put(&phone, &update).unwrap();
    assert!(phone.has(&new));
    undo(&phone, &|_, _| {}).unwrap();
    assert!(phone.has(&own) && !phone.has(&old));
    assert_ne!(read(&own.raw[0]), read(&old.raw[0]));
}

/// Five builds, each a little other than the one before, some with another
/// kernel, and the updates from each to the next.
fn builds(super_blocks: u64) -> (Vec<Rom>, Vec<(Head, Vec<u8>)>) {
    let boots: [&[u64]; 5] = [&[900, 901], &[900, 902], &[900, 902], &[900, 903, 904], &[900, 903, 904]];
    let mut random = Random(9);
    let mut ids: Vec<u64> = (1..=300).collect();
    let mut roms = Vec::new();
    for (version, boot) in boots.iter().enumerate() {
        let vendor: Vec<u64> = (400..440 + version as u64).collect();
        let salt = [version as u8; 4];
        let system = vec![checked("system", &ids, &salt, 4), checked("vendor", &vendor, &salt, 0)];
        roms.push(rom(&version.to_string(), system, vec![plain("dtbo", &[800]), plain("boot", boot)], super_blocks));
        for i in 0..12 {
            let at = random.below(ids.len() as u64 - 5) as usize;
            ids[at..at + 3].fill(5000 + version as u64 * 100 + i);
            ids.swap(at + 4, i as usize);
        }
    }
    let updates = roms.windows(2).map(|pair| update(&pair[0], &pair[1])).collect();
    (roms, updates)
}

fn joined(updates: &[(Head, Vec<u8>)]) -> Vec<u8> {
    updates.iter().flat_map(|u| u.1.clone()).collect()
}

/// A phone with `rom` whose boot partition has room for any kernel here.
fn roomy(rom: &Rom) -> Fake {
    let mut phone = Fake::new(rom);
    phone.widen("boot", 8);
    phone
}

#[test]
fn updates_one_after_the_other_go_in_as_one_and_come_out_as_one() {
    let (roms, updates) = builds(1400);
    let heads: Vec<&Head> = updates.iter().map(|u| &u.0).collect();
    for first in 0..4 {
        for last in first + 1..=4 {
            let phone = roomy(&roms[first]);
            phone.cut_after(u64::MAX);
            let told = check(&phone, &heads[first..last]).unwrap();
            assert_eq!(phone.writes(), 0);
            let report = put(&phone, &joined(&updates[first..last])).unwrap();
            assert_eq!(report, told, "it does what it says it would");
            assert!(phone.has(&roms[last]) && !phone.held(), "{first} to {last}");
            assert_eq!(undo(&phone, &|_, _| {}).unwrap(), first.to_string(), "back to the one the phone last ran");
            assert!(phone.has(&roms[first]));
            assert_eq!(undo(&phone, &|_, _| {}).unwrap(), last.to_string());
            assert!(phone.has(&roms[last]));
        }
        // Sent again from the first on, what is in already is passed over.
        let phone = roomy(&roms[first]);
        put(&phone, &joined(&updates)).unwrap();
        assert!(phone.has(&roms[4]));
        assert_eq!(previous(&phone).unwrap(), Some(first.to_string()));
        assert_eq!(refused(put(&phone, &joined(&updates)).unwrap_err()), Refused::Installed);
    }
}

#[test]
fn updates_that_do_not_follow_one_another_or_are_damaged_change_nothing() {
    let (roms, updates) = builds(1400);
    let refuses = |update: &[u8]| {
        let phone = roomy(&roms[0]);
        phone.cut_after(u64::MAX);
        let why = put(&phone, update).unwrap_err();
        assert!(phone.writes() == 0 && phone.has(&roms[0]), "{why:#}");
        format!("{why:#}")
    };
    let gap = joined(&[updates[0].clone(), updates[2].clone()]);
    assert!(refuses(&gap).contains("does not start from what the one before it makes"));
    let turned = joined(&[updates[1].clone(), updates[0].clone()]);
    assert!(refuses(&turned).contains("does not start from"));
    let mut damaged = joined(&updates);
    *damaged.last_mut().unwrap() ^= 1;
    assert!(refuses(&damaged).contains("the update to 4 is damaged"));
    assert!(matches!(refused(put(&roomy(&roms[0]), &joined(&updates[1..])).unwrap_err()), Refused::OtherRom(_)));
}

#[test]
fn where_there_is_no_room_for_all_as_many_go_in_as_fit() {
    let mut seen = Vec::new();
    for super_blocks in (420..900).step_by(12) {
        let (roms, updates) = builds(super_blocks);
        let phone = roomy(&roms[0]);
        let heads: Vec<&Head> = updates.iter().map(|u| &u.0).collect();
        match fitting(&phone, &heads) {
            Ok(count) => {
                put(&phone, &joined(&updates[..count])).unwrap();
                assert!(phone.has(&roms[count]));
                seen.push(count);
            }
            Err(e) => {
                assert!(matches!(refused(e), Refused::NoRoom { needed, free } if needed > free));
                seen.push(0);
            }
        }
    }
    assert!(seen.is_sorted(), "more room never takes fewer: {seen:?}");
    assert!([0, 1, 4].iter().all(|count| seen.contains(count)) && (seen.contains(&2) || seen.contains(&3)), "{seen:?}");
}

#[test]
fn what_is_said_of_updates_that_do_not_go_in_is_what_is_wrong_with_all_of_them() {
    let mut full = 0;
    for super_blocks in (400..600).step_by(10) {
        let (roms, updates) = builds(super_blocks);
        let heads: Vec<&Head> = updates.iter().map(|u| &u.0).collect();
        // With all but the last in, it is not that they are installed.
        match fitting(&roomy(&roms[3]), &heads) {
            Ok(count) => assert_eq!(count, 4),
            Err(e) => {
                assert!(matches!(refused(e), Refused::NoRoom { .. }));
                full += 1;
            }
        }
    }
    assert!(full > 0);
    let (roms, updates) = builds(1400);
    let heads: Vec<&Head> = updates.iter().map(|u| &u.0).collect();
    assert_eq!(refused(fitting(&roomy(&roms[4]), &heads).unwrap_err()), Refused::Installed);
    // One is missing: those before it do not go in either.
    let gap = [heads[0], heads[1], heads[3]];
    assert!(fitting(&roomy(&roms[0]), &gap).unwrap_err().to_string().contains("does not start from"));
}
