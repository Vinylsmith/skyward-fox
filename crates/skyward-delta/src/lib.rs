//! A ROM update that holds only what changed: what makes one out of two
//! ROMs, and what turns the one ROM into the other on the phone.
//!
//! The partitions of a ROM lie in super, whose metadata says which parts of
//! it make up each. Two builds of a ROM share nearly all their blocks and
//! hold them in other places, so an update writes the blocks the installed
//! ROM lacks into the free room of super, and then the metadata: the new
//! ROM's partitions are made of the blocks that were there and the ones
//! that came. Until the metadata is written nothing the installed ROM is
//! made of has changed, and it is written only once the new ROM, read back
//! through it, is the one the update was made for, bit for bit.
//!
//! - [`format`] is the file an update comes in.
//! - [`make`] makes one from two ROMs, which [`rom`] reads.
//! - [`sign`] says who vouches for one.
//! - [`plan`] says where in super everything goes, before anything does.
//! - [`apply`] does it, and undoes it.
//! - [`verity`] works out what a partition's own check of itself takes,
//!   which changes whole with every build and so is not in the update.

pub mod apply;
pub mod format;
pub mod make;
pub mod phone;
pub mod plan;
pub mod rom;
pub mod sign;
pub mod verity;
pub mod view;

/// What everything here is counted in: the block of the ROM's filesystems,
/// of its check of itself and of the phone's storage.
pub const BLOCK: u64 = 4096;

/// How many threads work that splits is split over.
fn threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get()).min(8)
}
