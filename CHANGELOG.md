# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## 0.2.0-pre.1

- **Breaking:** `CapabilityTable::highest_len` is now `CapabilityTable::peak_occupied_slots`.
  A peak has no standard-library name, so the new name says what it counts: occupied slots.
  The old name said "length" for a count that is not a length.
  To migrate, rename each call; the value it returns is the same.
- `contains_key`, `clear`, `keys` and `values`, as slotmap and std name them. `clear` empties each
  slot as `remove` does, so the table refuses every key handed out before as stale.
- A fifteenth Kani harness proves that `clear` refuses every old key, and carries a falsification
  patch.
- `Iter`, `Keys` and `Values` implement `Clone` and `Debug`, with the bounds std's map iterators
  carry: `Clone` asks nothing of the object type, and `Debug` prints the entries a walk has left,
  as a list.
- The fuzz target drives `clear` and `contains_key` and checks them against its model.
- The README gives the size of a full table with 8-byte objects for both alignments of `u64`: 6,216
  bytes where it is eight and 5,192 where it is four, as on 32-bit x86 Linux. The size test checks
  both.

## 0.1.0

- First version. `CapabilityTable<O, N>` holds up to `N` capabilities (at most `MAXIMUM_SLOTS`,
  256) in a capacity fixed at creation. It is `no_std`, allocates nothing, has no dependency and
  forbids `unsafe` code. Each `Capability<O>` is an object of the owner's type and the `Rights`
  held over it, a set of six rights. A holder names a capability by its `Key`, so it cannot forge
  one, and `delegate` and `derive` copy a capability only with rights no wider than its source's.
- A `Key` holds its slot's index in the low 16 bits and a generation counter in the high 48 bits.
  Each removal advances the counter, so the table answers `Error::StaleKey` to a key kept past its
  capability's removal, even after the slot holds something new.
- `get` and `iter` lend each capability by reference, so the object type need not be `Copy`. Only
  `delegate` and `derive`, which copy an object into a new capability, ask `Clone`. No call
  changes a capability in place.
- Fourteen Kani harnesses prove the crate's claims, and each carries a falsification patch that
  makes it fail.

## BUGS

- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
