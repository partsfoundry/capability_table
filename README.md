# capability_table

[![crates.io](https://img.shields.io/crates/v/capability_table.svg)](https://crates.io/crates/capability_table)
[![docs.rs](https://img.shields.io/docsrs/capability_table)](https://docs.rs/capability_table)
[![check](https://github.com/partsfoundry/capability_table/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/partsfoundry/capability_table/actions/workflows/ci.yml?query=branch%3Amain)
[![proofs](https://github.com/partsfoundry/capability_table/actions/workflows/proofs.yml/badge.svg?branch=main)](https://github.com/partsfoundry/capability_table/actions/workflows/proofs.yml?query=branch%3Amain)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/partsfoundry/capability_table#license)
[![minimum Rust version](https://img.shields.io/badge/rust-1.85%2B-blue.svg)](https://github.com/partsfoundry/capability_table/blob/main/Cargo.toml)

A capability table: a table of handles that can point at anything, where each entry carries the
rights its holder has over the object. The table lives where its holder cannot write, and the
holder sees only a key, so no holder can forge a capability. A holder can only pass one on, and a
capability passed on never carries more than its source held. The crate is `no_std`, allocates
nothing, has no dependency and contains no `unsafe` code. The owner supplies the object type and
the size, which is part of the type. The object type is any type: `get` and `iter` lend a
capability by reference, and only `delegate` and `derive`, which copy an object into a new
capability, ask `Clone`.

## What it does

- `Rights` is a set of six rights (`READ`, `WRITE`, `GRANT`, `ENUMERATE`, `BIND`, `REVOKE`) with
  `union`, `intersection`, `allows` and `is_subset`. `union` widens, for an owner building the
  rights it hands out; a capability passed on goes through `delegate` or `derive`, which only
  narrow. `from_bits_truncate` takes any 32-bit word, such as one from an untrusted caller, and
  keeps only the defined bits. `Debug` prints the names of the rights held, as
  `Rights(READ | GRANT)`, and `{:x}` and `{:b}` print `bits()`.
- `Capability<O>` is an object and its rights. `delegate` copies it with narrower rights, and only
  when it holds `GRANT`. `mint_child` gives a new object the parent's rights exactly.
- `Key` names one slot at one generation: the slot's index in the low 16 bits, and in the high 48
  bits a counter that every removal from the slot advances. The table answers `StaleKey` to a
  key kept past its capability's removal, even after the slot holds something new. `Key::from_bits` and
  `Key::bits` carry a key across a boundary as a 64-bit word.
- `CapabilityTable<O, N>` has storage for `N` capabilities (at most `MAXIMUM_SLOTS`, 256) and a
  capacity chosen at creation: `new` takes all `N`, and `with_capacity` takes fewer. The capacity
  never changes, and no slot at or above it is ever filled. The free slots are a set of four 64-bit
  words, so finding one reads at most four words, and a lookup by key costs one bounds check and one
  compare. `insert` takes the lowest free slot, `insert_at_or_above` the lowest at or above a floor,
  and `insert_at` a named empty slot; none overwrites a live capability. Each hands back the key of
  the slot it filled. `get` lends a key's capability by reference, `contains_key` answers whether a
  key reaches a capability now, and no call changes one in place. `derive` returns a copy of a key's
  capability with narrowed rights, for the caller to file in this table or another. `remove` empties
  a key's slot and hands back what it held, and `remove_matching` empties every slot whose object
  matches and answers how many. `clear` empties every slot, and the table refuses every key handed
  out before as stale. `iter`, or a `for` loop over `&table`, walks the occupied slots in order with
  their keys and a reference to each capability. `keys` and `values` walk the same slots for one
  half each. `Debug` prints the table as a map from key to capability. Each walk can be cloned to
  walk on twice from one place, and `Debug` prints what a walk has left. `len` and `capacity` count
  the slots in use and the slots in all.
- `peak_occupied_slots` answers the most slots a table has ever had occupied, and it never falls. Each
  table answers for itself; a program that wants one number for all its tables keeps its own.
- A key that does not reach a capability gets `NoSuchSlot` when its index is past the capacity,
  `StaleKey` when its generation is not the slot's, and `NoSuchSlot` when the slot is empty,
  checked in that order. A stale key to a slot that is now empty therefore gets `StaleKey`.
- The text that `Display` and `Debug` print is for people to read, and it may change in any
  release. Compare values, not text.

## EXAMPLES

A table holds what one holder may name. The owner files a capability, passes a narrower copy into
a second holder's table, and takes the first one back.

```rust
use capability_table::{Capability, CapabilityTable, Error, Rights};

let mut lender: CapabilityTable<u32, 16> = CapabilityTable::new();
let mut borrower: CapabilityTable<u32, 16> = CapabilityTable::new();

// The lender may read and write object 7, and pass it on.
let held = Rights::READ.union(Rights::WRITE).union(Rights::GRANT);
let key = lender.insert(Capability::new(7, held))?;

// The borrower gets a read-only copy, filed in its own table.
let copy = lender.derive(key, Rights::READ)?;
let borrowed = borrower.insert(copy)?;
assert_eq!(borrower.get(borrowed)?.rights(), Rights::READ);

// Asking for more than the lender holds is refused, not clamped.
assert_eq!(lender.derive(key, Rights::ALL), Err(Error::CannotWiden));

// The lender's own capability leaves its table; the old key now names nothing.
lender.remove(key)?;
assert_eq!(lender.get(key), Err(Error::StaleKey));
# Ok::<(), Error>(())
```

Rights narrow by intersection, so a capability passed on never carries more than its holder had.

```rust
use capability_table::Rights;

let held = Rights::READ.union(Rights::WRITE);
assert!(held.allows(Rights::READ));
assert!(!held.allows(Rights::GRANT));

// Handing it on with a mask can only ever narrow it.
let passed_on = held.intersection(Rights::READ.union(Rights::GRANT));
assert_eq!(passed_on, Rights::READ);
assert!(passed_on.is_subset(held));
```

Intersection never widens. `union` does, which is why delegation goes through `delegate` and
`derive`, and never through `union`:

```rust
use capability_table::Rights;

let read_only = Rights::READ;
// The best you can do with ALL on the other side is get back what you already had.
assert_eq!(read_only.intersection(Rights::ALL), read_only);
assert!(!read_only.intersection(Rights::ALL).allows(Rights::WRITE));
```

## What is proven

Fifteen [Kani](https://github.com/model-checking/kani) harnesses, in `mod verification` at the end of
`src/lib.rs`. The rights proofs hold for every one of the 2^31 words a `Rights` can hold (its top
bit is a marker, not a right). Each table proof states its bound as an assumption. It covers every size up to
67 slots and every state of two windows of three slots (each window slot empty, filled or retired, at any
generation), with every other slot empty at generation zero. One window
is the first three slots; the other is where the first free-slot word ends and the second begins
(62, 63 and 64). That
includes every state of every table of up to three slots, and every slot index.

- `subset_is_reflexive`: every set of rights is a subset of itself.
- `subset_is_transitive`: if B is within A and C within B, C is within A, so a chain of
  delegations can only narrow.
- `from_bits_truncate_cannot_forge_a_right`: for every 32-bit word, `from_bits_truncate` holds only defined rights.
- `subset_matches_allows`: `a.is_subset(b)` is exactly `b.allows(a)`.
- `the_count_is_the_slots`: `len` equals the number of occupied slots after every mutator.
- `the_free_mask_is_the_empty_slots`: the free-slot words are exactly the set of empty slots, hold
  no bit at or above the size, and no slot at or above the size is ever filled, after every
  mutator.
- `the_peak_occupied_slots_never_falls_and_a_floor_insert_stays_above_its_floor`: after any operation
  `peak_occupied_slots` is the larger of what it was and `len`, so it never falls, and
  `insert_at_or_above` never lands below its floor.
- `a_removed_capability_stays_removed`: once `remove` succeeds, the slot is empty, and `get` and a
  second `remove` both refuse its key.
- `a_removed_key_is_refused`: once `remove` succeeds, `get`, `remove` and `derive` answer
  `StaleKey` to that key.
- `a_stale_key_never_reaches_the_new_occupant`: after a removal and a refill by any of the three
  inserts, the old key is still `StaleKey`, and a refill of the same slot hands back a new key that
  reaches the new capability.
- `remove_touches_only_its_slot`: removing through a key leaves every other slot as it was, its
  generation included.
- `clear_empties_every_slot_and_refuses_every_old_key`: `clear` leaves the table empty with its
  free set, count, mark, size and retired slots intact, and every key that reached a capability
  before is refused as stale, even once its slot is filled again.
- `derive_never_widens_rights`: a successful `derive` returns exactly the rights asked for, and they
  are within the source's.
- `delegation_needs_grant_and_never_widens`: `delegate` succeeds exactly when the source holds
  `GRANT` and the request is within the source, and the copy holds exactly the request.
- `split_never_widens_rights`: `mint_child` gives the child exactly the parent's rights.

Each harness has a patch in `falsifications/` that breaks the property it proves, and the proof
fails on the patched code. Two things lie outside the proofs: tables past 67 slots and slots occupied outside the two windows, such as a full first word that
sends a plain `insert` into the second; the unit tests cover both up to `MAXIMUM_SLOTS`.

## Building and testing

```sh
cargo build
cargo test
rustup target add x86_64-unknown-none aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf
cargo build --lib --target x86_64-unknown-none   # also aarch64-unknown-none-softfloat, riscv64imac-unknown-none-elf
```

Run `rustup target add` once, before the first bare-metal build. Without it, that build stops with
`can't find crate for core`. The tests run on the host in a fraction of a second.

### Running the proofs

The proofs need Kani, which `rustup` does not install. `cargo kani --version` tells whether it is
already present and which version. To install it, once and with network access, run
`cargo install --locked kani-verifier --version 0.68.0`, then `cargo kani setup`, which downloads a
model checker. CI uses version 0.68.0, and another version may verify differently.

Then `cargo kani`, from the crate's directory, runs all fifteen harnesses one after another. The
totals below come from the fourteen harnesses that existed before
`clear_empties_every_slot_and_refuses_every_old_key`, which adds about four and a half to five
minutes on a development machine (no runner figure yet). The suite takes about ten minutes on a
GitHub-hosted runner. A development machine running another Kani job took twenty-two and
twenty-nine minutes in two runs, with a peak of up to 3.75 gigabytes of memory. Plan for twenty to
thirty minutes and 4 gigabytes. Two of the fourteen take most of that time. `the_count_is_the_slots`
takes about four and a half minutes on the runner (eleven on the busy machine).
`the_free_mask_is_the_empty_slots` takes about two (eight). Of the other twelve, seven finish in
under ten seconds and five take one to three minutes on the busy machine. CI runs plain
`cargo kani`, with no extra flags. To run one harness, give its full path and `--exact`:

```sh
cargo kani --harness verification::derive_never_widens_rights --exact
```

A passing run prints several lines that look alarming. Expect all of them:

- `warning: use of an unstable feature`, about `#![feature(register_tool)]`, which Kani sets.
- `warning: Found the following unsupported constructs`, followed by "Verification will fail if
  one or more of these constructs is reachable". A run that ends in `VERIFICATION:- SUCCESSFUL`
  never reached them.
- Over a thousand `aborting path on assume(false)` lines. They mark paths that a harness's assumptions
  rule out.
- Hundreds of checks described as `unreachable code`, some of them as `internal error: entered
  unreachable code`. Kani reports each one as passing: it marks code that cannot run, and none
  is a failure.
- Source paths under `/home/runner/.rustup` (some printed as `../runner/.rustup`), a directory that
  does not exist on your machine. They
  come from the toolchain Kani ships.

Trust the last line of the run: `Complete - 15 successfully verified harnesses, 0 failures, 15 total.`

### Running one falsification patch

```sh
patch -p1 --no-backup-if-mismatch < falsifications/verification.derive_never_widens_rights.patch
cargo kani --harness verification::derive_never_widens_rights --exact   # ends VERIFICATION:- FAILED
git checkout -- src
```

`ls falsifications` lists the patches. Run one on a clean `src/`. `patch` may print `Hunk #1 succeeded at 189 (offset 5 lines)`; that is normal. The harness name is the part of the patch's file name after `verification.`. The run ends with
`Complete - 0 successfully verified harnesses, 1 failures, 1 total.` The failed check does not name
the assertion. Kani reports this one inside `core::panicking`, and its description is a
placeholder that says Kani cannot print a message formatted at run time. The opening paragraph
of the patch names the harness it falsifies and the defect it plants. `git checkout -- src`
reverts the patch.

## Using it

Add the crate to a project:

```sh
cargo add capability_table
```

or name it in `Cargo.toml`:

```toml
[dependencies]
capability_table = "0.2"
```

## BUGS

- No table holds more than `MAXIMUM_SLOTS` (256) slots. A table type with a larger `N` does not
  compile, whether you make it with `new` or `with_capacity`, and the error names `with_capacity`. The bound may grow and never shrinks. Every table carries all four free-slot
  words, 32 bytes, whatever its size.
- The storage is `N` slots whatever the size, so a table created smaller than `N` still occupies all
  `N`. Each slot also carries an 8-byte generation counter, so a table of 256 slots of 8-byte
  objects takes 6,216 bytes where `u64` aligns to eight bytes, as on every 64-bit target and most
  32-bit ones. It takes 5,192 where `u64` aligns to four, as on 32-bit x86 Linux.
- The table retires a slot whose counter has passed its last value, 2^48 - 1: no door fills it again,
  and `capacity` still counts it. A slot reused once every microsecond retires after about nine
  years. The counter width and this rule are provisional. No public call sets a slot's counter, so
  a program cannot reach retirement from outside; the crate's own tests and proofs check it.
- `REVOKE` is a right like the others; this crate does not say which objects consult it.
- The crate keeps no derivation tree. A derived copy is a plain value that usually goes into another
  table, so revocation is by sweeping a table for an object with `remove_matching`, the model that
  FreeBSD Capsicum, Zircon and KeyKOS use. A program that needs seL4-style revocation of one
  capability's descendants across tables must track derivations itself; a companion type for that
  may come later on request.

## How it differs from slotmap, generational-arena and slab

Read on 2026-12-15, against the versions named here.

`slotmap` 1.1.1 is the handle table most programs reach for. It stores entries in a growable `Vec`
and hands back a key on insert that carries a version. Its variants are `SlotMap`, `HopSlotMap` and
`DenseSlotMap` for different iteration costs, plus `SecondaryMap` for extra data keyed by the same
key. It offers optional serialization, custom key types and a 64-bit key with a 32-bit version.
The version can wrap after 2^31 removals from one slot, which its documentation calls safe but able
to name a later entry. It needs `alloc`, and its `std` feature is on by default. It carries no
rights: a key names an entry, and whoever holds the table can read, change or remove any entry
through its key. For a program that can allocate, needs to grow, wants dense or hop iteration, or
wants serialization, it is the better choice.

`generational-arena` 0.2.9 is the smaller arena. `Arena::insert` grows it, an `Index` is an index
and a 64-bit generation, and `remove`, `get_mut`, `retain` and `get2_mut` cover the usual work. It
needs `alloc` too, and it carries no rights.

`slab` 0.4.12 is the oldest and simplest of the three. `insert` hands back a `usize`, and a removed
key goes back into the free list, so the next insert may return it. It has no generation and no
stale-key answer, and it needs `alloc`.

This crate holds the capacity in the type, as `CapabilityTable<O, N>`, with `N` at most 256 and a
smaller capacity chosen at creation. It allocates nothing and has no `unsafe`. Each entry is an
object and a set of six rights, and `derive` and `delegate` copy an entry only with a subset of its
rights and only when it holds `GRANT`, so a capability passed on cannot widen. A key is a 16-bit
slot index and a 48-bit generation that every removal advances, and a slot retires at its last
value, where `slotmap` wraps its 32-bit version. None of the three crates above has rights,
delegation or a fixed size in the type, so none competes for that use.

Where one of them is the better choice: if you do not need rights, `slotmap` grows, iterates
densely and serializes, and this crate does none of those. If a reused `usize` is enough and you can
allocate, `slab` has less machinery. This crate also keeps no derivation tree, so revoking a derived
copy across tables is a sweep with `remove_matching`, not a cascade from the parent. The versions
are the ones read, on the dates in
[docs/compared-crates.toml](https://github.com/partsfoundry/capability_table/blob/main/docs/compared-crates.toml).

## Minimum Rust version

1.85. To check it, install that toolchain and its bare-metal target, then test and build with it:

```sh
rustup toolchain install 1.85 --profile minimal --target x86_64-unknown-none
cargo +1.85 test
cargo +1.85 build --lib --target x86_64-unknown-none
```

## License

Licensed under either of the MIT license ([LICENSE-MIT](LICENSE-MIT)) or the Apache License,
Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), at your option.
