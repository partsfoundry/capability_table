# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## Unreleased

## 0.1.0-pre.3

- `CapabilityTable::get` returns `Result<&Capability<O>, Error>`, and the iterator (and a `for`
  loop over `&table`) yields `(Key, &Capability<O>)`. A table lends its entries and no longer
  copies them out, so the object type need not be `Copy`.
- `Capability::delegate` and `CapabilityTable::derive` take `O: Clone`, because they copy the
  object into the new capability. No other operation bounds the object type.
- No `get_mut`: a capability in a table is never changed in place.

## 0.1.0-pre.2

- `CapabilityTable::highest_len` answers the most slots a table has ever had occupied, with no
  feature to turn on. It replaces `highest_seen`, one number for every table in the binary, and the
  `peak` feature, which are gone: a program that wants one number for all its tables keeps its own.
- The key's widths and the retire rule stay provisional.

## 0.1.0-pre.1

- First version.
- A table takes its capacity at creation (`with_capacity`) and never changes it. `capacity`
  answers it.
- The free-slot set is four words, and `MAXIMUM_SLOTS` is 256: 39 slots is the largest table
  measured in use, and the bound gives it six times the room.
- A sixth right, `REVOKE`, bit 5. `Rights::ALL` includes it, and `from_bits_truncate` keeps it.
- `derive` takes a source slot and rights and returns the narrowed copy, for the caller to file in
  whichever table receives it: a delegation usually lands in another table, which the old
  slot-to-slot `derive` could not reach.
- `put` and the per-table `peak` are gone: no slot is overwritten any more, and a program reads the
  high-water mark through `highest_seen`, behind the `peak` feature.
- `Capability` keeps its fields private. `Capability::new` builds one, and `object` and `rights`
  read it.
- `Error` is `#[non_exhaustive]`, so a later release can add a reason without breaking a `match`.
- `Rights::from_bits` is now `from_bits_truncate`, the name `bitflags` gives a constructor that
  drops unknown bits. The behavior is the same.
- `delete` is now `remove` and hands back the capability it took, as `Vec::remove` does.
  `delete_matching` is now `remove_matching` and answers how many slots it emptied.
- `capacity` is the only name for a table's slot count. `size` is gone, and `with_size` is now
  `with_capacity`.
- Names follow std: `used` is now `len`, `intersect` is now `intersection`, and `is_subset_of` is
  now `is_subset`. `allows` stays, and the documentation finds it under `is_superset` and `contains`.
- A `Key` names a slot, in place of a bare number. A key holds the slot's index in its low 16 bits
  and a counter in its high 48 bits, and each removal advances the counter. The table refuses an
  old key with the new `Error::StaleKey`, so a kept key never reaches a later occupant. `insert_at`
  still takes an index. The table retires a slot whose counter passes 2^48 - 1. `MAXIMUM_SLOTS` is
  256, so 16 index bits are ample. A slot reused once every microsecond retires after about nine
  years, where a 32-bit counter retired it after about 72 minutes. The names, the widths and the
  retire rule are provisional.
- `cargo package` works: the tests' dependency on the crate itself has no `version`, so cargo
  leaves it out of the published manifest. An `include` list keeps the workflows, hooks and
  falsification patches out of the package, and the manifest names its documentation.
- Examples of a table and of `Capability::delegate`, an `# Errors` section on each function that
  returns a `Result`, and `#[must_use]` on the constructors and the accessors.
- The documentation describes each item in an owner's terms and says that `union` widens, where it
  said no operation did.
- `CapabilityTable` implements `Debug`, printing its occupied slots as a map. `Rights` and
  `Capability` implement `Hash`, and `Rights::default()` is `NONE`.
- `Rights` prints the names of the rights it holds, as `Rights(READ | GRANT)`, in place of a
  number, and implements `LowerHex` and `Binary`.
- `iter` returns a named `Iter`, which reads each occupied slot once, and `&CapabilityTable`
  implements `IntoIterator`. The name `Iter` is provisional.
- The crate forbids `unsafe` code.
- The `Rights` documentation gives each bit an owner. Bits 6 to 19 are the crate's for later
  rights, and bits 20 to 30 stay reserved for rights an owner may define. Nothing changes in
  behavior.
- The stranger test of 2026-12-01 found sixteen gaps in the README and rustdoc. The proof time,
  the falsification output, the size at `MAXIMUM_SLOTS`, the compile-time bound of
  `with_capacity`, the order of the key checks, the tie rule of `highest_seen` and the bits of
  `Rights::bits` are now stated as they are. The `Display` text of `StaleKey` now reads "the key's
  generation is not its slot's", since a key the table never made gets it too.

## BUGS

- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
