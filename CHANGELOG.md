# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## Unreleased

- First version.
- A table's capacity is chosen at creation (`with_capacity`) and never changes. `capacity`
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
  drops unknown bits. The behaviour is the same.
- `delete` is now `remove` and hands back the capability it took, as `Vec::remove` does.
  `delete_matching` is now `remove_matching` and answers how many slots it emptied.
- `capacity` is the only name for a table's slot count. `size` is gone, and `with_size` is now
  `with_capacity`.
- Names follow std: `used` is now `len`, `intersect` is now `intersection`, and `is_subset_of` is
  now `is_subset`. `allows` stays, and the documentation finds it under `is_superset` and `contains`.

## BUGS

- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
