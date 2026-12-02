# Stranger run, 2026-12-01

The first run of this repository's stranger test, before the crate's first publication. This page
records what the stranger did, what it found, and what the README and the rustdoc now say as a
result.

## How it was run

- A fresh agent session. Its instructions said that any project-instruction or memory text in its
  context concerned other projects and that it should ignore that text.
- Its working directory held a fresh clone of `main` from GitHub at `660566e`. Its instructions
  confined it to that directory and the scratch crate it wrote, and forbade reading anything else.
- The operator withheld the answer key by deleting `docs/stranger-test.md` and committing the
  deletion in the clone, as `3e1f1e8`.
- Its guides were the README and the rustdoc (from `cargo doc`), and it had to report as a finding
  every other file it read. It opened no source file. It listed `falsifications/` to check that
  each harness has a patch, and fed one patch to `patch` without reading it. A compiler error
  quoted six lines of `src/lib.rs` when its program built a table of 300 slots.
- Task text, in short: get the crate building and its tests and proofs passing from the README;
  then, in a separate crate with a path dependency on the clone, write a program that exercises
  what the docs claim; then write up what the crate is. They also told it to say whenever it
  guessed and to write down every question it would have asked a person.
- Every cargo and Kani command ran under a 12 GiB memory cap, on a machine running another Kani
  job and two Miri runs at the same time.

## Result

| Measure | Outcome |
|---|---|
| Build | passed, `cargo build` |
| Tests | passed: 38 unit tests and 8 doctests, with and without `--features peak` |
| Documentation | `cargo doc --no-deps` passed, with and without `--features peak` |
| Bare metal | `cargo build --lib --target <target>` passed for `x86_64-unknown-none`, `aarch64-unknown-none-softfloat` and `riscv64imac-unknown-none-elf`, with and without `--features peak` |
| Proofs | passed: `cargo kani`, 14 of 14 harnesses, in 1,308 seconds at 2.25 gigabytes of peak memory; `the_count_is_the_slots` took 609 seconds and `the_free_mask_is_the_empty_slots` 297 |
| One falsification | the `derive_never_widens_rights` patch applied, its harness ended `VERIFICATION:- FAILED` in 5.7 seconds, and `git checkout -- src` left a clean tree |
| Minimum Rust version | 1.85 built and passed every test and the bare-metal build; 1.84 could not read the manifest's 2024 edition |
| Its own program | 108 checks; 107 held and one failed, the 8 KiB size in the rustdoc of `MAXIMUM_SLOTS`. Three programs that must not compile did not: a 257-slot table, an object type that is not `Copy`, and a match on `Error` with no wildcard arm |
| Files read beyond README and rustdoc | a listing of `falsifications/`, and one patch fed to `patch` unread |
| Installed by the stranger | nothing: Kani 0.68.0, the three targets and Rust 1.85 were already present, so the run did not test the install path |

Kani printed what the README lists as expected: one `use of an unstable feature` warning, one
`Found the following unsupported constructs` warning, 1,123 `aborting path on assume(false)` lines,
886 source paths under `/home/runner`, and 224 checks described as unreachable code.

## Questions, from its write-up

1. Is "under half a minute" for `cargo kani` measured on a particular machine, and with how many
   cores and how much memory? Here the run took 22 minutes and 2.2 gigabytes.
2. When a falsification patch makes a harness fail, how does one tell which assertion broke? The
   failed check sits inside `core::panicking::assert_failed_inner` and carries a placeholder
   message.
3. Should a key whose generation is ahead of its slot's, one the table never issued, answer
   `StaleKey` or `NoSuchSlot`? And when a stale key's slot is now empty, which error wins?
4. When two tables reach the same occupancy, which capacity does `highest_seen` report?
5. Does `Rights::bits()` ever include the marker bit 31?
6. Is the `O: Copy` bound deliberate and permanent? The README says the table can point at
   anything.
7. Is the 8 KiB figure in the rustdoc of `MAXIMUM_SLOTS` meant to leave out the generation counters
   and the free-slot words? It measured 10,312 bytes.
8. Is there a supported way to test slot retirement at generation 2^48 - 1 from outside the crate?
9. Where is "PEAK's BUGS", which the rustdoc of `highest_seen` cites?
10. Should `with_capacity` refuse `N` above `MAXIMUM_SLOTS` at compile time, as it does, or return
    `None`, as its rustdoc implied?

## Findings, and what changed

1. The README said `cargo kani` takes under half a minute. It now gives the time on a
   GitHub-hosted runner, about ten minutes, the stranger's 22 minutes and 2.25 gigabytes, and the
   two harnesses that take most of it.
2. The README said a falsified run's failed check names the broken assertion. It does not: Kani
   prints its placeholder for a message formatted at run time. The README now says so, and points
   to the opening paragraph of each patch, which names the harness and the defect it plants.
3. The README warned of "a check" described as unreachable code. A run prints hundreds, some
   reading `internal error: entered unreachable code`. The README now says so and that their status
   is a pass.
4. The rustdoc of `MAXIMUM_SLOTS` gave 8 KiB for 256 slots of 32-byte capabilities, leaving out the
   generation counters and the bookkeeping. It now gives 10,312 bytes and what makes them up, and a
   test checks the figure.
5. The rustdoc and the README said only `new` refuses storage above `MAXIMUM_SLOTS` at compile time,
   and implied `with_capacity` returns `None`. Both now say such a table type does not compile,
   whichever constructor makes it, and that the error names `with_capacity`.
6. The docs said `NoSuchSlot` means the key never named anything, and `StaleKey` that someone
   emptied the slot since. A key the table never made gets `StaleKey` when its generation is not the slot's,
   and a stale key to an empty slot gets `StaleKey` too. The rustdoc of `Error` and `get`, and the
   README, now give the order of the checks, and the `Display` text of `StaleKey` says what it
   checks: the key's generation is not its slot's.
7. `highest_seen` did not say what a tie keeps. Its rustdoc now says the record keeps the larger
   capacity, whatever the order.
8. `highest_seen` cited the BUGS of a private `static`, and `cargo doc` showed it only with
   `--features peak`. Its rustdoc now carries that BUGS entry, the README says which flag shows it,
   and docs.rs builds with every feature.
9. `Rights::bits` did not say whether the marker bit is in the word, nor which bit is which right.
   Its rustdoc now gives both.
10. The README said the table can point at anything and left out that the object type must be
    `Copy`. It now says so.
11. The README did not say that `get` and `derive` return copies and that nothing lends an entry.
    It now does.
12. Neither the README nor the rustdoc said whether the `Display` and `Debug` text is stable. The
    README now says it may change in any release.
13. The install steps gave no way to tell whether Kani is already present. The README now gives
    `cargo kani --version`.
14. The stranger could not check that `highest_seen` is absent on targets without 32-bit atomics,
    since every documented target has them. No change: the condition is in the rustdoc.
15. No program outside the crate can reach retirement at generation 2^48 - 1. The README now
    says so and that the crate's own tests and proofs check it.
16. Doc-test names and rustdoc redirect pages show the private module `storage`, which holds
    `CapabilityTable`. No change: the crate page lists the type at the root, and the module is not
    reachable from outside.
