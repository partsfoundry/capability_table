# Stranger run, 2026-12-10

The second run of this repository's stranger test, against the tag `v0.1.0-pre.3` at commit
`2046879e5986f5107c05bdbdca49b2dbe377d9d4`. The first run, on 2026-12-01, was of the crate before
`get` began to lend a capability by reference; see [that run's page](stranger-test-run-2026-12-01.md).

## How it was run

- A fresh agent session with no earlier context. Its working directory held a fresh clone, checked
  out at the tag.
- Its guides were the README and the rustdoc from `cargo doc`. Its instructions forbade reading `src/`, the
  changelog, the history, or this directory. The repository has no `examples/` directory.
- Task: build the crate and run its tests and proofs from the README alone, and check the minimum
  Rust version. Run one falsification patch, then write a program in a separate crate with a path
  dependency on the clone, using only the documented API.
- Kani ran under `nice` and an 8 GiB memory cap, on a machine running another Kani job.

## Result

| Measure | Outcome |
|---|---|
| Build and tests | passed: 38 unit tests and 9 doctests |
| Documentation | `cargo doc --no-deps` passed with no warnings |
| Bare metal | `cargo build --lib --target <target>` passed for `x86_64-unknown-none`, `aarch64-unknown-none-softfloat` and `riscv64imac-unknown-none-elf` |
| Proofs | passed: `cargo kani`, 14 of 14 harnesses, in 29 minutes 13 seconds at 3.75 gigabytes of peak memory; `the_count_is_the_slots` took 669 seconds and `the_free_mask_is_the_empty_slots` 460 |
| One harness | `cargo kani --harness verification::derive_never_widens_rights --exact` passed in 4.0 seconds |
| One falsification | the patch applied with `offset 5 lines`, the harness ended `VERIFICATION:- FAILED`, and `git checkout -- src` left a clean tree |
| Minimum Rust version | 1.85 passed every test and the bare-metal build |
| A 257-slot table | did not compile, with the error the README describes |
| Its own program | compiled first time: insert, `get`, `derive`, a refused widening, `remove`, a stale key refused after the slot was reused, and `iter` all behaved as documented |
| Installed by the stranger | nothing: Kani 0.68.0, the three targets and Rust 1.85 were already present, so the run did not test the install path |

## Findings, and what changed

1. The README gave twenty-two minutes and 2.25 gigabytes for `cargo kani` on a busy machine. The
   run took twenty-nine minutes and peaked at 3.75 gigabytes, and a memory cap set from the
   README's figure would have killed it. The README now gives both runs, and says to plan for
   twenty to thirty minutes and 4 gigabytes.
2. The README said each of the twelve small harnesses finishes in under a minute. Seven did, and
   five took 88 to 182 seconds on the busy machine. The README now says so.
3. The README gave the two large harnesses' times for the runner only. It now gives the busy
   machine's too.
4. The README said a run prints hundreds of `aborting path on assume(false)` lines. The run printed
   1,206. It now says over a thousand.
5. The README did not say that the toolchain paths Kani prints may read `../runner/.rustup`. It
   now does.
6. The README did not say that `patch` may report `offset 5 lines` on a clean tree, that the patch
   needs a clean `src/`, or how to list the patches. It now says all three.
7. The rustdoc of `CapabilityTable::insert` sent the reader to a private item's documentation,
   which `cargo doc` does not render. The pointer is gone.
8. The rustdoc of `Capability::mint_child` and `Key` used the words "mint site" and "door", which
   the documentation does not define. They now say what the method is and use "method".

The stranger also reported the following, and the change left each as it was: the `NoSuchSlot` rustdoc leads
with the empty-slot case (the out-of-range case follows in the next sentence). The README's 6,216
byte figure counts a sixteen-byte capability, and it is not a finding against the code. `Key` has
no constructor from an index and a generation, which is deliberate. No finding needs a code change.
