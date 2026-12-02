# The stranger cadence

The release's whole claim is that a stranger, given this repository and nothing else, can build
the crate and run its proofs from the README alone. A real agent runs that check on a
cadence, and the weekly `stranger cadence` job fails when the
last run is past 28 days.

What a run is:

1. Clone the repository fresh.
2. Follow the README and nothing else: build, test, and run the proofs.
   The README must name the build and test commands (with any feature a test target needs), the
   bare-metal build with `rustup target add`, the Kani install before the first `cargo kani`, how
   long the proofs take and how to run one harness, what a passing run prints that looks alarming,
   how to run and revert one falsification patch, and how to check the minimum Rust version.
   Each one it lacks is a finding.
3. Note every place the README lied, omitted, or assumed. Those are findings against the README,
   not against the stranger.
4. Record the date on the line below.

Last run: 2026-12-01

Result of that run: the stranger built the crate, passed 38 unit tests and 8 documentation tests,
built it for the three bare-metal targets, proved all fourteen Kani harnesses in about 22 minutes
at 2.25 gigabytes of peak memory, turned one harness red with its falsification patch, checked the
minimum Rust version, and checked 108 claims of its own against the crate, without reading any
source file. One claim failed: a size the rustdoc of `MAXIMUM_SLOTS` gave. Kani, the targets and
Rust 1.85 were already present, so the run did not show whether an install from the README works.
It found sixteen gaps in the README and rustdoc, among them a proof time forty times too short and
an error, `StaleKey`, that the docs described more narrowly than the table returns it; the change that recorded the run
fixed fourteen and explained why two need no change. The full record is in
[the run appendix](stranger-test-run-2026-12-01.md).
