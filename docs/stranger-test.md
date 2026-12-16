# The stranger cadence

The release's whole claim is that a stranger, given this repository and nothing else, can build
the crate and run its proofs from the README alone. A real agent runs that check on a
cadence, and the weekly `stranger cadence` job fails when the
last run is past 28 days.

What a run is:

1. Clone the repository fresh.
2. Follow the README and nothing else: build, test, and run the proofs.
   The README must name the build and test commands (with any feature a test target needs), the
   bare-metal build with `rustup target add`, and the Kani install before the first `cargo kani`.
   It must also say how long the proofs take and how to run one harness, what a passing run prints
   that looks alarming, how to run and revert one falsification patch, and how to check the
   minimum Rust version. Each one it lacks is a finding.
3. Note every place the README lied, omitted, or assumed. Those are findings against the README,
   not against the stranger.
4. Record the date on the line below.

Last run: 2026-12-10

Result of that run: against the tag `v0.1.0-pre.3` at `2046879`, a fresh stranger with no access to
the source built the crate, passed 38 unit tests and 9 documentation tests, and built it for the
three bare-metal targets. The stranger proved all fourteen Kani harnesses in about 29 minutes at
3.75 gigabytes of peak memory, turned one harness red with its falsification patch, and checked the
minimum Rust version. It also wrote a program of its own against the public API that compiled first
time and behaved as documented. Kani, the targets and Rust 1.85 were already present, so the run did not show whether
an install from the README works. It found eight gaps in the README and rustdoc, mostly proof times
and memory that were too low; the change that recorded the run fixed all eight. The full record is in
[the run appendix](stranger-test-run-2026-12-10.md). The earlier run, of 2026-12-01, is in
[its appendix](stranger-test-run-2026-12-01.md).
