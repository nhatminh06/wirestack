# M0 qualification

**Status: M0_PASS (qualified source revision `4f2de24d4c3ec9542a5816130f4dc206b038ab7f`).**
All mandatory hosted Linux qualification checks passed twice on the same
published source revision. The later report-only closeout commit does not change
the qualified source. No M1 work was started.

## Hosted Linux evidence

Candidate branch: `improvement/m0-baseline-qualification`. The candidate SHA
matched local `HEAD` and the published branch before closeout. GitHub Actions
[M0 Linux qualification #5](https://github.com/nhatminh06/wirestack/actions/runs/49167216439)
and its full rerun both completed successfully on that SHA. Repository CI for
the same revision also passed. The rerun was initiated with `gh run rerun`,
repeating all jobs without changing the candidate.

Each qualification attempt passed all nine jobs: capability probe, six compiler
matrix entries, fuzz campaigns, and Linux interoperability. The reproducibility
attempt artifacts all identify the same SHA and source archive digest
`65ad339b1e7be9f2f91b3c366d00750d296d4a412eba6a279e005d90a83899b5`.

| Check | Result on each attempt |
| --- | --- |
| GCC Debug, GCC Release, GCC ASan/UBSan, Clang Debug, Clang Release, Clang ASan/UBSan | 40/40 CTest checks passed per configuration (240 per attempt) |
| Parser fuzzing | Ethernet, IPv4, TCP, DNS, HTTP: 1,000 runs per target, all completed without a finding |
| TAP interoperability | 14 passive TCP cases, 2 active-open, 2 HTTP, 3 DNS/HTTP; all passed |
| Cleanup self-test | 11/11 passed, including stale PID refusal and unrelated-process protection |
| Benchmark harness smoke | Completed normal, single-loss, double-loss, and reordering scenarios; one smoke sample per scenario, not a performance comparison |
| Hosted capability probe | Ubuntu 24.04.5, GCC 13.3, Clang 18.1, CMake/CTest 3.31.6; privileged isolated network namespace, TAP, bridge, veth, and netem succeeded |

The hosted worker denies unprivileged user namespaces. The workflow reports
that limitation and performs networking checks in a privileged isolated
network namespace, without touching host networking. Artifacts for the
reproducibility attempt were retrieved and inspected under
`/private/tmp/wirestack-m0-run5-repro` during closeout. GitHub retains them
through 2026-12-27; the workflow run is their durable index.

An independent reviewer fetched and reviewed the full published source change
at the candidate SHA, including the workflow, integration scripts, and process
cleanup paths. No blocking source or protocol defect remained. The reviewer
identified a narrow PID-reuse race between the `/proc` identity check and
`kill(2)` in the harness signaling helper. Pidfd-based signaling would remove
it. All signal paths check identity immediately before signaling; the race is
recorded as a harness follow-up and is not claimed to be impossible.

Earlier hosted attempts exposed and corrected qualification defects: user
namespace restrictions were mistaken for missing network capabilities, fuzz
executable paths omitted a directory, and background helpers did not preserve
the requested namespace/binary. Independent review then found unvalidated PID
signaling in cleanup; recorded process signals now validate identity first,
with regression coverage. The successful repeated run includes these fixes.

The benchmark job is only a harness smoke. No baseline-versus-change
throughput, latency, or performance claim is made; controlled performance
qualification remains in M5.

## Production corrections qualified

### Neighbor learning

IPv4 packets no longer create, replace, or refresh neighbor-cache mappings.
ARP requests are answered without authorizing the sender mapping; nonzero
senders initiate the existing bounded independent resolution. Only a reply
whose sender IP has an `Incomplete` entry can insert a mapping. Local Ethernet
destination, ARP target IP/MAC, and Ethernet/ARP source equality checks remain;
zero and group sender MACs are rejected. The cache insertion API remains a
trusted primitive whose callers own packet acceptance. A forged reply matching
pending state can still win a resolution race; see [ARP policy](../arp.md).

### HTTP overflow

The parser now rejects a delivery that exceeds the input limit instead of
silently parsing a capped prefix. The size comparison avoids adding
untrusted lengths. The runtime returns 400 and closes without parsing retained
prefix bytes. Exact-limit valid requests remain accepted; incomplete input at
the limit is rejected. A response committed before a later delivery cannot be
retroactively rejected. See [HTTP limits](../http.md).

### Benchmark metadata

The C++ `/sack-test` serializer and Python expected response both emit 12,102
bytes; the old shell metadata literal was 12,103. Metadata now derives from
`len(RESPONSE)`, and regression checks compare serializer bytes, expected
bytes, metadata, and the client's actual validated byte count.

### Integration cleanup and qualification workflow

The hosted workflow verifies privileged isolated network capabilities, uses
the correct fuzzer executable paths, and passes the intended binary into
namespace helpers. Recorded process signaling validates the saved process
identity before signaling; cleanup self-tests include stale-identity refusal
and ensure an unrelated process survives. The identity-check/signal interval
still has the narrow PID reuse race described above.

## Evidence and scope

The six hosted CTest artifacts each report 40 passing checks. The test suite
includes runtime regressions for conflicting/unknown IPv4 sources, ARP request
poisoning and invalid replies, legitimate resolution, bounded pending state,
HTTP exact-limit and overflow cases, and independent sessions. The hosted TAP
tests qualify real Linux integration and cleanup behavior; they are distinct
from the in-memory TAP runtime regression tests.

The five fuzz campaigns are bounded smoke campaigns, not proof of parser
correctness or exhaustive resource-exhaustion coverage. The one-sample
benchmark smoke verifies the harness can execute each scenario; it is not a
performance baseline. Linux capability evidence describes the hosted Ubuntu
runner, not every target kernel. These limits do not leave a mandatory M0 gate
open.

Only M0 was implemented. M1 remains a separate security-hardening milestone and
has not begun.
