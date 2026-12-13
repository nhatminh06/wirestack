# M0 qualification

**Status: M0_PARTIAL.** The confirmed defects are corrected and local regression
checks pass. Linux compiler/CTest, real TAP interoperability, Linux cleanup, and
libFuzzer qualification remain blocked. No performance measurements were made.

## Starting state and environment

- Starting revision: `736c389ea88f94d9ececc1db19432d4fff0d851b`, matching the
  previously reviewed revision. Initial branch `master`; index and worktree clean.
- Local `origin/HEAD` points to `origin/master`, at the same revision. Remote
  verification (`git ls-remote --symref origin HEAD`) failed, exit 128: DNS could
  not resolve github.com. This is verified local tracking state, not confirmation
  that the remote has not advanced.
- Working branch: `improvement/m0-baseline-qualification`, based on that clean
  local revision. Implementation commit:
  `d119efe1de9f0650490fa2bfd285103e931272fc` (`fix neighbor learning, HTTP overflow,
  and benchmark metadata`). The following documentation-only commit records
  this report and the roadmap; use `git log -2 --oneline` to identify both.
  No push, merge, release, or remote settings changes.
- Instructions: `CLAUDE.md`; no additional repository `AGENTS.md` found.
- Host: Darwin 25.6.0, arm64. Apple Clang 21.0.0 (`clang-2100.3.34.2`);
  `/usr/bin/gcc` and `g++` are Apple Clang aliases, not GCC. Python 3.9.6.
- CMake and CTest absent. `ip`, `tc`, `ethtool`, `unshare`, `nsenter`, and
  `arping` absent. `tcpdump` and `curl` available but not used on host networking.
  No packages were installed and no privileged networking was attempted.
- Existing configuration: C++20, Debug default, optional ASan/UBSan and five
  Clang libFuzzer targets. Baseline contains 38 CTest registrations. The
  pre-existing CI runs Linux GCC/Clang and GCC sanitizers; privileged
  integration and fuzzing were outside that workflow. Existing integration
  includes passive, active-open, HTTP GET,
  DNS HTTP GET, and cleanup checks. Benchmark history is retained unchanged.

Raw logs, command manifests, local adapter, binaries, and copied fuzz corpora
are under ignored `build/m0-evidence/`. These are local evidence, not committed
artifacts. No captured packets or benchmark results were generated.

## Findings and corrections

### Neighbor learning

Confirmed: `handleIpv4` previously inserted every valid local IPv4 packet's
source IP/MAC into the cache, replacing existing entries. Targeted ARP requests
also inserted sender fields, offering a second replacement path.

Both insertions are removed. IPv4 cannot create, replace, or refresh a neighbor
entry. ARP requests are answered but do not authorize a mapping; for nonzero
sender IPs they initiate the existing bounded independent resolution. Only
replies whose sender IP has an `Incomplete` entry can insert a mapping. Existing
local Ethernet destination, ARP target IP/MAC, and Ethernet/ARP source equality
checks remain; group sender MACs are now rejected along with zero MACs.

There is one production `ArpCache::insert` call, in the validated reply branch.
The cache API itself remains a trusted insertion primitive; its callers own
packet acceptance. Capacity, pending-entry protection, retry counts, and expiry
are unchanged. There is no ARP packet queue. Active TCP and DNS startup wait for
resolution; timer TCP sends resolve missing neighbors and retain the existing
policy of consuming a retry if no MAC is yet available. Immediate replies use
the current frame's source MAC. This does not authenticate that frame or ARP:
a forged reply matching pending state can still win a resolution race. See
[ARP policy](../arp.md).

### HTTP overflow

Confirmed: `appendHttpBytes` retained a capped prefix and silently discarded
excess. A valid prefix ending at byte 8192 could produce 200 despite extra bytes
in that delivery. The new terminal `request_overflowed` state rejects the whole
oversized append. The size comparison uses remaining capacity without adding
untrusted lengths. The runtime returns 400 and requests close without parsing
the retained prefix. Further appends after overflow do nothing.

A valid request ending exactly at the cap remains accepted. Incomplete input
at the cap is rejected. A response already committed before a later delivery
cannot be retroactively rejected. Memory stays bounded; existing reset/close
cleanup removes application state. See [HTTP limits](../http.md).

### Benchmark metadata

The Python expected response and C++ `/sack-test` serializer both emit 12,102
bytes. The old shell metadata literal was 12,103. `bench.py metadata` now emits
`len(RESPONSE)`, and `run.sh` uses it. The regression compares C++ serialized
bytes, Python expected bytes, metadata, and the byte count written by the actual
client validation path using a mock socket. It also rejects an extra response
byte. Historical timing values and their limitations are unchanged.

## Regression evidence

Tests were added before changing production behavior. The runtime regression
failed against original production code (exit 1), including conflicting/unknown
IPv4 mappings, ARP request poisoning, invalid group-MAC reply acceptance, and
both oversized valid-prefix HTTP cases. The corrected runtime passes.
`runtime-before.log` and `runtime-after.log` retain that comparison. Benchmark
comparison established 12,102 actual bytes versus the old literal 12,103; the
new metadata regression failed before the new subcommand existed and passes
afterward. This is not presented as a historical benchmark rerun.

`test_runtime_security` includes the actual `main.cpp` handlers and supplies an
in-memory TAP implementation. It exercises real IPv4/TCP serialization,
handshake, delivery, HTTP response bytes, FIN generation, and reset cleanup,
without a TAP device or host networking. Coverage includes:

- Conflicting and unknown IPv4 sources; matching mappings without expiry refresh.
- ARP request conflicts, unsolicited/unrelated/mistargeted replies, mismatched
  Ethernet source, group MACs, legitimate replies, expiry/re-resolution,
  resolved outbound destination, and protected bounded pending state.
- Valid short and exact-cap requests; extra bytes in the delivery containing
  the terminating header; substantially oversized and fragmented malformed
  input; incomplete input at the limit; and later bytes after response commit.
- Unit-level terminal overflow, no appended truncated prefix, and independent
  sessions. Existing cache tests cover retries, expiry, and capacity eviction.

The runtime tests do not qualify the event loop's real TAP I/O or Linux peer
behavior. Supplemental macOS TCP builds use an evidence-only `getrandom`
adapter implemented with `arc4random_buf`; production code is unchanged. These
results do not test Linux entropy failures or syscall semantics.

## Verification matrix

Counts below overlap: the 14 portable tests are included in the 37-test
supplemental suite. All executed successful test commands returned zero.

| Check | Baseline | After fixes |
| --- | --- | --- |
| GCC Debug + CTest | BLOCKED: no GCC/CMake/CTest | BLOCKED |
| Linux Clang Debug + CTest | BLOCKED: macOS, no CMake/CTest | BLOCKED |
| GCC ASan + UBSan | BLOCKED | BLOCKED |
| Linux Release + CTest | BLOCKED | BLOCKED |
| Apple Clang portable tests, Debug | 14 passed, 0 failed | 14 passed, 0 failed |
| Apple Clang portable tests, Release | 14 passed, 0 failed | 14 passed, 0 failed |
| Apple Clang portable tests, ASan/UBSan | 14 passed, 0 failed | 14 passed, 0 failed |
| Supplemental non-TAP tests, Debug, randomness adapter | 37 passed, 0 failed | 37 existing tests passed, 0 failed |
| Supplemental non-TAP tests, Release / ASan/UBSan | NOT_RUN | 37 existing tests passed in each, 0 failed |
| Actual runtime handlers with test TAP | Regression failed as expected | Debug, Release, ASan/UBSan: passed |
| Benchmark metadata regression | Old metadata mismatch; new command absent | Passed; 12,102 bytes |
| Passive Linux integration (`run.sh`) | BLOCKED | BLOCKED |
| Active-open integration | BLOCKED | BLOCKED |
| Outbound HTTP integration | BLOCKED | BLOCKED |
| DNS HTTP integration | BLOCKED | BLOCKED |
| Cleanup self-test | Exit 1 at Linux `/proc` identity check, after first seven cases passed | NOT_RUN again; platform failure unchanged |
| CMake fuzz-target build | BLOCKED: CMake absent | BLOCKED |
| Direct native fuzz-target compile/link | NOT_RUN | All 5 link attempts failed: missing `libclang_rt.fuzzer_osx.a` |
| Bounded libFuzzer smoke | NOT_RUN | BLOCKED by missing runtime |
| Shell/Python tool syntax | Inspected | 13 files passed |
| Diff whitespace (`git diff --check`) | Clean starting tree | Passed |

The supplemental runner also executes the new C++ response-emission helper;
that is an artifact producer, not an additional assertion test. CTest should
register 40 tests on Linux with Python present. If Python is missing, CMake
warns explicitly that benchmark qualification is incomplete.

## Reproduction and Linux continuation

Local commands actually run (exact expanded compiler commands and statuses are
in the JSON manifests beside the logs):

```bash
python3 build/m0-evidence/check.py baseline-debug -O0 -g
python3 build/m0-evidence/check.py baseline-release -O3 -DNDEBUG
python3 build/m0-evidence/check.py baseline-sanitizers -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
python3 build/m0-evidence/packet_checks.py baseline-packets baseline-debug -O0 -g
python3 build/m0-evidence/check.py final-debug -O0 -g
python3 build/m0-evidence/check.py final-release -O3 -DNDEBUG
python3 build/m0-evidence/check.py final-sanitizers -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
python3 build/m0-evidence/packet_checks.py final-packets final-debug -O0 -g
python3 build/m0-evidence/packet_checks.py final-packets-release final-release -O3 -DNDEBUG
python3 build/m0-evidence/packet_checks.py final-packets-sanitizers final-sanitizers -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
python3 build/m0-evidence/runtime_checks.py
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_benchmark_metadata.py tools/bench/bench.py build/m0-evidence/benchmark-response
python3 build/m0-evidence/fuzz_checks.py
bash tools/integration/selftest_cleanup.sh
git diff --check
```

The local runners and randomness adapter are retained evidence, not project
build infrastructure. Use the ordinary CMake configuration on Linux without
that adapter. On a disposable Linux machine with required tools already
installed, run from the repository root:

```bash
set -euo pipefail
mkdir -p build/m0-linux-evidence
for config in gcc-debug clang-debug gcc-sanitize gcc-release; do
  compiler=g++
  build_type=Debug
  sanitize=OFF
  case "$config" in
    clang-debug) compiler=clang++ ;;
    gcc-sanitize) sanitize=ON ;;
    gcc-release) build_type=Release ;;
  esac
  dir="build/m0-$config"
  cmake -S . -B "$dir" -DCMAKE_CXX_COMPILER="$compiler" \
    -DCMAKE_BUILD_TYPE="$build_type" -DWIRESTACK_ENABLE_SANITIZERS="$sanitize" \
    2>&1 | tee "build/m0-linux-evidence/$config-configure.log"
  cmake --build "$dir" -j2 2>&1 | tee "build/m0-linux-evidence/$config-build.log"
  ctest --test-dir "$dir" --output-on-failure \
    2>&1 | tee "build/m0-linux-evidence/$config-tests.log"
done
bash tools/integration/selftest_cleanup.sh \
  2>&1 | tee build/m0-linux-evidence/cleanup.log

# Each suite gets a fresh disposable user/network namespace. Never run on host networking.
for config in gcc-debug gcc-sanitize; do
  for suite in run active_open http_get dns_http_get; do
    unshare --user --net --map-root-user -- \
      env WS_BINARY="$PWD/build/m0-$config/wirestack" \
      bash -c 'set -euo pipefail
        bash "tools/integration/$1.sh"
        for iface in ws-int-tap ws-host0 ws-int-br; do
          if ip link show "$iface" >/dev/null 2>&1; then
            echo "cleanup failure: $iface remains" >&2; exit 1
          fi
        done' bash "$suite" \
      2>&1 | tee "build/m0-linux-evidence/$config-$suite.log"
  done
done

cmake -S . -B build/m0-fuzz -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=Debug -DWIRESTACK_ENABLE_FUZZING=ON
cmake --build build/m0-fuzz -j2
for name in ethernet ipv4 tcp dns http; do
  mkdir -p "build/m0-linux-evidence/corpus-$name"
  cp -R "fuzz/corpus/$name/." "build/m0-linux-evidence/corpus-$name/"
  "build/m0-fuzz/fuzz/fuzz_$name" -runs=1000 -seed=1 -max_len=2048 -timeout=5 \
    -artifact_prefix="$PWD/build/m0-linux-evidence/" \
    "build/m0-linux-evidence/corpus-$name" \
    2>&1 | tee "build/m0-linux-evidence/fuzz-$name.log"
done
git diff --check
```

To qualify the original baseline on Linux, create a separate checkout:

```bash
baseline_dir=$(mktemp -d /tmp/wirestack-m0-baseline.XXXXXX)
git worktree add --detach "$baseline_dir" 736c389ea88f94d9ececc1db19432d4fff0d851b
cd "$baseline_dir"
```

Run the same compiler/integration/fuzz matrix there, retaining separate evidence. Do not transplant corrected
assertions into baseline tests or hide failures. Preserve the evidence directory
printed by each integration script. Their EXIT traps verify process identities
and owned-resource removal; inspect failures before declaring cleanup complete.

## Remaining qualification and review

No Linux interoperability or experiment-resource cleanup is claimed. The
cleanup self-test is Linux-specific and cannot establish those guarantees on
this host. No unresolved failure from the executed C++ regressions was observed;
full runtime safety and compatibility remain unqualified until the blocked
matrix runs. New ARP exchanges may affect loss-scenario timing and must be
checked with real packet captures. Existing timer retries still consume their
budget while waiting for neighbor resolution.

The changes are ready for source review, not an M0_PASS decision. Only M0 was
implemented. No automatic continuation into M1 is authorized by this report.

The primary review inspected the complete source/test/documentation diff and
checked whitespace. A separate reviewer assessed a supplied description of the
production changes and tests; it lacked filesystem access and did not inspect
the complete diff or execute checks. It found no demonstrated defect in that
limited review and specifically flagged Linux ARP interoperability and normal
FIN/ACK cleanup as unverified. The new runtime regression proves FIN emission
and reset cleanup only; existing TCP close tests are supplemental evidence,
not a real Linux close qualification. A full independent diff review remains
appropriate before acceptance.

No network resources were created by local checks. The Linux-only cleanup
self-test's temporary sleep process was subsequently confirmed absent by
process inspection (exit 1, no matching process); this does not qualify the
Linux harness cleanup logic.

## Hosted workflow preparation

The dedicated `.github/workflows/m0-linux-qualification.yml` workflow and
libFuzzer implementation-coverage correction are prepared for the
`improvement/m0-baseline-qualification` branch. The workflow includes the
capability probe, six compiler/sanitizer configurations, all four integration
suites, cleanup self-test, benchmark smoke run, and bounded campaigns for all
five parser fuzzers. The fuzzer build checks that the five parser
implementation translation units receive `fuzzer-no-link` instrumentation.
Release tests use the project's `CHECK` macro, which remains active with
`NDEBUG`.

Local validation at preparation time: workflow YAML parsed; extracted workflow
shell steps and the nested namespace probe passed `bash -n`; repository shell
and Python files passed syntax parsing; Clang accepted the instrumentation
flags for all five parser implementation files; and `git diff --check` passed.
`actionlint`, CMake, and CTest were unavailable on the Mac. No hosted run has
yet tested the workflow, runner capabilities, or Linux behavior. M0 remains
`M0_PARTIAL` until the required hosted qualification, independent review, and
same-revision reproducibility run complete.
