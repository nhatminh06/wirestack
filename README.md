# WireStack

WireStack is an educational C++20 userspace TCP/IP stack that reads and writes Ethernet frames through Linux TAP. I built it to understand packet processing, TCP reliability and congestion control, and how a custom stack interacts with Linux peers. It implements a small HTTP server and client to exercise the protocols end to end; it is not a production stack or an RFC-complete implementation.

## Key capabilities

| Layer | Implemented behavior |
| --- | --- |
| Ethernet II | Frame parsing, serialization, and protocol dispatch |
| Linux TAP | Userspace frame I/O through a TAP interface |
| ARP | Requests, replies, bounded neighbor cache, and outbound resolution |
| IPv4 | Header validation, checksums, and local unfragmented delivery |
| ICMP | Echo request and reply |
| UDP | Datagram checksums and a port 9000 echo endpoint |
| TCP | Passive and active open; connection states; sequence and ACK tracking; bounded send and receive buffers; out-of-order reassembly; flow control; retransmission with adaptive RTO; Reno/NewReno-style congestion control; segment-granular SACK recovery; orderly close and resets |
| DNS | Bounded UDP A-record lookup for the HTTP client |
| HTTP/1.0 | GET server and outbound client with bounded parsers |

## Architecture

![WireStack architecture](architecture.png)

The single-threaded event loop reads TAP frames, validates Ethernet and IPv4, then dispatches ARP, ICMP, UDP, or TCP. TCP keeps per-connection state; HTTP sessions and DNS lookup state live above the transport. Outbound packets pass through the relevant protocol serializers and return to TAP. The loop also advances ARP resolution, DNS, retransmission, persist, and connection-lifecycle timers.

## Implementation highlights

- **TCP reliability:** The connection table handles handshakes, ACK and sequence tracking, bounded application sends, out-of-order receive reassembly, retransmission, and FIN/RST transitions. RTT samples feed an adaptive retransmission timeout.
- **Congestion control and SACK:** A Reno-style congestion window gates new data alongside the peer's receive window. Duplicate ACKs trigger fast recovery; NewReno-style partial ACKs and a bounded, segment-granular SACK scoreboard guide retransmissions. This is an educational subset, not full RFC 6675 recovery.
- **Linux interoperability:** An isolated user/network namespace harness connects real Linux clients over veth, bridge, and TAP. It injects exact loss and reordering with `tc` and retains packet captures and decoded traces.

## Build and quick start

On Linux, install a C++20 compiler, CMake 3.20+, and build tools. TAP access requires `CAP_NET_ADMIN` in the relevant network namespace (typically root for a host TAP device).

```bash
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
sudo ./build/wirestack wire0 10.0.0.2 02:00:00:00:00:02
```

The last command starts the default passive HTTP server on port 8080. Configure the host side of `wire0` as shown in [TAP setup](docs/tap.md), then use the [HTTP/1.0 curl example](docs/http.md). For an automated end-to-end test, use the isolated harness below. Full TAP integration runs on Linux, not natively on macOS.

## Verification

CTest covers parsers, protocol packet paths, and TCP state transitions. [CI](.github/workflows/ci.yml) builds and runs CTest with GCC and Clang, plus a GCC AddressSanitizer/UndefinedBehaviorSanitizer job. Optional Clang/libFuzzer parser targets are defined in `fuzz/`; privileged interoperability and fuzz runs are not part of CI.

On Linux with `ip`, `tc`, `tcpdump`, `curl`, `ethtool`, `unshare`, `nsenter`, `python3`, and `arping`, and with unprivileged user namespaces enabled:

```bash
unshare --user --net --map-root-user -- bash tools/integration/run.sh
```

The harness checks real Linux peer traffic and leaves pcaps, decoded traces, and logs in a printed evidence directory. See [interoperability procedure and limits](docs/interoperability.md). For a sanitizer build:

```bash
cmake -S . -B build-asan -DWIRESTACK_ENABLE_SANITIZERS=ON
cmake --build build-asan -j
ctest --test-dir build-asan --output-on-failure
```

## Performance evaluation

The [benchmark record](docs/benchmark.md) covers an HTTP/1.0 response with a 12,000-byte body: five warm-ups per server, then 30 measured connections per server and scenario, using request-to-EOF latency and validated response bytes. The October 18, 2026 historical run compared WireStack with a Python application on Linux TCP under normal transfer, exact one- and two-segment loss, and reordering. Recorded normal median request latency was 0.306 ms for WireStack and 0.131 ms for the Linux baseline; under two losses it was 61.369 ms and 40.388 ms. These are historical measurements, not results from this checkout. The recorded source included uncommitted changes, and its CPU, topology, workload size, and host controls limit generalization. The linked record explains the reported byte-count discrepancy and contains the full method and results.

## Limitations

No IPv6, general routing, IPv4 fragmentation or options, TLS, or full HTTP/1.1 support. DNS is limited to A/IN queries over UDP to one configured server; it does not follow CNAMEs or cache answers. TCP has no simultaneous open or general ephemeral-port allocator, and its SACK recovery is segment-granular. The stack makes no production reliability or security guarantees.

## Repository layout

```text
include/wirestack/   public protocol and runtime headers
src/                 implementation and executable
tests/               CTest unit and packet-path tests
tools/integration/   isolated Linux interoperability harness
tools/bench/         short-transfer benchmark harness
fuzz/                optional parser fuzzers and corpora
docs/                protocol, interoperability, and benchmark notes
```

## Documentation

[Ethernet/TAP](docs/tap.md) · [ARP](docs/arp.md) · [IPv4](docs/ipv4.md) · [ICMP](docs/icmp.md) · [UDP](docs/udp.md) · [TCP](docs/tcp.md) · [DNS](docs/dns.md) · [HTTP](docs/http.md) · [Interoperability](docs/interoperability.md) · [Benchmark](docs/benchmark.md)
