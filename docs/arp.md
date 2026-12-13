# ARP

## Supported form

Only the Ethernet + IPv4 ARP packet form: hardware type 1 (Ethernet),
protocol type 0x0800 (IPv4), hardware size 6, protocol size 4. Any other
combination is a well-formed-but-unsupported packet (`ArpParseError`), not a
crash and not silently reinterpreted.

The parser accepts payloads of 28 bytes or more — Ethernet may pad a short
ARP frame up to the interface's minimum frame size, and the extra bytes are
not part of the logical ARP packet.

## Local IP/MAC configuration

Wirestack takes its IPv4 address and MAC address as command-line arguments:

```bash
sudo ./build/wirestack wire0 10.0.0.2 02:00:00:00:00:02
```

There is no default — both must be given explicitly.

## Request/reply flow

Only a reply to an outstanding resolution can create or replace a cache
mapping. The Ethernet destination and ARP target IP/MAC must identify the
local endpoint, the Ethernet source must match the ARP sender MAC, and the
sender MAC must be nonzero and unicast. The sender IP must have an
`Incomplete` entry. Unsolicited replies are ignored.

Requests targeting the local IP are answered using the requesting frame's
address, but their sender fields never populate or refresh the cache. After
answering a request with a nonzero sender IP, WireStack starts an independent
ARP resolution if necessary. This prepares neighbor state for later TCP
retransmissions without trusting request fields as a completed resolution.
Requests for other IPs receive no reply. IPv4 reception neither creates,
replaces, nor refreshes mappings, including an existing matching mapping.

Outbound active TCP, DNS, and timer-driven TCP sends use the same bounded
resolution cache. Immediate responses use the received frame's source MAC.
There is no separate queued-packet buffer in ARP: TCP retains retransmission
state, and active-open/DNS startup waits for resolution. A timer retry without
a mapping starts resolution but consumes its existing retry attempt.

The cache holds at most 256 entries by default. Resolved and failed entries
expire after five minutes. Resolution sends at most three requests, one
second apart. Pending entries cannot be evicted to make room for another
resolution. A matching reply completes the pending entry; expiry permits a
fresh resolution and a changed MAC.

This is an acceptance policy, not authentication. A LAN attacker can forge a
matching reply during an outstanding resolution, induce bounded resolution
work through requests, or send forged traffic that receives immediate replies.
This correction prevents passive cache poisoning from IPv4 and ARP requests;
it does not eliminate LAN spoofing.

## Testing

Manual, since opening a TAP device requires `CAP_NET_ADMIN`:

```bash
# terminal 1
sudo ./build/wirestack wire0 10.0.0.2 02:00:00:00:00:02

# terminal 2
sudo ip addr add 10.0.0.1/24 dev wire0
sudo ip link set wire0 up
sudo ip neigh del 10.0.0.2 dev wire0 2>/dev/null || true

# terminal 3
sudo tcpdump -eni wire0 arp

# terminal 4
ping -c1 10.0.0.2
```

Expected `tcpdump` output:

```text
ARP, Request who-has 10.0.0.2 tell 10.0.0.1
ARP, Reply 10.0.0.2 is-at 02:00:00:00:00:02
```

Then:

```bash
ip neigh show 10.0.0.2 dev wire0
```

should show `02:00:00:00:00:02` (state may be `REACHABLE`, `STALE`, or
`DELAY` depending on timing — the mapping is what matters).

`ping` should also receive an ICMP Echo Reply. The capture may include
WireStack's own ARP request and the host's reply.

To confirm Wirestack does not answer for addresses it doesn't own, request
another address in the subnet (e.g. `arping -I wire0 10.0.0.99` if
available, or any other neighbor-discovery trigger) and confirm no reply
appears in `tcpdump`.

## Limitations

- No cryptographic neighbor authentication or protection against forged replies
  that match a pending resolution.
- No routing table or next-hop gateway selection; single interface only.
- Gratuitous ARP cannot replace a mapping.

Deterministic cache tests cover expiry, retry bounds, and capacity.
`test_runtime_security` exercises the actual runtime handlers with captured
TAP writes, including poisoning attempts, invalid replies, re-resolution, and
resolved outbound addressing. Real Linux interoperability remains a separate
qualification step; see [M0 qualification](engineering/m0-qualification.md).
