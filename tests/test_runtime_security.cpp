// Exercise main.cpp's real dispatch with captured TAP writes and no host networking.
#define main wirestack_program_main
#include "../src/main.cpp"
#undef main
#include "test_util.hpp"

namespace {
std::vector<std::vector<std::byte>> written_frames;
}
namespace wirestack {
std::variant<TapDevice, TapOpenError> TapDevice::open(std::string_view name) {
    return TapDevice(-1, std::string(name));
}
TapDevice::TapDevice(TapDevice&&) noexcept = default;
TapDevice& TapDevice::operator=(TapDevice&&) noexcept = default;
TapDevice::~TapDevice() = default;
std::variant<bool, std::string> TapDevice::waitReadable(int) { return false; }
std::variant<std::size_t, std::string> TapDevice::read(std::span<std::byte>) { return std::size_t{0}; }
std::variant<std::size_t, std::string> TapDevice::write(std::span<const std::byte> bytes) {
    written_frames.emplace_back(bytes.begin(), bytes.end());
    return bytes.size();
}
} // namespace wirestack

using namespace wirestack;
namespace {
std::vector<std::byte> bytes(std::string_view text) {
    std::vector<std::byte> result;
    for (char c : text) result.push_back(static_cast<std::byte>(c));
    return result;
}
struct Runtime {
    Ipv4Address local = *Ipv4Address::parse("10.0.0.2");
    Ipv4Address peer = *Ipv4Address::parse("10.0.0.1");
    MacAddress mac = *MacAddress::parse("02:00:00:00:00:02");
    MacAddress peer_mac = *MacAddress::parse("02:00:00:00:00:01");
    MacAddress other_mac = *MacAddress::parse("02:00:00:00:00:03");
    std::variant<TapDevice, TapOpenError> device = TapDevice::open("capture");
    ArpCache cache;
    UdpEndpointTable endpoints;
    TcpConnectionTable tcp{8080};
    std::map<TcpConnectionKey, HttpConnectionState> http;
    std::map<TcpConnectionKey, HttpClientSession> clients;
    std::optional<TcpConnectionKey> active;
    std::optional<Ipv4Address> dial;
    TapDevice& tap() { return std::get<TapDevice>(device); }
    void ipv4(std::uint8_t protocol, std::vector<std::byte> payload, MacAddress source) {
        Ipv4Packet packet;
        packet.source = peer; packet.destination = local; packet.ttl = 64;
        packet.protocol = protocol; packet.payload = std::move(payload);
        EthernetFrame frame{mac, source, 0x0800,
            std::get<std::vector<std::byte>>(serializeIpv4Packet(packet))};
        handleIpv4(tap(), local, mac, endpoints, tcp, http, clients, active,
                   nullptr, dial, active, 0, frame);
    }
    void arp(ArpPacket packet, MacAddress source, MacAddress destination) {
        EthernetFrame frame{destination, source, 0x0806, serializeArpPacket(packet)};
        handleArp(tap(), cache, local, mac, frame);
    }
    ArpPacket reply() { return {ArpOperation::Reply, peer_mac, peer, mac, local}; }
    void tcpPacket(TcpSegment segment) {
        ipv4(6, std::get<std::vector<std::byte>>(serializeTcpSegment(segment, peer, local)), peer_mac);
    }
    TcpSegment connect() {
        TcpSegment segment;
        segment.source_port = 40000; segment.destination_port = 8080;
        segment.sequence_number = 100; segment.flags.syn = true; segment.window_size = 65535;
        tcpPacket(segment);
        auto eth = std::get<EthernetFrame>(parseEthernetFrame(written_frames.back()));
        auto ip = std::get<Ipv4Packet>(parseIpv4Packet(eth.payload));
        auto synack = std::get<TcpSegment>(parseTcpSegment(ip.payload, local, peer));
        segment.flags.syn = false; segment.flags.ack = true;
        segment.sequence_number = 101; segment.acknowledgment_number = synack.sequence_number + 1;
        tcpPacket(segment);
        CHECK(tcp.stateOf({local, 8080, peer, 40000}) == TcpState::Established);
        return segment;
    }
};
void neighbors() {
    Runtime r;
    auto now = ArpClock::now();
    r.cache.insert(r.peer, r.peer_mac, now);
    r.ipv4(253, {}, r.other_mac);
    CHECK(r.cache.lookup(r.peer) == r.peer_mac);
    r.ipv4(253, {}, r.peer_mac);
    CHECK(r.cache.lookup(r.peer) == r.peer_mac);
    CHECK(!r.cache.lookup(r.peer, now + kArpEntryLifetime)); // IPv4 does not refresh expiry.
    r.cache = ArpCache{};
    r.ipv4(253, {}, r.peer_mac);
    CHECK(!r.cache.lookup(r.peer));
    // Requests are answered but cannot seed or replace authoritative mappings.
    auto request = makeArpRequest(r.peer, r.other_mac, r.local);
    r.arp(request, r.other_mac, MacAddress::kBroadcast);
    CHECK(!r.cache.lookup(r.peer));
    r.cache.insert(r.peer, r.peer_mac);
    r.arp(request, r.other_mac, MacAddress::kBroadcast);
    CHECK(r.cache.lookup(r.peer) == r.peer_mac);
    r.cache = ArpCache{};
    r.arp(r.reply(), r.peer_mac, r.mac);
    CHECK(!r.cache.lookup(r.peer));
    CHECK(!resolveNeighbor(r.tap(), r.cache, r.local, r.mac, r.peer, now));
    auto sent = std::get<EthernetFrame>(parseEthernetFrame(written_frames.back()));
    CHECK(std::get<ArpPacket>(parseArpPacket(sent.payload)).target_ip == r.peer);
    for (int variant = 0; variant < 6; ++variant) {
        auto reply = r.reply(); auto source = r.peer_mac; auto destination = r.mac;
        if (variant == 0) reply.sender_ip = *Ipv4Address::parse("10.0.0.9");
        if (variant == 1) reply.target_ip = r.peer;
        if (variant == 2) reply.target_mac = r.other_mac;
        if (variant == 3) source = r.other_mac;
        if (variant == 4) destination = MacAddress::kBroadcast;
        if (variant == 5) source = reply.sender_mac = *MacAddress::parse("01:00:00:00:00:01");
        r.arp(reply, source, destination);
        CHECK(!r.cache.lookup(r.peer));
        CHECK(r.cache.stateOf(r.peer) == ArpNeighborState::Incomplete);
    }
    r.arp(r.reply(), r.peer_mac, r.mac);
    CHECK(r.cache.lookup(r.peer) == r.peer_mac);
    auto mac = resolveNeighbor(r.tap(), r.cache, r.local, r.mac, r.peer, ArpClock::now());
    CHECK(mac == r.peer_mac);
    if (mac) sendTcpSegment(r.tap(), r.local, r.mac, r.peer, *mac, TcpSegment{});
    CHECK(std::get<EthernetFrame>(parseEthernetFrame(written_frames.back())).destination == r.peer_mac);
    r.cache.insert(r.peer, r.peer_mac, now - kArpEntryLifetime);
    CHECK(!r.cache.lookup(r.peer, now));
    CHECK(r.cache.beginResolution(r.peer, now));
    auto replacement = r.reply(); replacement.sender_mac = r.other_mac;
    r.arp(replacement, r.other_mac, r.mac);
    CHECK(r.cache.lookup(r.peer) == r.other_mac);
    r.cache = ArpCache{1};
    CHECK(r.cache.beginResolution(r.peer, now));
    CHECK(!r.cache.beginResolution(r.local, now));
    r.arp(request, r.other_mac, MacAddress::kBroadcast);
    CHECK(r.cache.stateOf(r.peer) == ArpNeighborState::Incomplete);
    CHECK(r.cache.size() == 1);
}
std::string paddedRequest() {
    std::string head = "GET / HTTP/1.0\r\nX-Pad: ";
    return head + std::string(kMaxHttpHeaderBlockLength - head.size() - 4, 'a') + "\r\n\r\n";
}
void httpCase(const std::string& input, std::size_t chunk, HttpStatus expected) {
    Runtime r;
    auto segment = r.connect();
    written_frames.clear();
    for (std::size_t offset = 0; offset < input.size(); offset += chunk) {
        segment.payload = bytes(std::string_view(input).substr(offset, chunk));
        r.tcpPacket(segment);
        segment.sequence_number += static_cast<std::uint32_t>(segment.payload.size());
    }
    std::vector<std::byte> output;
    bool fin = false;
    for (const auto& frame : written_frames) {
        auto eth = std::get<EthernetFrame>(parseEthernetFrame(frame));
        auto ip = std::get<Ipv4Packet>(parseIpv4Packet(eth.payload));
        auto tcp = std::get<TcpSegment>(parseTcpSegment(ip.payload, r.local, r.peer));
        output.insert(output.end(), tcp.payload.begin(), tcp.payload.end());
        fin = fin || tcp.flags.fin;
    }
    CHECK(output == serializeHttpResponse(expected == HttpStatus::Ok200 ? makeOkResponse() : makeBadRequestResponse()));
    CHECK(fin);
    auto key = TcpConnectionKey{r.local, 8080, r.peer, 40000};
    CHECK(r.http.at(key).buffer.size() <= kMaxHttpHeaderBlockLength);
    // Cleanup on a valid reset, using the next expected receive sequence.
    segment.payload.clear(); segment.flags.rst = true;
    r.tcpPacket(segment);
    CHECK(!r.tcp.stateOf(key));
    CHECK(r.http.empty());
}
}
int main() {
    neighbors();
    auto exact = paddedRequest();
    httpCase("GET / HTTP/1.0\r\n\r\n", 1400, HttpStatus::Ok200);
    httpCase(exact, 1400, HttpStatus::Ok200);
    // Last delivery contains both the terminator at the cap and extra bytes.
    httpCase(exact + "x", 1400, HttpStatus::BadRequest400);
    httpCase(exact + std::string(4000, 'x'), 1400, HttpStatus::BadRequest400);
    httpCase(std::string(kMaxHttpHeaderBlockLength, 'x'), 1400, HttpStatus::BadRequest400);
    httpCase("GET / HTTP/1.0\r\nX: " + std::string(9000, 'x'), 1400, HttpStatus::BadRequest400);
    // Future bytes cannot undo a response already committed by a prior delivery.
    httpCase(exact + "x", 1024, HttpStatus::Ok200);
    return test::failureCount() == 0 ? 0 : 1;
}
