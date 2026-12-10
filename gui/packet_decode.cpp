#include "packet_decode.h"

#include "ethernet.h"
#include "icmp.h"
#include "ip.h"
#include "tcp.h"
#include "udp.h"

#include <algorithm>
#include <cstdio>
#include <utility>

namespace {

// " → " in UTF-8. Kept as its own literal so the hex escape can't swallow
// following characters.
const char* const kArrow = " \xe2\x86\x92 ";

std::string hex(uint32_t value, int digits) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%0*x", digits, value);
    return buf;
}

void add_field(DecodedLayer& layer, std::string name, std::string value) {
    layer.fields.push_back({std::move(name), std::move(value)});
}

void mark_malformed(DecodedPacket& p, const std::string& what, size_t offset, size_t length) {
    p.malformed = true;
    p.info = "Malformed or truncated " + what + " header";
    DecodedLayer layer;
    layer.name = what;
    layer.summary = "malformed or truncated";
    layer.offset = offset;
    layer.length = length;
    p.layers.push_back(std::move(layer));
}

void add_payload(DecodedPacket& p, const uint8_t* frame, const uint8_t* payload, size_t length) {
    if (length == 0) {
        return;
    }
    DecodedLayer layer;
    layer.name = "Data";
    layer.summary = std::to_string(length) + " bytes";
    layer.offset = static_cast<size_t>(payload - frame);
    layer.length = length;
    add_field(layer, "Length", std::to_string(length) + " bytes");
    p.layers.push_back(std::move(layer));
}

std::string tcp_flag_names(uint16_t flags) {
    static const std::pair<uint16_t, const char*> kNames[] = {
        {tcp::SYN_FLAG, "SYN"}, {tcp::ACK_FLAG, "ACK"}, {tcp::FIN_FLAG, "FIN"},
        {tcp::RST_FLAG, "RST"}, {tcp::PSH_FLAG, "PSH"}, {tcp::URG_FLAG, "URG"},
        {tcp::ECE_FLAG, "ECE"}, {tcp::CWR_FLAG, "CWR"}, {tcp::NS_FLAG, "NS"},
    };
    std::string out;
    for (const auto& [bit, name] : kNames) {
        if (flags & bit) {
            if (!out.empty()) {
                out += ", ";
            }
            out += name;
        }
    }
    return out;
}

const char* icmp_type_name(uint8_t type, bool v6) {
    if (v6) {
        switch (type) {
        case 1:   return "Destination unreachable";
        case 2:   return "Packet too big";
        case 3:   return "Time exceeded";
        case 128: return "Echo request";
        case 129: return "Echo reply";
        case 133: return "Router solicitation";
        case 134: return "Router advertisement";
        case 135: return "Neighbor solicitation";
        case 136: return "Neighbor advertisement";
        default:  return "Other";
        }
    }
    switch (type) {
    case 0:  return "Echo reply";
    case 3:  return "Destination unreachable";
    case 5:  return "Redirect";
    case 8:  return "Echo request";
    case 11: return "Time exceeded";
    default: return "Other";
    }
}

std::string protocol_label(uint8_t proto) {
    return std::to_string(proto) + " (" + ip_protocol_name(proto) + ")";
}

void decode_transport(DecodedPacket& p, uint8_t proto, bool over_ipv6,
                      const uint8_t* frame, const uint8_t* l4, size_t l4_len) {
    const size_t offset = static_cast<size_t>(l4 - frame);

    switch (proto) {
    case kProtoTCP: {
        tcp::Packet t{};
        if (tcp::parse(l4, l4_len, t) != tcp::ParseResult::Success) {
            p.protocol = "TCP";
            mark_malformed(p, "TCP", offset, l4_len);
            return;
        }
        const std::string flags = tcp_flag_names(t.flags);

        DecodedLayer layer;
        layer.name = "Transmission Control Protocol";
        layer.summary = "Src Port: " + std::to_string(t.sourcePort) +
                        ", Dst Port: " + std::to_string(t.destinationPort) +
                        (flags.empty() ? "" : ", [" + flags + "]");
        layer.offset = offset;
        layer.length = t.headerLength;
        add_field(layer, "Source port", std::to_string(t.sourcePort));
        add_field(layer, "Destination port", std::to_string(t.destinationPort));
        add_field(layer, "Sequence number", std::to_string(t.sequenceNumber));
        add_field(layer, "Acknowledgment number", std::to_string(t.acknowledgementNumber));
        add_field(layer, "Header length", std::to_string(t.headerLength) + " bytes");
        add_field(layer, "Flags", hex(t.flags, 3) + (flags.empty() ? "" : " (" + flags + ")"));
        add_field(layer, "Window", std::to_string(t.windowSize));
        add_field(layer, "Checksum", hex(t.checksum, 4));
        add_field(layer, "Urgent pointer", std::to_string(t.urgentPointer));
        p.layers.push_back(std::move(layer));

        p.protocol = "TCP";
        p.info = std::to_string(t.sourcePort) + kArrow + std::to_string(t.destinationPort) +
                 (flags.empty() ? "" : " [" + flags + "]") +
                 " Seq=" + std::to_string(t.sequenceNumber) +
                 ((t.flags & tcp::ACK_FLAG) ? " Ack=" + std::to_string(t.acknowledgementNumber) : "") +
                 " Win=" + std::to_string(t.windowSize) +
                 " Len=" + std::to_string(t.payloadLength);
        add_payload(p, frame, t.payload, t.payloadLength);
        return;
    }
    case kProtoUDP: {
        udp::Packet u{};
        if (udp::parse(l4, l4_len, u) != udp::ParseResult::Success) {
            p.protocol = "UDP";
            mark_malformed(p, "UDP", offset, l4_len);
            return;
        }
        DecodedLayer layer;
        layer.name = "User Datagram Protocol";
        layer.summary = "Src Port: " + std::to_string(u.sourcePort) +
                        ", Dst Port: " + std::to_string(u.destinationPort);
        layer.offset = offset;
        layer.length = 8;
        add_field(layer, "Source port", std::to_string(u.sourcePort));
        add_field(layer, "Destination port", std::to_string(u.destinationPort));
        add_field(layer, "Length", std::to_string(u.length));
        add_field(layer, "Checksum", hex(u.checksum, 4));
        p.layers.push_back(std::move(layer));

        p.protocol = "UDP";
        p.info = std::to_string(u.sourcePort) + kArrow + std::to_string(u.destinationPort) +
                 " Len=" + std::to_string(u.payloadLength);
        add_payload(p, frame, u.payload, u.payloadLength);
        return;
    }
    case kProtoICMP:
    case kProtoICMPv6: {
        const bool v6 = (proto == kProtoICMPv6) || over_ipv6;
        const std::string name = v6 ? "ICMPv6" : "ICMP";
        icmp::Packet m{};
        if (icmp::parse(l4, l4_len, m) != icmp::ParseResult::Success) {
            p.protocol = name;
            mark_malformed(p, name, offset, l4_len);
            return;
        }
        const char* type_name = icmp_type_name(m.type, v6);

        DecodedLayer layer;
        layer.name = v6 ? "Internet Control Message Protocol v6"
                        : "Internet Control Message Protocol";
        layer.summary = std::string(type_name);
        layer.offset = offset;
        layer.length = 4;
        add_field(layer, "Type", std::to_string(m.type) + " (" + type_name + ")");
        add_field(layer, "Code", std::to_string(m.code));
        add_field(layer, "Checksum", hex(m.checksum, 4));
        p.layers.push_back(std::move(layer));

        p.protocol = name;
        p.info = std::string(type_name) + " (type " + std::to_string(m.type) +
                 ", code " + std::to_string(m.code) + ")";
        add_payload(p, frame, m.body, m.bodyLength);
        return;
    }
    default:
        p.info = "IP protocol " + protocol_label(proto) + ", not decoded";
        add_payload(p, frame, l4, l4_len);
        return;
    }
}

} // namespace

DecodedPacket decode_packet(const uint8_t* data, size_t caplen, uint32_t wire_len) {
    DecodedPacket p;
    p.captured_length = static_cast<uint32_t>(caplen);
    p.wire_length = wire_len;
    p.bytes.assign(data, data + caplen);
    p.protocol = "Ethernet";

    DecodedLayer frame;
    frame.name = "Frame";
    frame.summary = std::to_string(wire_len) + " bytes on wire, " +
                    std::to_string(caplen) + " bytes captured";
    frame.offset = 0;
    frame.length = caplen;
    add_field(frame, "Length on wire", std::to_string(wire_len) + " bytes");
    add_field(frame, "Captured length", std::to_string(caplen) + " bytes");
    if (caplen < wire_len) {
        add_field(frame, "Note", "capture was cut short (snaplen)");
    }
    p.layers.push_back(std::move(frame));

    EthernetHeader eth;
    if (!parse_ethernet(data, caplen, eth)) {
        mark_malformed(p, "Ethernet", 0, caplen);
        return p;
    }
    p.source = mac_to_string(eth.src);
    p.destination = mac_to_string(eth.dst);

    DecodedLayer eth_layer;
    eth_layer.name = "Ethernet II";
    eth_layer.summary = "Src: " + p.source + ", Dst: " + p.destination;
    eth_layer.offset = 0;
    eth_layer.length = eth.header_len;
    add_field(eth_layer, "Destination", p.destination);
    add_field(eth_layer, "Source", p.source);
    add_field(eth_layer, "Type", hex(eth.ethertype, 4) + " (" + ethertype_name(eth.ethertype) + ")");
    p.layers.push_back(std::move(eth_layer));

    const uint8_t* l3 = data + eth.header_len;
    const size_t l3_len = caplen - eth.header_len;

    switch (eth.ethertype) {
    case kEtherTypeIPv4: {
        p.protocol = "IPv4";
        IPv4Header ip;
        if (!parse_ipv4(l3, l3_len, ip)) {
            mark_malformed(p, "IPv4", eth.header_len, l3_len);
            return p;
        }
        p.source = ipv4_to_string(ip.src);
        p.destination = ipv4_to_string(ip.dst);

        std::string flag_text;
        if (ip.dont_fragment) flag_text += "Don't fragment";
        if (ip.more_fragments) flag_text += std::string(flag_text.empty() ? "" : ", ") + "More fragments";

        DecodedLayer layer;
        layer.name = "Internet Protocol Version 4";
        layer.summary = "Src: " + p.source + ", Dst: " + p.destination;
        layer.offset = eth.header_len;
        layer.length = ip.header_len;
        add_field(layer, "Version", std::to_string(ip.version));
        add_field(layer, "Header length", std::to_string(ip.header_len) + " bytes (" + std::to_string(ip.ihl) + ")");
        add_field(layer, "Type of service", hex(ip.tos, 2));
        add_field(layer, "Total length", std::to_string(ip.total_length));
        add_field(layer, "Identification", hex(ip.identification, 4) + " (" + std::to_string(ip.identification) + ")");
        add_field(layer, "Flags", flag_text.empty() ? "none" : flag_text);
        add_field(layer, "Fragment offset", std::to_string(ip.fragment_offset));
        add_field(layer, "Time to live", std::to_string(ip.ttl));
        add_field(layer, "Protocol", protocol_label(ip.protocol));
        add_field(layer, "Header checksum", hex(ip.checksum, 4));
        add_field(layer, "Source address", p.source);
        add_field(layer, "Destination address", p.destination);
        p.layers.push_back(std::move(layer));

        const uint8_t* l4 = l3 + ip.header_len;
        const size_t l4_len = std::min<size_t>(l3_len, ip.total_length) - ip.header_len;

        // Only the first fragment carries the transport header.
        if (ip.fragment_offset != 0) {
            p.info = "Fragmented IP packet (offset " + std::to_string(ip.fragment_offset * 8) + ")";
            add_payload(p, data, l4, l4_len);
            return p;
        }
        decode_transport(p, ip.protocol, false, data, l4, l4_len);
        return p;
    }
    case kEtherTypeIPv6: {
        p.protocol = "IPv6";
        IPv6Header ip6;
        if (!parse_ipv6(l3, l3_len, ip6)) {
            mark_malformed(p, "IPv6", eth.header_len, l3_len);
            return p;
        }
        p.source = ipv6_to_string(ip6.src);
        p.destination = ipv6_to_string(ip6.dst);

        DecodedLayer layer;
        layer.name = "Internet Protocol Version 6";
        layer.summary = "Src: " + p.source + ", Dst: " + p.destination;
        layer.offset = eth.header_len;
        layer.length = kIPv6HeaderLen;
        add_field(layer, "Version", std::to_string(ip6.version));
        add_field(layer, "Traffic class", hex(ip6.traffic_class, 2));
        add_field(layer, "Flow label", hex(ip6.flow_label, 5));
        add_field(layer, "Payload length", std::to_string(ip6.payload_length));
        add_field(layer, "Next header", protocol_label(ip6.next_header));
        add_field(layer, "Hop limit", std::to_string(ip6.hop_limit));
        add_field(layer, "Source address", p.source);
        add_field(layer, "Destination address", p.destination);
        p.layers.push_back(std::move(layer));

        const uint8_t* l4 = l3 + kIPv6HeaderLen;
        const size_t l4_len = std::min<size_t>(l3_len - kIPv6HeaderLen, ip6.payload_length);
        decode_transport(p, ip6.next_header, true, data, l4, l4_len);
        return p;
    }
    case kEtherTypeARP:
        p.protocol = "ARP";
        p.info = "ARP (not decoded)";
        add_payload(p, data, l3, l3_len);
        return p;
    default:
        p.info = "EtherType " + hex(eth.ethertype, 4) + ", not decoded";
        add_payload(p, data, l3, l3_len);
        return p;
    }
}
