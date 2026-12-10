#include "ip.h"
#include "bytes.h"
#include <algorithm>
#include <arpa/inet.h>   // inet_ntop, for printing addresses only
#include <sys/socket.h>  // AF_INET, AF_INET6
#include <iostream>

// ---------------------------------------------------------------- IPv4 ----
//
//  0                   1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +-------+-------+---------------+-------------------------------+
// |Version|  IHL  |      TOS      |          Total Length         |  bytes 0-3
// +-------+-------+---------------+-----+-------------------------+
// |         Identification        |Flags|     Fragment Offset     |  bytes 4-7
// +---------------+---------------+-----+-------------------------+
// |      TTL      |   Protocol    |        Header Checksum        |  bytes 8-11
// +---------------+---------------+-------------------------------+
// |                       Source Address                          |  bytes 12-15
// +---------------------------------------------------------------+
// |                    Destination Address                        |  bytes 16-19
// +---------------------------------------------------------------+
// |                 Options (if IHL > 5) ...                      |
//
// Flags (top 3 bits of bytes 6-7): reserved, DF (0x4000), MF (0x2000).
// Fragment offset is the low 13 bits (mask 0x1FFF).

bool parse_ipv4(const uint8_t* data, size_t len, IPv4Header& out) {
    if (len < kIPv4MinHeaderLen) { return false; }
    
    out.version = data[0] >> 4;
    if (out.version != 4) { return false; }
    
    out.ihl = data[0] & 0x0F;
    out.header_len = out.ihl * 4;
    if (out.ihl < 5 || out.header_len > len) { return false; }

    out.tos = data[1];
    out.total_length = read_be16(data + 2);
    if (out.total_length < out.header_len) { return false; }

    uint16_t frag = read_be16(data + 6);
    out.dont_fragment = (frag & 0x4000) != 0;
    out.more_fragments = (frag & 0x2000) != 0;
    out.fragment_offset = frag & 0x1FFF;

    out.ttl = data[8];
    out.protocol = data[9];
    out.checksum = read_be16(data + 10);

    std::copy(data+12, data+16, out.src.begin());
    std::copy(data+16, data+20, out.dst.begin());    

    return true;



}

// ---------------------------------------------------------------- IPv6 ----
//
// Fixed 40-byte header:
//   bytes 0-3   version (4 bits) | traffic class (8) | flow label (20)
//   bytes 4-5   payload length
//   byte  6     next header  (same numbers as IPv4 protocol: 6=TCP, 17=UDP...)
//   byte  7     hop limit
//   bytes 8-23  source address
//   bytes 24-39 destination address

bool parse_ipv6(const uint8_t* data, size_t len, IPv6Header& out) {
    // The IPv6 header has a fixed size, so one length check covers every
    // read below. (IPv4 needed more checks because of its variable IHL.)
    if (len < kIPv6HeaderLen)
    {
        return false;
    }

    // The first 32 bits pack three fields that don't line up with byte
    // boundaries, so read them as one number and pull them apart:
    //   [ version:4 | traffic class:8 | flow label:20 ]
    uint32_t first = read_be32(data);
    out.version       = static_cast<uint8_t>(first >> 28);
    out.traffic_class = static_cast<uint8_t>((first >> 20) & 0xFF);
    out.flow_label    = first & 0x000FFFFF;
    if (out.version != 6) { return false; }

    out.payload_length = read_be16(data + 4);
    out.next_header    = data[6];
    out.hop_limit      = data[7];

    std::copy(data + 8,  data + 24, out.src.begin());
    std::copy(data + 24, data + 40, out.dst.begin());

    // Not handled: next_header can name an extension header (0 hop-by-hop,
    // 43 routing, 44 fragment, 60 destination options) instead of TCP/UDP.
    // Those packets are passed on as-is, and the dispatcher reports an
    // unknown protocol.
    return true;
}

// ------------------------------------------------------------- helpers ----

std::string ipv4_to_string(const std::array<uint8_t, 4>& addr) {
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, addr.data(), buf, sizeof(buf));
    return buf;
}

std::string ipv6_to_string(const std::array<uint8_t, 16>& addr) {
    char buf[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, addr.data(), buf, sizeof(buf));
    return buf;
}

const char* ip_protocol_name(uint8_t proto) {
    switch (proto) {
    case kProtoICMP:   return "ICMP";
    case kProtoTCP:    return "TCP";
    case kProtoUDP:    return "UDP";
    case kProtoICMPv6: return "ICMPv6";
    default:           return "other";
    }
}

void print_ipv4(const IPv4Header& ip) {
    std::cout << "  IPv4 " << ipv4_to_string(ip.src) << " -> "
              << ipv4_to_string(ip.dst)
              << "  proto " << int(ip.protocol) << " (" << ip_protocol_name(ip.protocol) << ")"
              << "  ttl " << int(ip.ttl)
              << "  len " << ip.total_length
              << "  hdr " << ip.header_len
              << (ip.dont_fragment ? "  DF" : "")
              << (ip.more_fragments ? "  MF" : "") << "\n";
}

void print_ipv6(const IPv6Header& ip) {
    std::cout << "  IPv6 " << ipv6_to_string(ip.src) << " -> "
              << ipv6_to_string(ip.dst)
              << "  next " << int(ip.next_header) << " (" << ip_protocol_name(ip.next_header) << ")"
              << "  hop " << int(ip.hop_limit)
              << "  payload " << ip.payload_length << "\n";
}
