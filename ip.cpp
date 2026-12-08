#include "ip.h"
#include "bytes.h"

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
    // TODO(you): fill in `out` and validate. Suggested order:
    //  1. len < kIPv4MinHeaderLen -> false
    //  2. version = high nibble of data[0]   (data[0] >> 4). Must be 4.
    //     ihl     = low nibble of data[0]    (data[0] & 0x0F)
    //  3. header_len = ihl * 4. Reject if ihl < 5, or if header_len > len.
    //     (Why does ihl < 5 have to be rejected? What would a header_len
    //     of 0 do to the caller's pointer math?)
    //  4. tos = data[1], total_length = read_be16(data + 2).
    //     Reject if total_length < header_len.
    //  5. identification = read_be16(data + 4)
    //     Read the 16 bits at data + 6 once, then mask out DF, MF and
    //     fragment_offset using the masks above.
    //  6. ttl = data[8], protocol = data[9], checksum = read_be16(data + 10)
    //  7. Copy src from data + 12 and dst from data + 16 (4 bytes each).
    //  8. return true
    //
    // Stretch: verify the header checksum (RFC 1071). Add up the header as
    // 16-bit words with the checksum field included, fold the carries back
    // in, then take the one's complement. A valid header gives 0.
    (void)data;
    (void)len;
    (void)out;
    return false;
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
    // TODO(you):
    //  1. len < kIPv6HeaderLen -> false
    //  2. uint32_t first = read_be32(data)   (finish read_be32 in bytes.h!)
    //     version       = first >> 28            (must be 6)
    //     traffic_class = (first >> 20) & 0xFF
    //     flow_label    = first & 0x000FFFFF
    //  3. payload_length = read_be16(data + 4), next_header = data[6],
    //     hop_limit = data[7]
    //  4. Copy src (data + 8) and dst (data + 24), 16 bytes each.
    //  5. return true
    //
    // Stretch: next_header can name an extension header (0 hop-by-hop,
    // 43 routing, 44 fragment, 60 dest options) instead of TCP or UDP.
    // Walking that chain to find the real transport protocol is a good
    // later step.
    (void)data;
    (void)len;
    (void)out;
    return false;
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
