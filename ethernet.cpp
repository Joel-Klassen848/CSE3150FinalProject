#include "ethernet.h"
#include "bytes.h"

#include <cstdio>
#include <iostream>

// Ethernet II frame header (14 bytes):
//
//  byte:  0                 6                 12      14
//         +-----------------+-----------------+-------+---------
//         |  destination MAC|    source MAC   | type  | payload...
//         +-----------------+-----------------+-------+---------
//
// With an 802.1Q VLAN tag, the type at 12-13 is 0x8100, bytes 14-15 hold
// the tag (priority + VLAN id), and the real EtherType is at 16-17.
// The header is then 18 bytes.

bool parse_ethernet(const uint8_t* data, size_t len, EthernetHeader& out) {
    // TODO(you):
    //  1. If len < kEthHeaderLen, return false. ALWAYS check the length
    //     before reading. A truncated packet must not make you read past
    //     the buffer.
    //  2. Copy bytes 0-5 into out.dst and 6-11 into out.src
    //     (std::copy(data, data + 6, out.dst.begin()) works).
    //  3. out.ethertype = read_be16(data + 12)
    //  4. out.header_len = kEthHeaderLen
    //  5. Stretch: if ethertype == kEtherTypeVLAN, check there are at least
    //     18 bytes, read the real type from data + 16, and set header_len = 18.
    //  6. return true
    (void)data;
    (void)len;
    (void)out;
    return false;
}

std::string mac_to_string(const MacAddress& mac) {
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

const char* ethertype_name(uint16_t ethertype) {
    switch (ethertype) {
    case kEtherTypeIPv4: return "IPv4";
    case kEtherTypeIPv6: return "IPv6";
    case kEtherTypeARP:  return "ARP";
    case kEtherTypeVLAN: return "802.1Q";
    default:             return "unknown";
    }
}

void print_ethernet(const EthernetHeader& eth) {
    char type_hex[7];
    std::snprintf(type_hex, sizeof(type_hex), "0x%04x", eth.ethertype);
    std::cout << "  Ethernet " << mac_to_string(eth.src) << " -> "
              << mac_to_string(eth.dst) << "  type " << type_hex
              << " (" << ethertype_name(eth.ethertype) << ")\n";
}
