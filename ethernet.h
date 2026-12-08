#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

// Constants use a k prefix because system headers already define macros
// named ETHERTYPE_IP, ETHERTYPE_IPV6, and so on.
constexpr size_t   kEthHeaderLen   = 14;
constexpr uint16_t kEtherTypeIPv4  = 0x0800;
constexpr uint16_t kEtherTypeARP   = 0x0806;
constexpr uint16_t kEtherTypeVLAN  = 0x8100;
constexpr uint16_t kEtherTypeIPv6  = 0x86DD;

using MacAddress = std::array<uint8_t, 6>;

// Parsed fields, in host byte order. We copy values out of the packet
// instead of overlaying a struct on the raw bytes.
struct EthernetHeader {
    MacAddress dst{};
    MacAddress src{};
    uint16_t ethertype = 0;   // after any VLAN tag: the real payload type
    size_t header_len = 0;    // 14, or 18 with a VLAN tag
};

// Returns false if `len` is too short for a full header.
bool parse_ethernet(const uint8_t* data, size_t len, EthernetHeader& out);

std::string mac_to_string(const MacAddress& mac);
const char* ethertype_name(uint16_t ethertype);
void print_ethernet(const EthernetHeader& eth);
