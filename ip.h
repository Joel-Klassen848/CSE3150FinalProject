#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

constexpr size_t kIPv4MinHeaderLen = 20;
constexpr size_t kIPv6HeaderLen    = 40;

// Protocol / next-header numbers Person B will switch on.
constexpr uint8_t kProtoICMP   = 1;
constexpr uint8_t kProtoTCP    = 6;
constexpr uint8_t kProtoUDP    = 17;
constexpr uint8_t kProtoICMPv6 = 58;

struct IPv4Header {
    uint8_t  version = 0;
    uint8_t  ihl = 0;              // header length in 32-bit words
    size_t   header_len = 0;       // ihl * 4, in bytes
    uint8_t  tos = 0;              // DSCP + ECN
    uint16_t total_length = 0;     // header + payload, in bytes
    uint16_t identification = 0;
    bool     dont_fragment = false;
    bool     more_fragments = false;
    uint16_t fragment_offset = 0;  // in 8-byte units
    uint8_t  ttl = 0;
    uint8_t  protocol = 0;
    uint16_t checksum = 0;
    std::array<uint8_t, 4> src{};
    std::array<uint8_t, 4> dst{};
};

struct IPv6Header {
    uint8_t  version = 0;
    uint8_t  traffic_class = 0;
    uint32_t flow_label = 0;       // only the low 20 bits are used
    uint16_t payload_length = 0;   // bytes AFTER the 40-byte header
    uint8_t  next_header = 0;
    uint8_t  hop_limit = 0;
    std::array<uint8_t, 16> src{};
    std::array<uint8_t, 16> dst{};
};

// Return false if the header is truncated or invalid.
bool parse_ipv4(const uint8_t* data, size_t len, IPv4Header& out);
bool parse_ipv6(const uint8_t* data, size_t len, IPv6Header& out);

std::string ipv4_to_string(const std::array<uint8_t, 4>& addr);
std::string ipv6_to_string(const std::array<uint8_t, 16>& addr);
const char* ip_protocol_name(uint8_t proto);

void print_ipv4(const IPv4Header& ip);
void print_ipv6(const IPv6Header& ip);
