#ifndef ICMP_H
#define ICMP_H

#include <cstddef>
#include <cstdint>

namespace icmp {

struct Packet {
    std::uint8_t type{};
    std::uint8_t code{};
    std::uint16_t checksum{};

    // Bytes after the common 4-byte ICMP header.
    // Their meaning depends on the message type.
    const std::uint8_t* body{};
    std::size_t bodyLength{};
};

enum class ParseResult {
    Success,
    TooShort
};

ParseResult parse(const std::uint8_t* data,
                  std::size_t capturedLength,
                  Packet& packet);

} // namespace icmp

#endif // ICMP_H