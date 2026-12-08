#ifndef UDP_H
#define UDP_H

#include <cstddef>
#include <cstdint>

namespace udp {
    struct Packet {
        std::uint16_t sourcePort;
        std::uint16_t destinationPort;
        std::uint16_t length;
        std::uint16_t checksum;
        const std::uint8_t* payload;
        std::size_t payloadLength;
    };

    enum class ParseResult {Success, TooShort, InvalidLength};
    ParseResult parse(const std::uint8_t* data, std::size_t capturedLength, Packet& packet);
};
#endif