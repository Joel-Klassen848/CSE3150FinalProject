#ifndef TCP_H
#define TCP_H

#include <cstddef>
#include <cstdint>

namespace tcp{
    //initialize all flags
    constexpr std::uint16_t NS_FLAG  = 0x0100;
    constexpr std::uint16_t CWR_FLAG = 0x0080;
    constexpr std::uint16_t ECE_FLAG = 0x0040;
    constexpr std::uint16_t URG_FLAG = 0x0020;
    constexpr std::uint16_t ACK_FLAG = 0x0010;
    constexpr std::uint16_t PSH_FLAG = 0x0008;
    constexpr std::uint16_t RST_FLAG = 0x0004;
    constexpr std::uint16_t SYN_FLAG = 0x0002;
    constexpr std::uint16_t FIN_FLAG = 0x0001;

    struct Packet {
        std::uint16_t sourcePort;
        std::uint16_t destinationPort;

        std::uint32_t sequenceNumber;
        std::uint32_t acknowledgementNumber;

        std::uint8_t headerLength;
        std::uint16_t flags;
        std::uint16_t windowSize;
        std::uint16_t checksum;
        std::uint16_t urgentPointer;

        const std::uint8_t* payload;
        std::size_t payloadLength;
    };
    //we return parseResult to indicate the error, instead of just true and false
    enum class ParseResult {Success, TruncatedHeader, InvalidHeaderLength};
    //parse function is in the class, so it has acess to these return values.
    ParseResult parse(const std::uint8_t* data, std::size_t capturedLength, Packet& packet);

}

#endif // TCP_H