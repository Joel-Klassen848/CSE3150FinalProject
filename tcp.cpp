#include "tcp.h"
namespace tcp{
    namespace{
       std::uint16_t readUint16(const std::uint8_t* data)
{
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[0]) << 8) |
        static_cast<std::uint16_t>(data[1]));
}

std::uint32_t readUint32(const std::uint8_t* data)
{
    return (static_cast<std::uint32_t>(data[0]) << 24) |
           (static_cast<std::uint32_t>(data[1]) << 16) |
           (static_cast<std::uint32_t>(data[2]) << 8) |
           static_cast<std::uint32_t>(data[3]);
} 
    }
    /// Parses (fills int he fileds for) a TCP packet
    ParseResult parse(const std::uint8_t* data, std::size_t capturedLength, Packet& packet){
        constexpr std::size_t MIN_HEADER_LENGTH = 20; // Minimum TCP header length in bytes
        if (capturedLength < MIN_HEADER_LENGTH) { //error if header is less than 20
            return ParseResult::TruncatedHeader;
        }
        packet.sourcePort = readUint16(data);
        packet.destinationPort = readUint16(data + 2);
        packet.sequenceNumber = readUint32(data + 4);
        packet.acknowledgementNumber = readUint32(data + 8);
        packet.headerLength =static_cast<std::uint8_t>((data[12] >> 4) * 4);
        if (packet.headerLength < MIN_HEADER_LENGTH || capturedLength < packet.headerLength) { //check that header is longer than 20, shorter than total packet length
            return ParseResult::InvalidHeaderLength;
        }
        packet.flags =static_cast<std::uint16_t>(((data[12] & 0x01) << 8) | data[13]);
        packet.windowSize = readUint16(data + 14);
        packet.checksum = readUint16(data + 16);
        packet.urgentPointer = readUint16(data + 18);
        packet.payload = data + packet.headerLength; //note that this returns the start of the data, not the data itself
        packet.payloadLength = capturedLength - packet.headerLength;
        return ParseResult::Success;
    }
}