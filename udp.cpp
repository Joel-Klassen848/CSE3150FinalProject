#include "udp.h"
#include "bytes.h"
namespace udp {
    ParseResult parse(const std::uint8_t* data, std::size_t capturedLength, Packet& packet){
        constexpr std::size_t MIN_HEADER_LENGTH=8;
        if (capturedLength < MIN_HEADER_LENGTH || data==nullptr) {
            return ParseResult::TooShort;
        }
        Packet parsed{};
        parsed.sourcePort = read_be16(data);
        parsed.destinationPort = read_be16(data + 2);
        parsed.length = read_be16(data + 4);
        parsed.checksum = read_be16(data + 6);
        if (parsed.length < MIN_HEADER_LENGTH || capturedLength < parsed.length) {
            return ParseResult::InvalidLength;
        }
        if (parsed.length > capturedLength) {
            return ParseResult::TooShort;
        }
        parsed.payload = data + MIN_HEADER_LENGTH;
        parsed.payloadLength = parsed.length - MIN_HEADER_LENGTH;
        packet = parsed;
        return ParseResult::Success;
    }
}