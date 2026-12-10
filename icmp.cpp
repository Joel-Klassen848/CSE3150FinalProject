#include "icmp.h"
#include "bytes.h"
namespace icmp{
    //some limitations: does not detect difference between icmpv4 and icmpv6, and returns the whole body without decoding message specific fields
    ParseResult parse(const std::uint8_t* data, std::size_t capturedLength, Packet& packet){
        constexpr std::size_t MIN_HEADER_LENGTH=4;
        if (capturedLength < MIN_HEADER_LENGTH || data==nullptr) {
            return ParseResult::TooShort;
        }
        Packet parsed{};
        parsed.type = data[0];
        parsed.code = data[1];
        parsed.checksum = read_be16(data + 2);
        parsed.body = data + MIN_HEADER_LENGTH;
        parsed.bodyLength = capturedLength - MIN_HEADER_LENGTH;
        packet = parsed;
        return ParseResult::Success;
    }
}