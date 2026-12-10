#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Structured version of what the CLI prints, so the GUI can show it as a
// table, a tree of layers, and a hex dump. Built by calling the same parsers
// the CLI uses (parse_ethernet, parse_ipv4, tcp::parse, ...).

struct DecodedField {
    std::string name;
    std::string value;
};

struct DecodedLayer {
    std::string name;      // e.g. "Internet Protocol Version 4"
    std::string summary;   // one line shown next to the name
    size_t offset = 0;     // where this layer's bytes start in the frame
    size_t length = 0;     // how many bytes it covers (for hex highlighting)
    std::vector<DecodedField> fields;
};

struct DecodedPacket {
    uint64_t number = 0;           // 1-based, assigned by CaptureSession
    double timestamp = 0;          // seconds since the Unix epoch
    uint32_t captured_length = 0;  // caplen
    uint32_t wire_length = 0;      // len
    std::string source;
    std::string destination;
    std::string protocol;          // highest layer decoded: "TCP", "ARP", ...
    std::string info;
    bool malformed = false;
    std::vector<DecodedLayer> layers;
    std::vector<uint8_t> bytes;    // the captured bytes, for the hex view
};

DecodedPacket decode_packet(const uint8_t* data, size_t caplen, uint32_t wire_len);
