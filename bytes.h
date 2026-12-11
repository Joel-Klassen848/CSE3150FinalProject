#pragma once
#include <cstdint>

// Read a 16-bit big-endian value starting at p.
inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

inline uint32_t read_be32(const uint8_t* p) {
    uint32_t a = static_cast<uint32_t>(p[0]) << 24;
    uint32_t b = static_cast<uint32_t>(p[1]) << 16;
    uint32_t c = static_cast<uint32_t>(p[2]) << 8;
    uint32_t d = static_cast<uint32_t>(p[3]);

    return a | b | c | d;
}
