#pragma once
#include <cstdint>

// Network protocols send multi-byte numbers in big-endian ("network byte
// order"): most significant byte first. Your Mac is little-endian, so you
// can't just cast the bytes to uint16_t* and read it.
//
// Building the number from individual bytes with shifts also avoids a second
// problem: a raw packet pointer may not be aligned for uint16_t/uint32_t,
// and casting it to one is undefined behavior.

// Read a 16-bit big-endian value starting at p.
inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

// TODO(you): read a 32-bit big-endian value starting at p.
// Same idea as read_be16, but with four bytes. Cast each byte to uint32_t
// BEFORE shifting it left by 24. Why? (Hint: what type is p[0] promoted to?)
inline uint32_t read_be32(const uint8_t* p) {
    (void)p;
    return 0;
}
