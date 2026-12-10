#pragma once
#include <cstddef>
#include <cstdint>

void select_payload_type(std::uint8_t protocol, const std::uint8_t* data, std::size_t capturedLength);
