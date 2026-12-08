
#include "tcp.h"
#include "udp.h"
#include "icmp.h"   
#include <iostream>
#include <cctype>

void print_payload_hex(const std::uint8_t* data, std::size_t length){
    for (std::size_t i = 0; i < length; ++i) {
        std::cout << std::hex << static_cast<int>(data[i]) << " ";
    }
    std::cout << std::dec << std::endl; // Reset to decimal output
}

void print_payload_ascii(const std::uint8_t* data, std::size_t length)
{
    for (std::size_t i = 0; i < length; ++i) {
        const unsigned char byte = data[i];

        if (std::isprint(byte)) {
            std::cout << static_cast<char>(byte);
        } else {
            std::cout << '.';
        }
    }

    std::cout << '\n';
}