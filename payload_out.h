#include "tcp.h"
#include "udp.h"
#include "icmp.h"   
#include <iostream>
#include <cctype>



void print_payload_hex(const std::uint8_t* data, std::size_t length);
void print_payload_ascii(const std::uint8_t* data, std::size_t length);