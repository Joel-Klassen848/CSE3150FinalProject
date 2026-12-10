#include "dispatcher.h"
#include "ip.h"
#include "tcp.h"
#include "udp.h"
#include "icmp.h"
#include "payload_out.h"
#include <iostream>
void select_payload_type(std::uint8_t protocol, const std::uint8_t* data, std::size_t length){
    switch (protocol){
        case kProtoTCP:{
            tcp::Packet packet{};
            const auto result = tcp::parse(data, length, packet);
            if (result != tcp::ParseResult::Success){
                std::cerr << "Failed to parse TCP packet: " << static_cast<int>(result) << std::endl;
                return;
            }
            std::cout<<" TCP "<< packet.sourcePort << " -> " << packet.destinationPort << std::endl;
            print_payload_hex(packet.payload, packet.payloadLength);
            break;
        }
        case kProtoUDP:{
            udp::Packet packet{};
            const auto result = udp::parse(data, length, packet);
            if (result != udp::ParseResult::Success){
                std::cerr << "Failed to parse UDP packet: " << static_cast<int>(result) << std::endl;
                return;
            }
            std::cout<<" UDP "<< packet.sourcePort << " -> " << packet.destinationPort << std::endl;
            print_payload_hex(packet.payload, packet.payloadLength);
            break;
        }
        case kProtoICMP:{
            icmp::Packet packet{};
            const auto result = icmp::parse(data, length, packet);
            if (result != icmp::ParseResult::Success){
                std::cerr << "Failed to parse ICMP packet: " << static_cast<int>(result) << std::endl;
                return;
            }
            std::cout<<" ICMP "<< packet.type << " -> " << packet.code << std::endl;
            print_payload_hex(packet.body, packet.bodyLength);
            break;
        }
        default:
            std::cerr << "Unknown transport protocol: " << static_cast<int>(protocol) << std::endl;
            break;  
    }
}