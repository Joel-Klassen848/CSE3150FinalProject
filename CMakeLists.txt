cmake_minimum_required(VERSION 3.16)
project(PacketSniffer CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_executable(sniffer
    PackerSniffer.cpp
    capture.cpp
    ethernet.cpp
    ip.cpp
    dispatcher.cpp
    tcp.cpp
    udp.cpp
    icmp.cpp
    payload_out.cpp
)

target_compile_options(sniffer PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(sniffer PRIVATE pcap)
