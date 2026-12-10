cmake_minimum_required(VERSION 3.16)
project(PacketSniffer CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_executable(sniffer
    main.cpp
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

# ---- Browser-based GUI ------------------------------------------------------
# Reuses the protocol parsers above, plus a small HTTP server in gui/.
find_package(Threads REQUIRED)

add_executable(sniffer-gui
    gui/gui_main.cpp
    gui/http_server.cpp
    gui/capture_session.cpp
    gui/packet_decode.cpp
    ethernet.cpp
    ip.cpp
    tcp.cpp
    udp.cpp
    icmp.cpp
)

target_include_directories(sniffer-gui PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(sniffer-gui PRIVATE
    SNIFFER_WEB_DIR="${CMAKE_CURRENT_SOURCE_DIR}/gui/web")
target_compile_options(sniffer-gui PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(sniffer-gui PRIVATE pcap Threads::Threads)
