#include "capture.h"
#include "ethernet.h"
#include "ip.h"

#include <pcap.h>
#include <csignal>
#include <cstdint>
#include <iostream>

namespace {

// The SIGINT handler needs the handle, and signal handlers can't take extra
// arguments, so it lives in a file-level variable.
pcap_t* g_handle = nullptr;

// Passed to the callback through pcap_loop's `user` pointer.
struct CaptureState {
    unsigned long packet_count = 0;
};

void handle_sigint(int /*signum*/) {
    // TODO(you): stop the capture loop so run_capture can clean up.
    // Only a few functions are safe to call inside a signal handler. libpcap
    // provides one for exactly this case. Which one is it?
}

// Walks the layers of one packet. `data` points at the first byte of the
// Ethernet header, and `len` is how many bytes are actually available.
void handle_packet(const uint8_t* data, size_t len) {
    EthernetHeader eth;
    if (!parse_ethernet(data, len, eth)) {
        std::cout << "  [truncated or invalid Ethernet header]\n";
        return;
    }
    print_ethernet(eth);

    const uint8_t* l3 = data + eth.header_len;
    size_t l3_len = len - eth.header_len;

    switch (eth.ethertype) {
    case kEtherTypeIPv4: {
        IPv4Header ip;
        if (!parse_ipv4(l3, l3_len, ip)) {
            std::cout << "  [invalid IPv4 header]\n";
            return;
        }
        print_ipv4(ip);

        const uint8_t* l4 = l3 + ip.header_len;
        // TODO(you): is this the right payload length? Short Ethernet frames
        // get padded to 60 bytes, so l3_len can be larger than the IP
        // packet. Which IPv4 header field tells you the real size?
        size_t l4_len = l3_len - ip.header_len;

        // Hand-off point to Person B's transport layer, for example:
        // handle_transport(ip.protocol, l4, l4_len);
        (void)l4;
        (void)l4_len;
        break;
    }
    case kEtherTypeIPv6: {
        IPv6Header ip6;
        if (!parse_ipv6(l3, l3_len, ip6)) {
            std::cout << "  [invalid IPv6 header]\n";
            return;
        }
        print_ipv6(ip6);
        // Hand-off point to Person B, as above. The IPv6 header is always
        // 40 bytes, and payload_length is the size of everything after it.
        break;
    }
    default:
        // ARP and others: not handled yet.
        break;
    }
}

// libpcap calls this once per packet.
void packet_callback(u_char* user, const pcap_pkthdr* h, const u_char* bytes) {
    auto* state = reinterpret_cast<CaptureState*>(user);
    ++state->packet_count;

    std::cout << "packet " << state->packet_count
              << ": caplen=" << h->caplen << " len=" << h->len << "\n";

    // TODO(you): which length is safe to give the parser, h->caplen or
    // h->len? Parsers must never read past the bytes that were actually
    // captured. (While this is 0, every packet reports a truncated header.)
    size_t usable = 0;

    handle_packet(bytes, usable);
}

} // namespace

int list_devices() {
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_if_t* alldevs = nullptr;

    int rc = pcap_findalldevs(&alldevs, errbuf); // get device list

    if (rc == -1) {     
        std::cerr << "pcap_findalldevs failed: " << errbuf << "\n";
        return 1;
    }

    // visit every device and print description
    for (pcap_if_t* d = alldevs; d != nullptr; d = d->next)
    {
        std::cout << d->name << std::endl;
        if (d->description != nullptr)
        {
            std::cout << d->description << std::endl;
        }
    }
    
    pcap_freealldevs(alldevs); // free devices

    return 0;
}

int run_capture(const CaptureOptions& opts) {
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t* handle = nullptr;

    if (!opts.pcap_file.empty()) {
        // TODO(you): open opts.pcap_file with pcap_open_offline.
        // (.c_str() turns a std::string into the const char* it wants.)
    } else {
        // TODO(you): open opts.device with pcap_open_live.
        // Arguments: device, snaplen (max bytes per packet, e.g. 65535),
        // promiscuous (1/0), read timeout in ms (e.g. 1000), errbuf.
    }

    if (handle == nullptr) {
        std::cerr << "Couldn't open capture: " << errbuf << "\n";
        return 2;
    }

    // TODO(you): check pcap_datalink(handle). The parsers assume Ethernet
    // (DLT_EN10MB). If it's anything else, print an error, pcap_close the
    // handle and return 2. (Try `-i lo0` later to see why this matters.)

    if (!opts.filter.empty()) {
        // TODO(you): apply the BPF filter.
        //  1. bpf_program prog;
        //  2. pcap_compile(handle, &prog, opts.filter.c_str(), 1, PCAP_NETMASK_UNKNOWN)
        //  3. pcap_setfilter(handle, &prog)
        //  4. pcap_freecode(&prog)
        // Both calls return -1 on failure; pcap_geterr(handle) gives the
        // message. On failure, close the handle and return 2.
    }

    g_handle = handle;
    std::signal(SIGINT, handle_sigint);

    CaptureState state;

    // TODO(you): run the loop.
    //   int rc = pcap_loop(handle, opts.count, packet_callback,
    //                      reinterpret_cast<u_char*>(&state));
    // rc == -1 means an error (print pcap_geterr(handle)).
    // rc == -2 means pcap_breakloop stopped it (Ctrl-C).
    // rc == 0  means count reached or end of file.

    std::cout << "\nCaptured " << state.packet_count << " packets\n";

    g_handle = nullptr;
    pcap_close(handle);
    return 0;
}
