#include "capture.h"

#include <cstdlib>
#include <iostream>
#include <string>

namespace {

void print_usage(const char* prog) {
    std::cerr << "Usage:\n"
              << "  " << prog << " -l                     list interfaces\n"
              << "  " << prog << " -i <iface> [options]   live capture (needs sudo)\n"
              << "  " << prog << " -r <file>  [options]   read a .pcap file\n"
              << "Options:\n"
              << "  -c <n>        stop after n packets\n"
              << "  -f \"<bpf>\"    filter, e.g. -f \"tcp port 443\"\n";
}

} // namespace

int main(int argc, char* argv[]) {
    CaptureOptions opts;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        bool has_value = (i + 1 < argc);

        if (arg == "-l") {
            return list_devices();
        } else if (arg == "-i" && has_value) {
            opts.device = argv[++i];
        } else if (arg == "-r" && has_value) {
            opts.pcap_file = argv[++i];
        } else if (arg == "-c" && has_value) {
            opts.count = std::atoi(argv[++i]);
        } else if (arg == "-f" && has_value) {
            opts.filter = argv[++i];
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    if (opts.device.empty() && opts.pcap_file.empty()) {
        print_usage(argv[0]);
        return 1;
    }

    return run_capture(opts);
}
