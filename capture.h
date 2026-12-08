#pragma once
#include <string>

// Everything main() collects from the command line.
struct CaptureOptions {
    std::string device;     // live interface, e.g. "en0"
    std::string pcap_file;  // if set, read this file instead of a live device
    std::string filter;     // BPF expression, e.g. "tcp port 80" (empty = none)
    int count = 0;          // packets to capture; 0 = until Ctrl-C / end of file
};

// Print every interface libpcap can see. Returns 0 on success.
int list_devices();

// Open the capture, run the loop, close it. Returns a process exit code.
int run_capture(const CaptureOptions& opts);
