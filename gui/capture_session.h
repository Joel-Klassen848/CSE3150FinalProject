#pragma once
#include "packet_decode.h"

#include <pcap.h>

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

struct CaptureStatus {
    uint64_t session = 0;     // changes every time a new capture starts
    bool running = false;
    bool live = false;
    std::string source;       // interface name or file name
    std::string filter;
    std::string error;        // set if the capture stopped because of an error
    uint64_t total = 0;       // packets seen in this session
    uint64_t stored = 0;      // packets still held in memory
    unsigned dropped = 0;     // packets the kernel dropped (live only)
};

// Runs one capture at a time on a background thread and keeps the decoded
// packets in memory for the web UI to fetch. All public methods are safe to
// call from the HTTP thread while the capture thread is running.
class CaptureSession {
public:
    CaptureSession() = default;
    ~CaptureSession();
    CaptureSession(const CaptureSession&) = delete;
    CaptureSession& operator=(const CaptureSession&) = delete;

    bool start_live(const std::string& device, const std::string& filter, std::string& err);
    bool start_file(const std::string& path, const std::string& label,
                    const std::string& filter, std::string& err);
    void stop();
    void clear();

    CaptureStatus status();

    // Calls fn for up to `max` packets numbered after `after`, in order.
    // Returns the session id so the caller can tell if a new capture began.
    uint64_t visit_after(uint64_t after, size_t max,
                         const std::function<void(const DecodedPacket&)>& fn);

    bool get_packet(uint64_t number, DecodedPacket& out);

private:
    static constexpr size_t kMaxStoredPackets = 20000;

    bool begin(pcap_t* handle, const std::string& source, const std::string& filter,
               bool live, std::string& err);
    void run(pcap_t* handle);
    static void on_packet(u_char* user, const pcap_pkthdr* hdr, const u_char* bytes);

    std::mutex mu_;
    std::thread thread_;
    std::atomic<bool> stop_requested_{false};

    // Everything below is guarded by mu_.
    pcap_t* handle_ = nullptr;   // non-null only while the thread owns an open handle
    bool running_ = false;
    bool live_ = false;
    uint64_t session_ = 0;
    uint64_t next_number_ = 1;
    unsigned dropped_ = 0;
    std::string source_;
    std::string filter_;
    std::string error_;
    std::deque<DecodedPacket> packets_;
};
