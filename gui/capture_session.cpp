#include "capture_session.h"

#include <algorithm>

namespace {

std::string activate_error(pcap_t* h, int rc, const std::string& device) {
    switch (rc) {
    case PCAP_ERROR_PERM_DENIED:
        return "Permission denied opening " + device +
               ". Live capture needs root: restart with  sudo ./build/sniffer-gui";
    case PCAP_ERROR_NO_SUCH_DEVICE:
        return "No such interface: " + device;
    case PCAP_ERROR_IFACE_NOT_UP:
        return "Interface " + device + " is down";
    default:
        return std::string("Couldn't open ") + device + ": " + pcap_geterr(h);
    }
}

bool by_number(const DecodedPacket& p, uint64_t n) { return p.number < n; }

} // namespace

CaptureSession::~CaptureSession() {
    stop();
}

bool CaptureSession::start_live(const std::string& device, const std::string& filter,
                                std::string& err) {
    stop();

    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t* h = pcap_create(device.c_str(), errbuf);
    if (h == nullptr) {
        err = errbuf;
        return false;
    }
    // pcap_create + pcap_activate is the long form of pcap_open_live. It lets
    // us turn on immediate mode, so packets reach the UI as they arrive
    // instead of in batches.
    pcap_set_snaplen(h, 65535);
    pcap_set_promisc(h, 1);
    pcap_set_timeout(h, 250);
    pcap_set_immediate_mode(h, 1);

    int rc = pcap_activate(h);
    if (rc < 0) {
        err = activate_error(h, rc, device);
        pcap_close(h);
        return false;
    }
    return begin(h, device, filter, true, err);
}

bool CaptureSession::start_file(const std::string& path, const std::string& label,
                                const std::string& filter, std::string& err) {
    stop();

    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t* h = pcap_open_offline(path.c_str(), errbuf);
    if (h == nullptr) {
        err = errbuf;
        return false;
    }
    return begin(h, label, filter, false, err);
}

bool CaptureSession::begin(pcap_t* h, const std::string& source, const std::string& filter,
                           bool live, std::string& err) {
    int dlt = pcap_datalink(h);
    if (dlt != DLT_EN10MB) {
        const char* name = pcap_datalink_val_to_name(dlt);
        err = "Unsupported link type " + std::string(name ? name : std::to_string(dlt)) +
              " on " + source + ". Only Ethernet is decoded.";
        pcap_close(h);
        return false;
    }

    if (!filter.empty()) {
        bpf_program prog;
        if (pcap_compile(h, &prog, filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) == -1) {
            err = "Bad capture filter '" + filter + "': " + pcap_geterr(h);
            pcap_close(h);
            return false;
        }
        if (pcap_setfilter(h, &prog) == -1) {
            err = "Couldn't apply filter '" + filter + "': " + pcap_geterr(h);
            pcap_freecode(&prog);
            pcap_close(h);
            return false;
        }
        pcap_freecode(&prog);
    }

    {
        std::lock_guard<std::mutex> lock(mu_);
        handle_ = h;
        running_ = true;
        live_ = live;
        ++session_;
        next_number_ = 1;
        dropped_ = 0;
        source_ = source;
        filter_ = filter;
        error_.clear();
        packets_.clear();
    }
    stop_requested_ = false;
    thread_ = std::thread(&CaptureSession::run, this, h);
    return true;
}

void CaptureSession::stop() {
    stop_requested_ = true;
    {
        // The thread clears handle_ under the lock before closing it, so the
        // handle is still valid here if it's non-null.
        std::lock_guard<std::mutex> lock(mu_);
        if (handle_ != nullptr) {
            pcap_breakloop(handle_);
        }
    }
    if (thread_.joinable()) {
        thread_.join();
    }
}

void CaptureSession::clear() {
    std::lock_guard<std::mutex> lock(mu_);
    packets_.clear();   // numbering keeps going so the UI never sees a reused number
}

void CaptureSession::run(pcap_t* h) {
    bool live;
    {
        std::lock_guard<std::mutex> lock(mu_);
        live = live_;
    }

    while (!stop_requested_) {
        int rc = pcap_dispatch(h, -1, &CaptureSession::on_packet,
                               reinterpret_cast<u_char*>(this));
        if (rc == PCAP_ERROR_BREAK) {
            break;   // stop() called pcap_breakloop
        }
        if (rc == PCAP_ERROR) {
            std::lock_guard<std::mutex> lock(mu_);
            error_ = pcap_geterr(h);
            break;
        }
        if (!live && rc == 0) {
            break;   // end of file
        }
        if (live) {
            pcap_stat st;
            if (pcap_stats(h, &st) == 0) {
                std::lock_guard<std::mutex> lock(mu_);
                dropped_ = st.ps_drop;
            }
        }
    }

    {
        std::lock_guard<std::mutex> lock(mu_);
        handle_ = nullptr;
        running_ = false;
    }
    pcap_close(h);
}

void CaptureSession::on_packet(u_char* user, const pcap_pkthdr* hdr, const u_char* bytes) {
    auto* self = reinterpret_cast<CaptureSession*>(user);

    // Decode outside the lock so the HTTP thread isn't blocked by parsing.
    DecodedPacket p = decode_packet(bytes, hdr->caplen, hdr->len);
    p.timestamp = static_cast<double>(hdr->ts.tv_sec) +
                  static_cast<double>(hdr->ts.tv_usec) / 1e6;

    std::lock_guard<std::mutex> lock(self->mu_);
    p.number = self->next_number_++;
    self->packets_.push_back(std::move(p));
    if (self->packets_.size() > kMaxStoredPackets) {
        self->packets_.pop_front();
    }
}

CaptureStatus CaptureSession::status() {
    std::lock_guard<std::mutex> lock(mu_);
    CaptureStatus s;
    s.session = session_;
    s.running = running_;
    s.live = live_;
    s.source = source_;
    s.filter = filter_;
    s.error = error_;
    s.total = next_number_ - 1;
    s.stored = packets_.size();
    s.dropped = dropped_;
    return s;
}

uint64_t CaptureSession::visit_after(uint64_t after, size_t max,
                                     const std::function<void(const DecodedPacket&)>& fn) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = std::lower_bound(packets_.begin(), packets_.end(), after + 1, by_number);
    for (size_t n = 0; it != packets_.end() && n < max; ++it, ++n) {
        fn(*it);
    }
    return session_;
}

bool CaptureSession::get_packet(uint64_t number, DecodedPacket& out) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = std::lower_bound(packets_.begin(), packets_.end(), number, by_number);
    if (it == packets_.end() || it->number != number) {
        return false;
    }
    out = *it;
    return true;
}
