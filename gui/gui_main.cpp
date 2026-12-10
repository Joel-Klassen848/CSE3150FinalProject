// Browser-based GUI for the packet sniffer.
//
// Runs a small HTTP server on localhost. The page (gui/web/index.html) calls
// the JSON API below to pick an interface or upload a .pcap file, start and
// stop captures, and fetch decoded packets.
//
//   GET  /                      the page
//   GET  /api/devices           interfaces from pcap_findalldevs
//   GET  /api/status            capture state
//   GET  /api/packets?after=N   packet summaries numbered after N
//   GET  /api/packet?n=N        one packet: layers + bytes
//   POST /api/start-live?device=en0&filter=...
//   POST /api/open-file?name=x.pcap&filter=...   (body = file contents)
//   POST /api/stop
//   POST /api/clear

#include "capture_session.h"
#include "http_server.h"

#include <pcap.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>

#ifndef SNIFFER_WEB_DIR
#define SNIFFER_WEB_DIR "gui/web"
#endif

namespace {

constexpr size_t kMaxUploadBytes = 200u * 1024 * 1024;
constexpr size_t kMaxPacketsPerPoll = 1000;

std::atomic<bool> g_stop{false};

void on_signal(int) {
    g_stop = true;
}

// ------------------------------------------------------------ JSON help ----

std::string json_str(const std::string& s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out += static_cast<char>(c);
            }
        }
    }
    out += '"';
    return out;
}

const char* json_bool(bool b) { return b ? "true" : "false"; }

HttpResponse json(std::string body, int status = 200) {
    HttpResponse r;
    r.status = status;
    r.content_type = "application/json; charset=utf-8";
    r.body = std::move(body);
    return r;
}

HttpResponse json_error(int status, const std::string& message) {
    return json("{\"error\":" + json_str(message) + "}", status);
}

std::string status_json(const CaptureStatus& s) {
    std::ostringstream o;
    o << "{\"session\":" << s.session
      << ",\"running\":" << json_bool(s.running)
      << ",\"live\":" << json_bool(s.live)
      << ",\"source\":" << json_str(s.source)
      << ",\"filter\":" << json_str(s.filter)
      << ",\"error\":" << json_str(s.error)
      << ",\"total\":" << s.total
      << ",\"stored\":" << s.stored
      << ",\"dropped\":" << s.dropped
      << ",\"root\":" << json_bool(geteuid() == 0) << "}";
    return o.str();
}

void packet_summary_json(std::ostringstream& o, const DecodedPacket& p) {
    o << "{\"n\":" << p.number
      << ",\"t\":" << std::fixed << std::setprecision(6) << p.timestamp
      << ",\"src\":" << json_str(p.source)
      << ",\"dst\":" << json_str(p.destination)
      << ",\"proto\":" << json_str(p.protocol)
      << ",\"len\":" << p.wire_length
      << ",\"info\":" << json_str(p.info)
      << ",\"bad\":" << json_bool(p.malformed) << "}";
}

std::string packet_detail_json(const DecodedPacket& p) {
    std::ostringstream o;
    o << "{\"summary\":";
    packet_summary_json(o, p);
    o << ",\"caplen\":" << p.captured_length << ",\"layers\":[";
    for (size_t i = 0; i < p.layers.size(); ++i) {
        const DecodedLayer& l = p.layers[i];
        o << (i ? "," : "") << "{\"name\":" << json_str(l.name)
          << ",\"summary\":" << json_str(l.summary)
          << ",\"offset\":" << l.offset
          << ",\"length\":" << l.length << ",\"fields\":[";
        for (size_t j = 0; j < l.fields.size(); ++j) {
            o << (j ? "," : "") << "[" << json_str(l.fields[j].name) << ","
              << json_str(l.fields[j].value) << "]";
        }
        o << "]}";
    }
    o << "],\"hex\":\"";
    static const char kDigits[] = "0123456789abcdef";
    for (uint8_t b : p.bytes) {
        o << kDigits[b >> 4] << kDigits[b & 0x0F];
    }
    o << "\"}";
    return o.str();
}

std::string devices_json() {
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_if_t* all = nullptr;
    if (pcap_findalldevs(&all, errbuf) == -1) {
        return "{\"error\":" + json_str(errbuf) + ",\"devices\":[]}";
    }
    std::ostringstream o;
    o << "{\"devices\":[";
    bool first = true;
    for (pcap_if_t* d = all; d != nullptr; d = d->next) {
        o << (first ? "" : ",") << "{\"name\":" << json_str(d->name)
          << ",\"description\":" << json_str(d->description ? d->description : "")
          << ",\"loopback\":" << json_bool(d->flags & PCAP_IF_LOOPBACK)
          << ",\"up\":" << json_bool(d->flags & PCAP_IF_UP)
          << ",\"wireless\":" << json_bool(d->flags & PCAP_IF_WIRELESS) << "}";
        first = false;
    }
    o << "]}";
    pcap_freealldevs(all);
    return o.str();
}

// ------------------------------------------------------------- helpers ----

uint64_t parse_u64(const std::map<std::string, std::string>& q, const char* key, uint64_t fallback) {
    auto it = q.find(key);
    if (it == q.end() || it->second.empty()) return fallback;
    char* end = nullptr;
    unsigned long long v = std::strtoull(it->second.c_str(), &end, 10);
    return (*end == '\0') ? v : fallback;
}

std::string param(const HttpRequest& r, const char* key) {
    auto it = r.query.find(key);
    return it == r.query.end() ? "" : it->second;
}

// Only answer requests addressed to localhost. This blocks "DNS rebinding",
// where a web page you visit points its own domain at 127.0.0.1 to read
// from local servers like this one.
bool host_allowed(const HttpRequest& r, bool any_host) {
    if (any_host) return true;
    auto it = r.headers.find("host");
    if (it == r.headers.end()) return false;
    std::string h = it->second;
    if (!h.empty() && h[0] == '[') {
        h = h.substr(0, h.find(']') + 1);
    } else {
        h = h.substr(0, h.find(':'));
    }
    return h == "localhost" || h == "127.0.0.1" || h == "[::1]";
}

bool read_file(const std::string& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

HttpResponse open_uploaded_file(CaptureSession& session, const HttpRequest& req) {
    if (req.body.empty()) {
        return json_error(400, "The uploaded file is empty");
    }
    char path[] = "/tmp/sniffer-upload-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        return json_error(500, "Couldn't create a temporary file");
    }
    size_t written = 0;
    while (written < req.body.size()) {
        ssize_t n = write(fd, req.body.data() + written, req.body.size() - written);
        if (n <= 0) break;
        written += static_cast<size_t>(n);
    }
    close(fd);
    if (written != req.body.size()) {
        unlink(path);
        return json_error(500, "Couldn't write the temporary file");
    }

    std::string name = param(req, "name");
    std::string err;
    bool ok = session.start_file(path, name.empty() ? "uploaded file" : name,
                                 param(req, "filter"), err);
    // libpcap keeps its own open file handle, so the name can go right away.
    unlink(path);
    if (!ok) {
        return json_error(400, err);
    }
    return json(status_json(session.status()));
}

HttpResponse route(CaptureSession& session, const std::string& web_dir,
                   bool any_host, const HttpRequest& req) {
    if (!host_allowed(req, any_host)) {
        return json_error(403, "Requests must be addressed to localhost");
    }

    if (req.method == "GET" && (req.path == "/" || req.path == "/index.html")) {
        HttpResponse r;
        if (!read_file(web_dir + "/index.html", r.body)) {
            return json_error(500, "Couldn't read " + web_dir + "/index.html");
        }
        r.content_type = "text/html; charset=utf-8";
        return r;
    }

    if (req.path.rfind("/api/", 0) != 0) {
        return json_error(404, "Not found");
    }

    if (req.method == "GET") {
        if (req.path == "/api/devices") return json(devices_json());
        if (req.path == "/api/status")  return json(status_json(session.status()));
        if (req.path == "/api/packets") {
            uint64_t after = parse_u64(req.query, "after", 0);
            size_t limit = static_cast<size_t>(
                std::min<uint64_t>(parse_u64(req.query, "limit", kMaxPacketsPerPoll), kMaxPacketsPerPoll));
            std::ostringstream o;
            o << "{\"packets\":[";
            bool first = true;
            uint64_t sid = session.visit_after(after, limit, [&](const DecodedPacket& p) {
                if (!first) o << ",";
                first = false;
                packet_summary_json(o, p);
            });
            o << "],\"session\":" << sid << "}";
            return json(o.str());
        }
        if (req.path == "/api/packet") {
            DecodedPacket p;
            if (!session.get_packet(parse_u64(req.query, "n", 0), p)) {
                return json_error(404, "That packet is no longer in memory");
            }
            return json(packet_detail_json(p));
        }
        return json_error(404, "Not found");
    }

    if (req.method != "POST") {
        return json_error(405, "Method not allowed");
    }
    // Browsers won't send a custom header to another site's server without
    // asking first (a CORS preflight, which we never approve), so requiring
    // one stops other web pages from starting captures behind your back.
    if (req.headers.find("x-requested-by") == req.headers.end()) {
        return json_error(403, "Missing X-Requested-By header");
    }

    if (req.path == "/api/start-live") {
        std::string device = param(req, "device");
        if (device.empty()) return json_error(400, "Choose an interface first");
        std::string err;
        if (!session.start_live(device, param(req, "filter"), err)) {
            return json_error(400, err);
        }
        return json(status_json(session.status()));
    }
    if (req.path == "/api/open-file") return open_uploaded_file(session, req);
    if (req.path == "/api/stop") {
        session.stop();
        return json(status_json(session.status()));
    }
    if (req.path == "/api/clear") {
        session.clear();
        return json(status_json(session.status()));
    }
    return json_error(404, "Not found");
}

void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog << " [--port N] [--any-host] [--web-dir DIR]\n"
              << "  --port N       port to listen on (default 8080)\n"
              << "  --any-host     accept any Host header (needed behind a\n"
              << "                 forwarded port, e.g. GitHub Codespaces)\n"
              << "  --web-dir DIR  folder containing index.html\n";
}

} // namespace

int main(int argc, char* argv[]) {
    uint16_t port = 8080;
    bool any_host = false;
    std::string web_dir = SNIFFER_WEB_DIR;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--port" && i + 1 < argc) {
            port = static_cast<uint16_t>(std::atoi(argv[++i]));
        } else if (arg == "--any-host") {
            any_host = true;
        } else if (arg == "--web-dir" && i + 1 < argc) {
            web_dir = argv[++i];
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::signal(SIGPIPE, SIG_IGN);   // a closed browser tab must not kill us

    HttpServer server(kMaxUploadBytes);
    std::string err;
    // Bind to loopback only: captured traffic shouldn't be visible to other
    // machines on the network.
    if (!server.listen("127.0.0.1", port, err)) {
        std::cerr << "Couldn't start the web server: " << err << "\n";
        return 1;
    }

    std::cout << "Packet sniffer GUI running at  http://localhost:" << port << "\n";
    if (geteuid() != 0) {
        std::cout << "Not running as root. Opening .pcap files works; if live capture\n"
                  << "says permission denied, restart with  sudo " << argv[0] << "\n";
    }
    std::cout << "Press Ctrl-C to quit.\n" << std::flush;

    CaptureSession session;
    server.serve([&](const HttpRequest& req) { return route(session, web_dir, any_host, req); },
                 g_stop);

    session.stop();
    std::cout << "\nStopped.\n";
    return 0;
}
