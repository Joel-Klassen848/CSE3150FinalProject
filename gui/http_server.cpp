#include "http_server.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

constexpr size_t kMaxHeaderBytes = 32 * 1024;

std::string to_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string trim(const std::string& s) {
    size_t b = s.find_first_not_of(" \t");
    size_t e = s.find_last_not_of(" \t\r");
    return (b == std::string::npos) ? "" : s.substr(b, e - b + 1);
}

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// "tcp%20port%2080" -> "tcp port 80"
std::string url_decode(const std::string& s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') {
            out += ' ';
        } else if (s[i] == '%' && i + 2 < s.size() &&
                   hex_value(s[i + 1]) >= 0 && hex_value(s[i + 2]) >= 0) {
            out += static_cast<char>(hex_value(s[i + 1]) * 16 + hex_value(s[i + 2]));
            i += 2;
        } else {
            out += s[i];
        }
    }
    return out;
}

void parse_query(const std::string& q, std::map<std::string, std::string>& out) {
    size_t start = 0;
    while (start <= q.size()) {
        size_t amp = q.find('&', start);
        if (amp == std::string::npos) amp = q.size();
        std::string pair = q.substr(start, amp - start);
        if (!pair.empty()) {
            size_t eq = pair.find('=');
            if (eq == std::string::npos) {
                out[url_decode(pair)] = "";
            } else {
                out[url_decode(pair.substr(0, eq))] = url_decode(pair.substr(eq + 1));
            }
        }
        start = amp + 1;
    }
}

const char* status_text(int code) {
    switch (code) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 413: return "Payload Too Large";
    default:  return "Internal Server Error";
    }
}

bool send_all(int fd, const char* data, size_t len) {
    while (len > 0) {
        ssize_t n = send(fd, data, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        data += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

void send_response(int fd, const HttpResponse& r) {
    std::string head = "HTTP/1.1 " + std::to_string(r.status) + " " + status_text(r.status) + "\r\n";
    head += "Content-Type: " + r.content_type + "\r\n";
    head += "Content-Length: " + std::to_string(r.body.size()) + "\r\n";
    head += "Cache-Control: no-store\r\n";
    head += "X-Content-Type-Options: nosniff\r\n";
    head += "Connection: close\r\n\r\n";
    if (send_all(fd, head.data(), head.size())) {
        send_all(fd, r.body.data(), r.body.size());
    }
}

void send_error(int fd, int status, const std::string& message) {
    HttpResponse r;
    r.status = status;
    r.content_type = "text/plain; charset=utf-8";
    r.body = message;
    send_response(fd, r);
}

// Reads one request. Returns 0 on success, or an HTTP status code to reply
// with on failure (-1 means the client went away; send nothing).
int read_request(int fd, size_t max_body, HttpRequest& req) {
    std::string buf;
    char chunk[8192];
    size_t header_end;

    while ((header_end = buf.find("\r\n\r\n")) == std::string::npos) {
        if (buf.size() > kMaxHeaderBytes) return 413;
        ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 408;
        if (n <= 0) return -1;
        buf.append(chunk, static_cast<size_t>(n));
    }

    // Request line: METHOD SP TARGET SP VERSION
    size_t line_end = buf.find("\r\n");
    std::string request_line = buf.substr(0, line_end);
    size_t sp1 = request_line.find(' ');
    size_t sp2 = request_line.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos) return 400;
    req.method = request_line.substr(0, sp1);
    std::string target = request_line.substr(sp1 + 1, sp2 - sp1 - 1);

    size_t qmark = target.find('?');
    req.path = url_decode(target.substr(0, qmark));
    if (qmark != std::string::npos) {
        parse_query(target.substr(qmark + 1), req.query);
    }

    // Header lines: "Name: value"
    size_t pos = line_end + 2;
    while (pos < header_end) {
        size_t eol = buf.find("\r\n", pos);
        std::string line = buf.substr(pos, eol - pos);
        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            req.headers[to_lower(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
        }
        pos = eol + 2;
    }

    size_t content_length = 0;
    auto it = req.headers.find("content-length");
    if (it != req.headers.end()) {
        char* end = nullptr;
        unsigned long long v = std::strtoull(it->second.c_str(), &end, 10);
        if (end == it->second.c_str() || *end != '\0') return 400;
        if (v > max_body) return 413;
        content_length = static_cast<size_t>(v);
    }

    req.body = buf.substr(header_end + 4);
    if (req.body.size() > content_length) {
        req.body.resize(content_length);
    }
    req.body.reserve(content_length);
    while (req.body.size() < content_length) {
        size_t want = std::min(sizeof(chunk), content_length - req.body.size());
        ssize_t n = recv(fd, chunk, want, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 408;
        if (n <= 0) return -1;
        req.body.append(chunk, static_cast<size_t>(n));
    }
    return 0;
}

} // namespace

HttpServer::~HttpServer() {
    if (listen_fd_ >= 0) {
        close(listen_fd_);
    }
}

bool HttpServer::listen(const std::string& host, uint16_t port, std::string& err) {
    listen_fd_ = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) {
        err = std::string("socket: ") + std::strerror(errno);
        return false;
    }

    // Lets you restart the server right away instead of waiting for the old
    // socket to leave TIME_WAIT.
    int yes = 1;
    setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        err = "invalid address " + host;
        return false;
    }
    if (bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        err = "bind " + host + ":" + std::to_string(port) + ": " + std::strerror(errno);
        return false;
    }
    if (::listen(listen_fd_, 16) < 0) {
        err = std::string("listen: ") + std::strerror(errno);
        return false;
    }
    return true;
}

void HttpServer::serve(const HttpHandler& handler, const std::atomic<bool>& stop) {
    while (!stop) {
        // Wait up to 250 ms for a connection so we notice `stop` promptly.
        pollfd pfd{listen_fd_, POLLIN, 0};
        if (poll(&pfd, 1, 250) <= 0) {
            continue;
        }
        int client = accept(listen_fd_, nullptr, nullptr);
        if (client < 0) {
            continue;
        }
        handle_client(client, handler);
        close(client);
    }
}

void HttpServer::handle_client(int fd, const HttpHandler& handler) {
    // Don't let a stalled client freeze the server.
    timeval tv{10, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
#endif

    HttpRequest req;
    int rc = read_request(fd, max_body_, req);
    if (rc == -1) {
        return;
    }
    if (rc != 0) {
        send_error(fd, rc, status_text(rc));
        return;
    }
    send_response(fd, handler(req));
}
