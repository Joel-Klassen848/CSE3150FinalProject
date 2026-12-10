#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>

// A deliberately small HTTP/1.1 server built on plain BSD sockets (the same
// socket/bind/listen/accept calls as Beej's guide). It handles one request
// per connection, one connection at a time, which is plenty for a single
// browser tab talking to localhost.

struct HttpRequest {
    std::string method;                          // "GET", "POST"
    std::string path;                            // "/api/status"
    std::map<std::string, std::string> query;    // ?after=10 -> {"after","10"}
    std::map<std::string, std::string> headers;  // names are lower-cased
    std::string body;
};

struct HttpResponse {
    int status = 200;
    std::string content_type = "application/json";
    std::string body;
};

using HttpHandler = std::function<HttpResponse(const HttpRequest&)>;

class HttpServer {
public:
    explicit HttpServer(size_t max_body_bytes) : max_body_(max_body_bytes) {}
    ~HttpServer();
    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    // Binds to host:port (e.g. "127.0.0.1", 8080). Returns false and fills
    // err on failure.
    bool listen(const std::string& host, uint16_t port, std::string& err);

    // Accepts and answers requests until `stop` becomes true.
    void serve(const HttpHandler& handler, const std::atomic<bool>& stop);

private:
    void handle_client(int fd, const HttpHandler& handler);

    int listen_fd_ = -1;
    size_t max_body_;
};
