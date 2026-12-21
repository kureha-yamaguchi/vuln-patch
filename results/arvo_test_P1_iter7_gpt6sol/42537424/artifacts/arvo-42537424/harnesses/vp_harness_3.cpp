#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <vector>

struct llama_model * llama_load_model_from_url(
    const char * model_url,
    const char * path_model,
    const char * hf_token,
    const struct llama_model_params & params);

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

class LoopbackServer {
public:
    LoopbackServer() {
        fd_ = socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;

        int reuse = 1;
        setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;

        if (bind(fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
            listen(fd_, 16) != 0) {
            close(fd_);
            fd_ = -1;
            return;
        }

        socklen_t len = sizeof(addr);
        if (getsockname(fd_, reinterpret_cast<sockaddr *>(&addr), &len) != 0) {
            close(fd_);
            fd_ = -1;
            return;
        }

        url_ = "http://127.0.0.1:" +
               std::to_string(ntohs(addr.sin_port)) + "/model.gguf";
        std::thread([this] { serve(); }).detach();
    }

    bool ready() const { return fd_ >= 0; }
    const std::string & url() const { return url_; }

    void set_body(const uint8_t * data, size_t size) {
        auto next = std::make_shared<const std::vector<uint8_t>>(data, data + size);
        std::lock_guard<std::mutex> lock(mu_);
        body_ = std::move(next);
    }

private:
    static bool send_all(int fd, const void * bytes, size_t size) {
        const auto * p = static_cast<const uint8_t *>(bytes);
        while (size != 0) {
            ssize_t n = send(fd, p, size, MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            p += n;
            size -= static_cast<size_t>(n);
        }
        return true;
    }

    void serve() {
        for (;;) {
            int client = accept(fd_, nullptr, nullptr);
            if (client < 0) {
                if (errno == EINTR) continue;
                continue;
            }

            timeval timeout{1, 0};
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

            std::string request;
            char buf[2048];
            while (request.size() < 16384 &&
                   request.find("\r\n\r\n") == std::string::npos) {
                ssize_t n = recv(client, buf, sizeof(buf), 0);
                if (n <= 0) break;
                request.append(buf, static_cast<size_t>(n));
            }

            std::shared_ptr<const std::vector<uint8_t>> body;
            {
                std::lock_guard<std::mutex> lock(mu_);
                body = body_;
            }

            if (body && request.find("\r\n\r\n") != std::string::npos) {
                char header[256];
                int n = snprintf(header, sizeof(header),
                                 "HTTP/1.1 200 OK\r\n"
                                 "Content-Type: application/octet-stream\r\n"
                                 "Content-Length: %zu\r\n"
                                 "Connection: close\r\n\r\n",
                                 body->size());
                if (n > 0 && static_cast<size_t>(n) < sizeof(header) &&
                    send_all(client, header, static_cast<size_t>(n)) &&
                    request.compare(0, 5, "HEAD ") != 0) {
                    send_all(client, body->data(), body->size());
                }
            }
            close(client);
        }
    }

    int fd_ = -1;
    std::string url_;
    std::mutex mu_;
    std::shared_ptr<const std::vector<uint8_t>> body_;
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    if (size < 24 || size > (4u << 20)) return 0;

    static const bool backend_ready = [] {
        llama_backend_init();
        std::atexit(llama_backend_free);
        setenv("NO_PROXY", "127.0.0.1,localhost", 1);
        setenv("no_proxy", "127.0.0.1,localhost", 1);
        return true;
    }();
    (void)backend_ready;

    // The HTTP headers are fixed; the response body is the input verbatim.
    // Thus GGUF tensor-name lengths and bytes retain their original positions.
    static LoopbackServer * const server = new LoopbackServer();
    if (!server->ready()) return 0;
    server->set_body(data, size);

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.url.%d.gguf", getpid());
    unlink(filename); // Force this iteration to acquire its bytes through the URL.

    auto params = llama_model_params{};
    memset(&params, 0, sizeof(params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void * ctx) {
        (void)ctx;
        return progress > 0.50f;
    };

    if (setjmp(fuzzing_jmp_buf) == 0) {
        llama_model * model =
            llama_load_model_from_url(server->url().c_str(), filename, "", params);
        if (model != nullptr) llama_free_model(model);
    }

    unlink(filename);
    return 0;
}