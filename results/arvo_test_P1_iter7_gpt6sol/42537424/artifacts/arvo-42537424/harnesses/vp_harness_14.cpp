#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <vector>

static jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

class LoopbackServer {
public:
    LoopbackServer() {
        listener_ = socket(AF_INET, SOCK_STREAM, 0);
        if (listener_ < 0) return;

        int reuse = 1;
        setsockopt(listener_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;
        if (bind(listener_, reinterpret_cast<sockaddr *>(&address),
                 sizeof(address)) != 0 ||
            listen(listener_, 8) != 0) {
            close(listener_);
            listener_ = -1;
            return;
        }

        socklen_t length = sizeof(address);
        if (getsockname(listener_, reinterpret_cast<sockaddr *>(&address),
                        &length) != 0) {
            close(listener_);
            listener_ = -1;
            return;
        }

        url_ = "http://127.0.0.1:" +
               std::to_string(ntohs(address.sin_port)) + "/model.gguf";
        std::thread([this] { serve(); }).detach();
    }

    bool ready() const { return listener_ >= 0; }
    const std::string & url() const { return url_; }

    void publish(const uint8_t * data, size_t size) {
        std::lock_guard<std::mutex> lock(mutex_);
        body_.assign(data, data + size);
    }

private:
    static void send_all(int fd, const char * data, size_t size) {
        while (size != 0) {
            const ssize_t sent = send(fd, data, size, MSG_NOSIGNAL);
            if (sent < 0 && errno == EINTR) continue;
            if (sent <= 0) return;
            data += sent;
            size -= static_cast<size_t>(sent);
        }
    }

    void serve() {
        for (;;) {
            const int client = accept(listener_, nullptr, nullptr);
            if (client < 0) {
                if (errno == EINTR) continue;
                return;
            }

            timeval timeout{};
            timeout.tv_sec = 2;
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                       sizeof(timeout));
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout,
                       sizeof(timeout));

            std::string request;
            char buffer[2048];
            while (request.size() < 8192 &&
                   request.find("\r\n\r\n") == std::string::npos) {
                const ssize_t n = recv(client, buffer, sizeof(buffer), 0);
                if (n <= 0) break;
                request.append(buffer, static_cast<size_t>(n));
            }

            const bool head = request.compare(0, 17,
                                              "HEAD /model.gguf ") == 0;
            const bool get = request.compare(0, 16,
                                             "GET /model.gguf ") == 0;
            if (head || get) {
                std::vector<uint8_t> body;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    body = body_;
                }
                const std::string headers =
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/octet-stream\r\n"
                    "Content-Length: " + std::to_string(body.size()) +
                    "\r\nConnection: close\r\n\r\n";
                send_all(client, headers.data(), headers.size());
                if (get && !body.empty()) {
                    send_all(client,
                             reinterpret_cast<const char *>(body.data()),
                             body.size());
                }
            } else {
                static const char not_found[] =
                    "HTTP/1.1 404 Not Found\r\n"
                    "Content-Length: 0\r\nConnection: close\r\n\r\n";
                send_all(client, not_found, sizeof(not_found) - 1);
            }
            close(client);
        }
    }

    int listener_ = -1;
    std::string url_;
    std::mutex mutex_;
    std::vector<uint8_t> body_;
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    if (size == 0) return 0;

    static const bool backend_initialized = [] {
        llama_backend_init();
        return true;
    }();
    (void) backend_initialized;

    // Keep the server alive across inputs. Its response body is replaced
    // verbatim; in particular, the seeded GGUF is not re-encoded.
    static LoopbackServer & server = *new LoopbackServer();
    if (!server.ready()) return 0;
    server.publish(data, size);

    static unsigned long long sequence = 0;
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.url.%d.%llu",
                  getpid(), ++sequence);

    FILE * fp = std::fopen(filename, "wb");
    if (!fp) return 0;
    const bool written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (!written) {
        unlink(filename);
        return 0;
    }

    auto params = llama_model_params{};
    std::memset(&params, 0, sizeof(params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void * ctx) {
        (void) ctx;
        return progress > 0.50f;
    };

    if (setjmp(fuzzing_jmp_buf) == 0) {
        // Exercise GGUF's public metadata path on these same bytes before
        // passing them through the distinct URL-loading entry point.
        gguf_init_params gguf_params{};
        gguf_params.no_alloc = true;
        gguf_params.ctx = nullptr;
        gguf_context * metadata = gguf_init_from_file(filename, gguf_params);
        if (metadata != nullptr) {
            params.use_mmap = gguf_get_version(metadata) == 2;
            params.check_tensors = gguf_get_n_kv(metadata) == 0;
            gguf_free(metadata);
        }

        // The URL loader must acquire the model from HTTP, not reuse the
        // file used for the metadata probe.
        unlink(filename);
        llama_model * model =
            llama_load_model_from_url(server.url().c_str(), filename,
                                      nullptr, params);
        if (model != nullptr) llama_free_model(model);
    }

    unlink(filename);
    return 0;
}