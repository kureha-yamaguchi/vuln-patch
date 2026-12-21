#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <thread>
#include <netinet/in.h>
#include <sys/socket.h>

// This common-layer entry point is declared in the supplied source excerpt.
struct llama_model * llama_load_model_from_url(
    const char * model_url, const char * path_model, const char * hf_token,
    const struct llama_model_params & params);

// These GGUF entry points are declared in the supplied source excerpts.
struct gguf_context;
extern "C" struct gguf_context * gguf_init_from_file(
    const char * fname, struct gguf_init_params params);
extern "C" void gguf_free(struct gguf_context * ctx);
extern "C" int gguf_get_version(const struct gguf_context * ctx);
extern "C" int gguf_get_n_kv(const struct gguf_context * ctx);

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

class LoopbackServer {
public:
    LoopbackServer(const uint8_t * body, size_t body_size)
        : body_(body), body_size_(body_size), fd_(-1), port_(0), running_(false) {
        fd_ = socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
            listen(fd_, 4) != 0) {
            close(fd_);
            fd_ = -1;
            return;
        }

        socklen_t addr_len = sizeof(addr);
        if (getsockname(fd_, reinterpret_cast<sockaddr *>(&addr), &addr_len) != 0) {
            close(fd_);
            fd_ = -1;
            return;
        }
        port_ = ntohs(addr.sin_port);
        running_ = true;
        worker_ = std::thread([this] { serve(); });
    }

    ~LoopbackServer() {
        running_ = false;
        if (fd_ >= 0) {
            shutdown(fd_, SHUT_RDWR);
        }
        if (worker_.joinable()) worker_.join();
        if (fd_ >= 0) close(fd_);
    }

    bool ready() const { return fd_ >= 0; }

    void url(char * out, size_t capacity) const {
        snprintf(out, capacity, "http://127.0.0.1:%u/model.gguf",
                 static_cast<unsigned>(port_));
    }

private:
    static bool send_all(int fd, const void * bytes, size_t count) {
        const char * p = static_cast<const char *>(bytes);
        while (count != 0) {
            const ssize_t n = send(fd, p, count, MSG_NOSIGNAL);
            if (n <= 0) return false;
            p += n;
            count -= static_cast<size_t>(n);
        }
        return true;
    }

    void serve() {
        while (running_) {
            int client = accept(fd_, nullptr, nullptr);
            if (client < 0) continue;
            if (!running_) {
                close(client);
                break;
            }

            timeval timeout{};
            timeout.tv_sec = 1;
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

            char request[4096];
            const ssize_t received = recv(client, request, sizeof(request), 0);
            if (received > 0) {
                const bool head = received >= 5 &&
                                  memcmp(request, "HEAD ", 5) == 0;
                char response[256];
                const int header_size = snprintf(
                    response, sizeof(response),
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/octet-stream\r\n"
                    "Content-Length: %zu\r\n"
                    "Connection: close\r\n\r\n", body_size_);
                if (header_size > 0 &&
                    static_cast<size_t>(header_size) < sizeof(response) &&
                    send_all(client, response, static_cast<size_t>(header_size)) &&
                    !head) {
                    send_all(client, body_, body_size_);
                }
            }
            close(client);
        }
    }

    const uint8_t * body_;
    size_t body_size_;
    int fd_;
    uint16_t port_;
    std::atomic<bool> running_;
    std::thread worker_;
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    llama_backend_init();

    char filename[256];
    char url_filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
    snprintf(url_filename, sizeof(url_filename),
             "/tmp/libfuzzer.%d.url.gguf", getpid());

    // Preserve the reference harness's exact PoC-to-file mapping.
    FILE * fp = fopen(filename, "wb");
    if (!fp) {
        llama_backend_free();
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    auto params = llama_model_params{};
    memset(&params, 0, sizeof(params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void * ctx) {
        (void) ctx;
        return progress > 0.50;
    };

    // Parse the same bytes through GGUF's public API. Use actual parsed
    // metadata to exercise a different option path for the URL-loaded model.
    auto url_params = params;
    struct gguf_init_params gguf_params = { true, nullptr };
    struct gguf_context * gguf = gguf_init_from_file(filename, gguf_params);
    if (gguf != nullptr) {
        url_params.use_mmap = gguf_get_version(gguf) == 3;
        url_params.check_tensors = (gguf_get_n_kv(gguf) & 1) != 0;
        gguf_free(gguf);
    }

    unlink(url_filename);
    LoopbackServer * server = new LoopbackServer(data, size);
    if (server->ready()) {
        char url[128];
        server->url(url, sizeof(url));
        if (setjmp(fuzzing_jmp_buf) == 0) {
            llama_model * model =
                llama_load_model_from_url(url, url_filename, nullptr, url_params);
            if (model != nullptr) llama_free_model(model);
        }
    }
    delete server;
    unlink(url_filename);

    // Retain the original anchored call even if URL support is unavailable
    // in this build. Its file still contains the unmodified fuzz input.
    if (setjmp(fuzzing_jmp_buf) == 0) {
        llama_model * model = llama_load_model_from_file(filename, params);
        if (model != nullptr) llama_free_model(model);
    }

    llama_backend_free();
    unlink(filename);
    return 0;
}