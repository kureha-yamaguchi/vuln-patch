#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

extern "C" {
struct gguf_context;
struct gguf_context * gguf_init_from_file(const char *, struct gguf_init_params);
int gguf_get_version(const struct gguf_context *);
int gguf_get_n_kv(const struct gguf_context *);
size_t gguf_get_data_offset(const struct gguf_context *);
void gguf_free(struct gguf_context *);
void __real_abort(void);
}

struct llama_model * llama_load_model_from_url(
    const char * model_url, const char * path_model, const char * hf_token,
    const struct llama_model_params & params);

static thread_local jmp_buf fuzzing_jmp_buf;
static thread_local bool fuzzing_jmp_armed = false;

extern "C" void __wrap_abort(void) {
    if (fuzzing_jmp_armed) {
        longjmp(fuzzing_jmp_buf, 1);
    }
    __real_abort();
}

class LoopbackServer {
public:
    LoopbackServer() : fd_(-1), port_(0) {
        fd_ = socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;

        if (bind(fd_, reinterpret_cast<sockaddr *>(&address),
                 sizeof(address)) != 0 ||
            listen(fd_, 8) != 0) {
            close(fd_);
            fd_ = -1;
            return;
        }

        socklen_t length = sizeof(address);
        if (getsockname(fd_, reinterpret_cast<sockaddr *>(&address),
                        &length) != 0) {
            close(fd_);
            fd_ = -1;
            return;
        }
        port_ = ntohs(address.sin_port);
        std::thread([this] { serve(); }).detach();
    }

    bool available() const { return fd_ >= 0; }

    void set_body(const uint8_t *data, size_t size) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (size) {
            body_.assign(data, data + size);
        } else {
            body_.clear();
        }
    }

    std::string url() const {
        char text[96];
        snprintf(text, sizeof(text), "http://127.0.0.1:%u/model.gguf",
                 static_cast<unsigned>(port_));
        return text;
    }

private:
    static void send_all(int fd, const void *buffer, size_t size) {
        const char *p = static_cast<const char *>(buffer);
        while (size) {
            ssize_t sent = send(fd, p, size, MSG_NOSIGNAL);
            if (sent <= 0) break;
            p += sent;
            size -= static_cast<size_t>(sent);
        }
    }

    void serve() {
        for (;;) {
            int client = accept(fd_, nullptr, nullptr);
            if (client < 0) continue;

            char request[4096] = {};
            ssize_t received = recv(client, request, sizeof(request) - 1, 0);
            if (received > 0) {
                const bool head = received >= 5 &&
                                  std::memcmp(request, "HEAD ", 5) == 0;
                std::vector<uint8_t> response;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    response = body_;
                }

                char header[256];
                int header_size = snprintf(
                    header, sizeof(header),
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Length: %zu\r\n"
                    "Content-Type: application/octet-stream\r\n"
                    "Accept-Ranges: bytes\r\n"
                    "ETag: \"fuzz-input\"\r\n"
                    "Connection: close\r\n\r\n",
                    response.size());
                if (header_size > 0 &&
                    static_cast<size_t>(header_size) < sizeof(header)) {
                    send_all(client, header, static_cast<size_t>(header_size));
                    if (!head && !response.empty()) {
                        send_all(client, response.data(), response.size());
                    }
                }
            }
            close(client);
        }
    }

    int fd_;
    uint16_t port_;
    std::mutex mutex_;
    std::vector<uint8_t> body_;
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    static LoopbackServer *server = new LoopbackServer;
    if (server->available()) server->set_body(data, size);

    static unsigned long long sequence = 0;
    char url_filename[256];
    snprintf(url_filename, sizeof(url_filename),
             "/tmp/libfuzzer.url.%d.%llu.gguf", getpid(), ++sequence);
    unlink(url_filename);

    auto params = llama_model_params{};
    memset(&params, 0, sizeof(params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void *ctx) {
        (void)ctx;
        return progress > 0.50;
    };

    std::string url = server->available() ? server->url() : std::string();
    volatile int backend_ready = 0;
    fuzzing_jmp_armed = true;

    if (setjmp(fuzzing_jmp_buf) == 0) {
        llama_backend_init();
        backend_ready = 1;
    }

    if (backend_ready) {
        // Parse the same file independently, exercising metadata accessors
        // before either model-loading entry point.
        if (setjmp(fuzzing_jmp_buf) == 0) {
            gguf_init_params options{true, nullptr};
            gguf_context *metadata = gguf_init_from_file(filename, options);
            if (metadata) {
                volatile int version = gguf_get_version(metadata);
                volatile int keys = gguf_get_n_kv(metadata);
                volatile size_t data_offset = gguf_get_data_offset(metadata);
                (void)version;
                (void)keys;
                (void)data_offset;
                gguf_free(metadata);
            }
        }

        // HTTP framing is fixed; the response body is the entire fuzz input.
        if (server->available() && setjmp(fuzzing_jmp_buf) == 0) {
            llama_model *model = llama_load_model_from_url(
                url.c_str(), url_filename, nullptr, params);
            if (model) llama_free_model(model);
        }

        // Preserve the reference target's exact file-byte mapping and options.
        if (setjmp(fuzzing_jmp_buf) == 0) {
            llama_model *model = llama_load_model_from_file(filename, params);
            if (model) llama_free_model(model);
        }

        if (setjmp(fuzzing_jmp_buf) == 0) {
            llama_backend_free();
        }
    }

    fuzzing_jmp_armed = false;
    unlink(url_filename);
    unlink(filename);
    return 0;
}