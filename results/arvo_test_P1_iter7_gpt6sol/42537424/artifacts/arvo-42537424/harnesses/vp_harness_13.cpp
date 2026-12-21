#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <vector>

// These declarations match the public APIs used by the model loader.
struct gguf_context;
struct ggml_context;
struct gguf_init_params {
    bool no_alloc;
    ggml_context ** ctx;
};

extern "C" {
gguf_context * gguf_init_from_file(const char *, gguf_init_params);
int gguf_get_version(const gguf_context *);
int gguf_get_n_kv(const gguf_context *);
void gguf_free(gguf_context *);
void ggml_free(ggml_context *);
}

llama_model * llama_load_model_from_url(
    const char * model_url, const char * path_model,
    const char * hf_token, const llama_model_params & params);

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

namespace {

class LoopbackServer {
public:
    LoopbackServer() {
        fd_ = socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;

        if (bind(fd_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) ||
            listen(fd_, 8)) {
            close(fd_);
            fd_ = -1;
            return;
        }

        socklen_t length = sizeof(address);
        if (getsockname(fd_, reinterpret_cast<sockaddr *>(&address), &length)) {
            close(fd_);
            fd_ = -1;
            return;
        }

        std::snprintf(url_, sizeof(url_),
                      "http://127.0.0.1:%u/model.gguf",
                      static_cast<unsigned>(ntohs(address.sin_port)));
        std::thread([this] { serve(); }).detach();
    }

    bool ready() const { return fd_ >= 0; }
    const char * url() const { return url_; }

    void set_body(const uint8_t * data, size_t size) {
        std::lock_guard<std::mutex> lock(mutex_);
        body_.assign(data, data + size);
    }

private:
    static bool send_all(int fd, const void * data, size_t size) {
        const char * bytes = static_cast<const char *>(data);
        while (size) {
            const ssize_t n = send(fd, bytes, size, MSG_NOSIGNAL);
            if (n <= 0) return false;
            bytes += n;
            size -= static_cast<size_t>(n);
        }
        return true;
    }

    void serve() {
        for (;;) {
            const int client = accept(fd_, nullptr, nullptr);
            if (client < 0) continue;

            timeval timeout{};
            timeout.tv_sec = 1;
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

            std::string request;
            char buffer[2048];
            while (request.size() < 8192 &&
                   request.find("\r\n\r\n") == std::string::npos) {
                const ssize_t n = recv(client, buffer, sizeof(buffer), 0);
                if (n <= 0) break;
                request.append(buffer, static_cast<size_t>(n));
            }

            std::vector<uint8_t> response_body;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                response_body = body_;
            }

            const std::string header =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/octet-stream\r\n"
                "Content-Length: " + std::to_string(response_body.size()) +
                "\r\nConnection: close\r\n\r\n";

            if (send_all(client, header.data(), header.size()) &&
                request.compare(0, 5, "HEAD ") != 0 &&
                !response_body.empty()) {
                send_all(client, response_body.data(), response_body.size());
            }
            close(client);
        }
    }

    int fd_ = -1;
    char url_[96]{};
    std::mutex mutex_;
    std::vector<uint8_t> body_;
};

struct Backend {
    Backend() { llama_backend_init(); }
    ~Backend() { llama_backend_free(); }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    if (size < 24) return 0;

    static Backend backend;
    static LoopbackServer * server = new LoopbackServer;
    if (!server->ready()) return 0;

    // Preserve the reference target's byte-for-byte file mapping. Inspecting
    // this same GGUF before the URL load exercises the public metadata path
    // and uses its results to select loader modes.
    char filename[256];
    std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    FILE * fp = std::fopen(filename, "wb");
    if (!fp) return 0;
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    char output[256];
    std::sprintf(output, "/tmp/libfuzzer.%d.url.gguf", getpid());
    unlink(output);
    const std::string etag_path = std::string(output) + ".etag";
    unlink(etag_path.c_str());

    llama_model_params params{};
    std::memset(&params, 0, sizeof(params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void * ctx) {
        (void)ctx;
        return progress > 0.50f;
    };

    server->set_body(data, size);
    if (setjmp(fuzzing_jmp_buf) == 0) {
        ggml_context * tensors = nullptr;
        gguf_init_params init{true, &tensors};
        gguf_context * metadata = gguf_init_from_file(filename, init);
        if (metadata) {
            params.use_mmap = gguf_get_version(metadata) == 2;
            params.check_tensors = (gguf_get_n_kv(metadata) & 1) == 0;
            gguf_free(metadata);
            if (tensors) ggml_free(tensors);
        }

        // The HTTP response body is exactly (data, size), including the
        // recorded PoC's GGUF header and fuzz-controlled tensor names.
        llama_model * model =
            llama_load_model_from_url(server->url(), output, nullptr, params);
        if (model) llama_free_model(model);
    }

    unlink(output);
    unlink(etag_path.c_str());
    unlink(filename);
    return 0;
}