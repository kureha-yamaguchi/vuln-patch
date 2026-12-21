#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <exception>
#include <mutex>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <vector>

// Declared in common/common.cpp; this entry point is not declared by llama.h.
struct llama_model * llama_load_model_from_url(
    const char * model_url,
    const char * path_model,
    const char * hf_token,
    const struct llama_model_params & params);

extern "C" struct gguf_context * gguf_init_from_file(
    const char * fname, struct gguf_init_params params);
extern "C" int gguf_get_version(const struct gguf_context * ctx);
extern "C" size_t gguf_get_data_offset(const struct gguf_context * ctx);
extern "C" void gguf_free(struct gguf_context * ctx);

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

class LoopbackServer {
public:
    LoopbackServer() {
        listener_ = socket(AF_INET, SOCK_STREAM, 0);
        if (listener_ < 0) return;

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

    void set_body(const uint8_t * data, size_t size) {
        std::lock_guard<std::mutex> lock(mutex_);
        body_.assign(data, data + size);

        uint64_t hash = UINT64_C(14695981039346656037);
        for (uint8_t byte : body_) {
            hash = (hash ^ byte) * UINT64_C(1099511628211);
        }
        etag_ = std::to_string(hash);
    }

private:
    static bool send_all(int fd, const char * data, size_t size) {
        while (size != 0) {
            ssize_t sent = send(fd, data, size, MSG_NOSIGNAL);
            if (sent < 0 && errno == EINTR) continue;
            if (sent <= 0) return false;
            data += sent;
            size -= static_cast<size_t>(sent);
        }
        return true;
    }

    void serve() {
        for (;;) {
            int client = accept(listener_, nullptr, nullptr);
            if (client < 0) continue;

            timeval timeout{};
            timeout.tv_sec = 2;
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                       sizeof(timeout));
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout,
                       sizeof(timeout));

            std::string request;
            char buffer[2048];
            while (request.size() < 16384 &&
                   request.find("\r\n\r\n") == std::string::npos) {
                ssize_t received = recv(client, buffer, sizeof(buffer), 0);
                if (received < 0 && errno == EINTR) continue;
                if (received <= 0) break;
                request.append(buffer, static_cast<size_t>(received));
            }

            if (request.compare(0, 4, "GET ") == 0 ||
                request.compare(0, 5, "HEAD ") == 0) {
                const bool head = request.compare(0, 5, "HEAD ") == 0;
                std::vector<uint8_t> body;
                std::string etag;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    body = body_;
                    etag = etag_;
                }

                std::string headers =
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/octet-stream\r\n"
                    "Content-Length: " + std::to_string(body.size()) +
                    "\r\nETag: \"" + etag +
                    "\"\r\nConnection: close\r\n\r\n";

                if (send_all(client, headers.data(), headers.size()) &&
                    !head && !body.empty()) {
                    send_all(client,
                             reinterpret_cast<const char *>(body.data()),
                             body.size());
                }
            }
            close(client);
        }
    }

    int listener_ = -1;
    std::string url_;
    std::mutex mutex_;
    std::vector<uint8_t> body_;
    std::string etag_;
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    static const bool backend_initialized = [] {
        llama_backend_init();
        return true;
    }();
    (void)backend_initialized;

    static LoopbackServer * server = new LoopbackServer();
    if (!server->ready()) return 0;

    char filename[256];
    char downloaded[256];
    std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    std::sprintf(downloaded, "/tmp/libfuzzer.%d.url.gguf", getpid());

    FILE * fp = std::fopen(filename, "wb");
    if (!fp) return 0;
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    // Neither the inspection file nor the HTTP response changes the seed's
    // bytes. The version and data boundary select loader options, while the
    // URL entry point still receives the complete GGUF through HTTP.
    auto params = llama_model_params{};
    std::memset(&params, 0, sizeof(params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void *) {
        return progress > 0.50f;
    };

    server->set_body(data, size);
    unlink(downloaded);

    if (setjmp(fuzzing_jmp_buf) == 0) {
        gguf_init_params inspection_params{true, nullptr};
        gguf_context * inspection =
            gguf_init_from_file(filename, inspection_params);
        if (inspection) {
            params.use_mmap = gguf_get_version(inspection) == 2;
            params.check_tensors = gguf_get_data_offset(inspection) > size;
            gguf_free(inspection);
        }

        try {
            llama_model * model = llama_load_model_from_url(
                server->url().c_str(), downloaded, nullptr, params);
            if (model) llama_free_model(model);
        } catch (const std::exception &) {
            // Invalid or incomplete GGUF files may be rejected by the loader.
        }
    }

    unlink(downloaded);
    unlink(filename);
    return 0;
}