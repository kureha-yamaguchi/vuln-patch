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

// Declared here because the provided llama.h does not declare this common-layer
// entry point. Its signature is from common/common.cpp.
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

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;

    if (bind(fd_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) ||
        listen(fd_, 16)) {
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

    port_ = ntohs(address.sin_port);
    std::thread([this] { Serve(); }).detach();
  }

  bool ready() const { return fd_ >= 0; }
  unsigned port() const { return port_; }

  void SetBody(const uint8_t * data, size_t size) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (size) {
      body_.assign(data, data + size);
    } else {
      body_.clear();
    }
  }

 private:
  static bool SendAll(int fd, const char * data, size_t size) {
    while (size) {
      ssize_t sent = send(fd, data, size, MSG_NOSIGNAL);
      if (sent < 0 && errno == EINTR) continue;
      if (sent <= 0) return false;
      data += sent;
      size -= static_cast<size_t>(sent);
    }
    return true;
  }

  void Serve() {
    for (;;) {
      int client = accept(fd_, nullptr, nullptr);
      if (client < 0) {
        if (errno == EINTR) continue;
        continue;
      }

      timeval timeout{};
      timeout.tv_sec = 1;
      setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

      std::string request;
      char buffer[4096];
      while (request.size() < 16384 &&
             request.find("\r\n\r\n") == std::string::npos) {
        ssize_t received = recv(client, buffer, sizeof(buffer), 0);
        if (received <= 0) break;
        request.append(buffer, static_cast<size_t>(received));
      }

      const bool head = request.compare(0, 5, "HEAD ") == 0;
      std::lock_guard<std::mutex> lock(mutex_);
      const std::string headers =
          "HTTP/1.1 200 OK\r\n"
          "Content-Type: application/octet-stream\r\n"
          "Content-Length: " + std::to_string(body_.size()) + "\r\n"
          "Accept-Ranges: bytes\r\n"
          "Connection: close\r\n\r\n";

      if (SendAll(client, headers.data(), headers.size()) &&
          !head && !body_.empty()) {
        SendAll(client, reinterpret_cast<const char *>(body_.data()),
                body_.size());
      }
      close(client);
    }
  }

  int fd_ = -1;
  unsigned port_ = 0;
  std::mutex mutex_;
  std::vector<uint8_t> body_;
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  llama_backend_init();

  // The HTTP response body is the entire input, including the PoC's GGUF
  // header and its fuzz-controlled tensor names.
  static LoopbackServer * server = new LoopbackServer;
  if (server->ready()) {
    server->SetBody(data, size);

    char downloaded[256];
    snprintf(downloaded, sizeof(downloaded), "/tmp/libfuzzer.url.%d.gguf",
             getpid());
    unlink(downloaded);

    const std::string url = "http://127.0.0.1:" +
                            std::to_string(server->port()) + "/model.gguf";

    auto url_params = llama_model_params{};
    memset(&url_params, 0, sizeof(url_params));
    url_params.use_mmap = false;
    url_params.progress_callback = [](float, void *) { return true; };

    if (setjmp(fuzzing_jmp_buf) == 0) {
      try {
        auto * model = llama_load_model_from_url(
            url.c_str(), downloaded, "", url_params);
        if (model != nullptr) llama_free_model(model);
      } catch (...) {
      }
    }
    unlink(downloaded);
  }

  // Preserve the reference target's byte-for-byte file mapping and loading
  // options as the anchor, after exercising the URL entry point.
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d", getpid());

  FILE * fp = fopen(filename, "wb");
  if (fp) {
    fwrite(data, size, 1, fp);
    fclose(fp);

    auto params = llama_model_params{};
    memset(&params, 0x0, sizeof(struct llama_model_params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void * ctx) {
      (void)ctx;
      return progress > 0.50;
    };

    if (setjmp(fuzzing_jmp_buf) == 0) {
      auto * model = llama_load_model_from_file(filename, params);
      if (model != nullptr) llama_free_model(model);
    }
    unlink(filename);
  }

  llama_backend_free();
  return 0;
}