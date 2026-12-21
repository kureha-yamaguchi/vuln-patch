#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

namespace {

class LoopbackServer {
 public:
  LoopbackServer() {
    fd_ = socket(AF_INET, SOCK_STREAM, 0);
    if (fd_ < 0) return;

    int reuse = 1;
    setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(17842);

    // Keep a fixed endpoint when available; avoid using another process's
    // listener if that port happens to be occupied.
    if (bind(fd_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
      address.sin_port = 0;
      if (bind(fd_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
        close(fd_);
        fd_ = -1;
        return;
      }
    }
    if (listen(fd_, 16) != 0) {
      close(fd_);
      fd_ = -1;
      return;
    }

    socklen_t length = sizeof(address);
    if (getsockname(fd_, reinterpret_cast<sockaddr *>(&address), &length) != 0) {
      close(fd_);
      fd_ = -1;
      return;
    }
    url_ = "http://127.0.0.1:" + std::to_string(ntohs(address.sin_port)) +
           "/model.gguf";
    std::thread([this] { Serve(); }).detach();
  }

  bool available() const { return fd_ >= 0; }
  const std::string &url() const { return url_; }

  void SetBody(const uint8_t *data, size_t size) {
    std::lock_guard<std::mutex> lock(mutex_);
    // Preserve every fuzz byte, including GGUF tensor-name lengths and names.
    body_.assign(data, data + size);
  }

 private:
  static bool SendAll(int fd, const void *data, size_t size) {
    const char *bytes = static_cast<const char *>(data);
    while (size != 0) {
      ssize_t sent = send(fd, bytes, size, MSG_NOSIGNAL);
      if (sent <= 0) return false;
      bytes += sent;
      size -= static_cast<size_t>(sent);
    }
    return true;
  }

  void Serve() {
    for (;;) {
      int client = accept(fd_, nullptr, nullptr);
      if (client < 0) continue;

      timeval timeout{1, 0};
      setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
      setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

      char request[8192];
      ssize_t received = recv(client, request, sizeof(request), 0);
      if (received > 0) {
        const bool head = received >= 5 && std::memcmp(request, "HEAD ", 5) == 0;
        std::vector<uint8_t> body;
        {
          std::lock_guard<std::mutex> lock(mutex_);
          body = body_;
        }

        const std::string headers =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Cache-Control: no-store\r\n"
            "Content-Length: " + std::to_string(body.size()) +
            "\r\nConnection: close\r\n\r\n";
        if (SendAll(client, headers.data(), headers.size()) &&
            !head && !body.empty()) {
          SendAll(client, body.data(), body.size());
        }
      }
      close(client);
    }
  }

  int fd_ = -1;
  std::string url_;
  std::mutex mutex_;
  std::vector<uint8_t> body_;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  llama_backend_init();

  char filename[256];
  std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());

  // The recorded PoC retains the reference target's exact byte-to-file
  // mapping. In particular, no bytes are consumed as a fuzzing prefix.
  FILE *fp = std::fopen(filename, "wb");
  if (!fp) {
    llama_backend_free();
    return 0;
  }
  std::fwrite(data, size, 1, fp);
  std::fclose(fp);

  auto params = llama_model_params{};
  std::memset(&params, 0, sizeof(struct llama_model_params));
  params.use_mmap = false;
  params.progress_callback = [](float progress, void *ctx) {
    (void)ctx;
    return progress > 0.50;
  };

  static LoopbackServer *server = new LoopbackServer();
  if (server->available()) {
    server->SetBody(data, size);

    char downloaded[256];
    std::sprintf(downloaded, "/tmp/libfuzzer.%d.url.gguf", getpid());
    unlink(downloaded);

    // Exercise the URL acquisition route first. The HTTP response body is
    // exactly (data, size), with only fixed HTTP framing around it.
    if (setjmp(fuzzing_jmp_buf) == 0) {
      auto *model = llama_load_model_from_url(
          server->url().c_str(), downloaded, "", params);
      if (model != nullptr) llama_free_model(model);
    }
    unlink(downloaded);
  }

  // Preserve the reference call as an anchor if URL acquisition rejects an
  // input; it also exercises the same bytes after a successful URL load.
  if (setjmp(fuzzing_jmp_buf) == 0) {
    auto *model = llama_load_model_from_file(filename, params);
    if (model != nullptr) llama_free_model(model);
  }

  llama_backend_free();
  unlink(filename);
  return 0;
}