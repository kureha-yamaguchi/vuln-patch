#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 1

#include "mongoose.c"
#include "driver_mock.c"

#ifdef __cplusplus
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#else
int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#endif

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

// Feed a raw byte buffer into the HTTP state machine exactly like the
// reference harness does: append to recv iobuf, then invoke the protocol
// callback for MG_EV_READ (and optionally MG_EV_CLOSE).
static void drive(const uint8_t *buf, size_t len, int close_path) {
  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c != NULL) {
    mg_iobuf_add(&c->recv, 0, buf, len);
    // Same mapping as the reference harness: the raw bytes are the HTTP input.
    c->pfn(c, MG_EV_READ, NULL, NULL);
    // Explore the MG_EV_CLOSE branch which recomputes body.len via pointer
    // subtraction, driving deliver_normal_chunks with a different hlen/len
    // relationship -- same len/hlen arithmetic region.
    if (close_path && c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  // ---- ANCHOR: feed the raw PoC bytes exactly as the reference harness ----
  // This keeps the recorded PoC a valid seed that reaches http_cb ->
  // deliver_chunked_chunks / deliver_normal_chunks unchanged.
  drive(data, size, 1);

  // ---- EXPLORE (H2): build a non-chunked Content-Length container and
  // splice fuzz bytes into the controlling fields. We make mg_is_chunked()
  // false (no Transfer-Encoding header) and let the fuzzer own both the
  // Content-Length VALUE and the body length, so hlen/recv.len vs body.len
  // arithmetic in deliver_normal_chunks can underflow. ----
  {
    // Carve a controlling Content-Length value from the first bytes.
    // Give libFuzzer the full range: do NOT clamp to the real body size.
    size_t off = 0;
    unsigned long long clen = 0;
    size_t clen_bytes = size < 8 ? size : 8;
    for (size_t i = 0; i < clen_bytes; i++) {
      clen = (clen << 8) | data[i];
    }
    off = clen_bytes;

    // Remainder of the fuzz input becomes the request body.
    const uint8_t *body = data + off;
    size_t body_len = size - off;

    // Build: "GET / HTTP/1.1\r\nContent-Length: <clen>\r\n\r\n" + body
    // The declared Content-Length is attacker-controlled and generally
    // larger than the real body_len, exercising the len/hlen subtraction.
    char head[128];
    int hn = snprintf(head, sizeof(head),
                      "GET / HTTP/1.1\r\nContent-Length: %llu\r\n\r\n",
                      clen);
    if (hn > 0 && (size_t) hn < sizeof(head)) {
      size_t total = (size_t) hn + body_len;
      uint8_t *msg = (uint8_t *) malloc(total ? total : 1);
      if (msg != NULL) {
        memcpy(msg, head, (size_t) hn);
        if (body_len) memcpy(msg + hn, body, body_len);
        drive(msg, total, 1);
        free(msg);
      }
    }
  }

  // ---- EXPLORE (H2 variant): use the raw fuzz bytes to provide a header
  // block but with a deliberately oversized Content-Length prefix, forcing
  // the "full body not buffered" path repeatedly across MG_EV_READ. We feed
  // the raw tail as a second fragment to stress multi-read re-entry while
  // staying in the non-chunked branch. ----
  if (size > 4) {
    // A minimal header with an enormous Content-Length and NO body, then a
    // short second delivery, so recv.len stays < message.len and the
    // helper's arithmetic sees mismatched lengths.
    const char *hdr =
        "POST /x HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\n";
    size_t hlen = strlen(hdr);
    size_t tail = size < 64 ? size : 64;
    size_t total = hlen + tail;
    uint8_t *msg = (uint8_t *) malloc(total);
    if (msg != NULL) {
      memcpy(msg, hdr, hlen);
      memcpy(msg + hlen, data, tail);
      drive(msg, total, 1);
      free(msg);
    }
  }

  return 0;
}