#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 1

#include "mongoose.c"

#include "driver_mock.c"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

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

// H2: deliver_normal_chunks.
//
// Root cause: http_cb / the non-chunked delivery helper trust length fields
// (Content-Length -> hm.message.len / hm.body.len) relative to the actually
// buffered recv data (c->recv.len, hlen). A Content-Length that is inconsistent
// with the buffered body makes the "recv.len - hlen", "message.len - hlen",
// and mg_iobuf_del offset/len computations underflow into huge size_t values.
//
// We build a well-formed non-chunked HTTP request container in the harness so
// the fuzzer starts inside the right dialect, and let the fuzzer own the
// Content-Length value and the body bytes. The Content-Length is carved from
// the fuzz input and NOT clamped, so the library sees declared lengths that may
// far exceed (or undershoot) the real buffered body.
//
// The PoC mapping is preserved: the raw (data, size) bytes are what drives the
// connection's recv buffer (appended after our synthetic header), the same way
// the reference harness feeds bytes into c->recv then calls the read pfn.

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  // Carve the Content-Length field explicitly from the first bytes, give the
  // fuzzer the full range (including values larger than any real body).
  // Use up to 8 bytes as a big-endian length token, remainder is the body.
  size_t clen_bytes = size >= 8 ? 8 : size;
  unsigned long long clen = 0;
  for (size_t i = 0; i < clen_bytes; i++) {
    clen = (clen << 8) | (unsigned long long) data[i];
  }
  const uint8_t *body = data + clen_bytes;
  size_t bodylen = size - clen_bytes;

  // Keep Content-Length within a representation that won't make snprintf blow,
  // but do NOT clamp it to the real body length — that mismatch is the point.
  // Mask to a 32-bit-ish window so it stays attacker-plausible yet can vastly
  // exceed the buffered body.
  unsigned long clen_hdr = (unsigned long) (clen & 0xffffffffULL);

  // Build the non-chunked request container.
  // Request line + Content-Length header + CRLFCRLF, then raw fuzz body.
  char header[128];
  int hn = snprintf(header, sizeof(header),
                    "POST / HTTP/1.1\r\nContent-Length: %lu\r\n\r\n",
                    clen_hdr);
  if (hn <= 0 || (size_t) hn >= sizeof(header)) return 0;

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
    // Splice synthetic header first, then the fuzz-owned body bytes verbatim.
    mg_iobuf_add(&c->recv, c->recv.len, header, (size_t) hn);
    if (bodylen > 0) {
      mg_iobuf_add(&c->recv, c->recv.len, body, bodylen);
    }
    // Drive http_cb via the read path -> deliver_normal_chunks (non-chunked).
    c->pfn(c, MG_EV_READ, NULL, NULL);

    // Also exercise the close path: http_cb recomputes message/body len from
    // recv.len on MG_EV_CLOSE, another route through the same length-trust logic.
    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);

  return 0;
}