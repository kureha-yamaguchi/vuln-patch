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

// Event handler: serves MSG like the reference harness, and checks an
// invariant on every delivered chunk: the chunk view must lie entirely
// inside the connection's receive buffer at the time it is delivered.
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm->chunk.len > 0) {
      const char *lo = (const char *) c->recv.buf;
      const char *hi = lo + c->recv.len;
      if (lo == NULL || hm->chunk.ptr < lo || hm->chunk.ptr > hi ||
          hm->chunk.len > (size_t) (hi - hm->chunk.ptr)) {
        fprintf(stderr,
                "[oracle:chunk-outside-recv] chunk len %lu not inside recv "
                "buffer len %lu\n",
                (unsigned long) hm->chunk.len, (unsigned long) c->recv.len);
        abort();
      }
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_serve_opts opts = {.root_dir = "."};
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

// Pre-scan the bytes as an HTTP message and walk the chunked framing the
// same way the server would, using the project's public helpers.
static void prescan(const uint8_t *data, size_t size) {
  struct mg_http_message hm;
  int hlen = mg_http_parse((const char *) data, size, &hm);
  if (hlen <= 0) return;
  struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");
  if (te == NULL || mg_vcasecmp(te, "chunked") != 0) return;
  size_t ofs = (size_t) hlen;
  int guard = 0;
  while (ofs < size && guard++ < 64) {
    size_t i = ofs;
    while (i < size && i - ofs < 16 &&
           ((data[i] >= '0' && data[i] <= '9') ||
            (data[i] >= 'a' && data[i] <= 'f') ||
            (data[i] >= 'A' && data[i] <= 'F')))
      i++;
    if (i == ofs) break;
    struct mg_str hex = mg_str_n((const char *) data + ofs, i - ofs);
    unsigned long n = mg_unhexn(hex.ptr, hex.len);
    while (i < size && data[i] != '\n') i++;
    if (i >= size) break;
    i++;
    if (n == 0) break;
    if (n > size - i) break;
    mg_crc32(0, (const char *) data + i, (size_t) n);
    ofs = i + (size_t) n + 2;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  prescan(data, size);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);
  const char *url = "http://localhost:12345";

  // Route 1: incremental delivery — same bytes, fed in two reads, so the
  // "processed" state stored in pfn_data carries over between calls; then
  // an explicit CLOSE event (Content-Length-less delivery mode).
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      size_t half = size / 2;
      if (half > 0) {
        mg_iobuf_add(&c->recv, c->recv.len, data, half);
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }
      mg_iobuf_add(&c->recv, c->recv.len, data + half, size - half);
      c->pfn(c, MG_EV_READ, NULL, NULL);
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      c->is_closing = 1;
    }
  }

  // Route 2 (anchor): whole input in a single read, as the reference does,
  // followed by a second copy appended (pipelined request) and a re-read.
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, 0, data, size);
      c->pfn(c, MG_EV_READ, NULL, NULL);
      mg_iobuf_add(&c->recv, c->recv.len, data, size);
      c->pfn(c, MG_EV_READ, NULL, NULL);
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}