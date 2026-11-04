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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  struct mg_mgr mgr;
  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";

  /* -------------------------------------------------------------------
   * ROUTE A (NEW): non-chunked HTTP request with an attacker-controlled
   * Content-Length that is deliberately inconsistent with the buffered
   * body length. This takes http_cb's else-branch -> deliver_normal_chunks,
   * the sibling delivery helper (H2), which this set has not exercised.
   *
   * We BUILD the non-chunked container ourselves (request line + headers)
   * and splice the fuzz-controlled Content-Length value + body from the
   * fuzz bytes, so the fuzzer starts inside the right dialect.
   * ------------------------------------------------------------------- */
  {
    /* Carve a Content-Length value from the first bytes (unclamped: give
     * libFuzzer the whole 32-bit range so it can drive it past recv.len). */
    uint32_t clen = 0;
    size_t off = 0;
    if (size >= 4) {
      clen = ((uint32_t) data[0]) | ((uint32_t) data[1] << 8) |
             ((uint32_t) data[2] << 16) | ((uint32_t) data[3] << 24);
      off = 4;
    } else {
      clen = (uint32_t) data[0];
      off = 0;
    }

    const uint8_t *bodyp = data + off;
    size_t bodyn = size - off;

    /* Build: "GET /<frag> HTTP/1.1\r\nContent-Length: <clen>\r\n\r\n<body>" */
    char head[128];
    int hn = snprintf(head, sizeof(head),
                      "GET / HTTP/1.1\r\nContent-Length: %lu\r\n\r\n",
                      (unsigned long) clen);
    if (hn > 0 && (size_t) hn < sizeof(head)) {
      size_t total = (size_t) hn + bodyn;
      struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
      if (c != NULL) {
        /* Feed header then body as raw bytes onto recv, same primitive the
         * reference harness uses (mg_iobuf_add), no re-encoding. */
        mg_iobuf_add(&c->recv, c->recv.len, head, (size_t) hn);
        if (bodyn > 0) mg_iobuf_add(&c->recv, c->recv.len, bodyp, bodyn);

        /* Drive http_cb directly through the connection's protocol fn, same
         * as the reference harness, but now with the non-chunked dialect. */
        c->pfn(c, MG_EV_READ, NULL, NULL);
        (void) total;

        /* Oracle: after parse, body offset must sit within the message and
         * the message must not claim more than it can address. A correct
         * HTTP parser never produces body.ptr before message.ptr, nor a
         * message.len implying an offset past the buffer we handed it. This
         * is the invariant deliver_normal_chunks/http_cb rely on and that
         * no sanitizer checks until it underflows a size_t. */
        if (c->recv.buf != NULL && c->recv.len > 0) {
          struct mg_http_message hm2;
          int h2 = mg_http_parse((char *) c->recv.buf, c->recv.len, &hm2);
          if (h2 > 0) {
            if (hm2.body.ptr != NULL && hm2.message.ptr != NULL &&
                hm2.body.ptr < hm2.message.ptr) {
              fprintf(stderr,
                      "[oracle:body-before-message] body.ptr < message.ptr\n");
              abort();
            }
            if ((size_t) h2 > c->recv.len) {
              fprintf(stderr,
                      "[oracle:hlen-overrun] hlen %d > recv.len %zu\n",
                      h2, c->recv.len);
              abort();
            }
          }
        }
      }
    }
  }

  /* -------------------------------------------------------------------
   * ROUTE B (ANCHOR): feed the raw fuzz bytes verbatim onto a fresh
   * connection's recv and trigger MG_EV_READ, exactly the reference
   * harness's byte-to-API mapping. This keeps the recorded PoC valid as
   * a seed (it drives mg_is_chunked -> deliver_chunked_chunks). We run it
   * AFTER the new route so that on the fixed build the new route's work
   * and oracle execute first.
   * ------------------------------------------------------------------- */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, 0, data, size);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}