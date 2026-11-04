#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 0

#include "mongoose.c"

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

static void ev_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

// Drive http_cb directly on a minimally-constructed connection so we avoid
// any TCP/IP stack / address-resolution setup (which was the harness's own
// fault last time). The HTTP protocol handler is the c->pfn installed by
// mg_http_connect; here we invoke http_cb explicitly, which is the same
// internal handler, against a connection whose recv buffer we fill ourselves.

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  if (!inited) {
    mg_log_set(MG_LL_NONE);
    inited = 1;
  }

  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_connection *c = mg_alloc_conn(&mgr);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }
  c->mgr = &mgr;
  c->is_client = 1;
  c->fn = ev_fn;
  c->fn_data = NULL;
  c->pfn = http_cb;   // install the HTTP protocol handler
  c->pfn_data = NULL;

  // ----- ANCHOR: feed the PoC bytes to the API exactly as the reference
  // harness does: raw (data,size) copied into c->recv, then drive MG_EV_READ.
  // This keeps the recorded PoC a valid crashing seed for the chunked path
  // and lets mutations explore the non-chunked (Content-Length) branch into
  // deliver_normal_chunks (H2).
  mg_iobuf_add(&c->recv, c->recv.len, data, size);

  // Drive the handler. http_cb loops while recv.len > 0; a single READ
  // event exercises both mg_is_chunked routing and the deliver_* arithmetic.
  http_cb(c, MG_EV_READ, NULL, NULL);

  // ----- EXPLORE H2: force the non-chunked Content-Length body path.
  // Build a synthetic request with a Content-Length larger than the actual
  // delivered body, splicing fuzzer-owned bytes into the length field and the
  // (partial) body so deliver_normal_chunks sees message.len/body.len
  // arithmetic over recv.len that can underflow. We do this on a fresh
  // connection to keep per-input work clean and avoid re-entrant state from
  // the anchor above.
  {
    struct mg_connection *c2 = mg_alloc_conn(&mgr);
    if (c2 != NULL) {
      c2->mgr = &mgr;
      c2->is_client = 1;
      c2->fn = ev_fn;
      c2->fn_data = NULL;
      c2->pfn = http_cb;
      c2->pfn_data = NULL;

      // Carve an attacker-controlled Content-Length from the first bytes.
      // Give libFuzzer the full range: do not clamp the value.
      unsigned long clen = 0;
      size_t nlen = size < 8 ? size : 8;
      for (size_t i = 0; i < nlen; i++) {
        clen = clen * 31u + data[i];
      }

      // Treat the remainder as the (possibly short / empty) body.
      const uint8_t *body = data;
      size_t body_len = size;

      char head[128];
      int hn = mg_snprintf(head, sizeof(head),
                           "POST / HTTP/1.1\r\nContent-Length: %lu\r\n\r\n",
                           clen);
      if (hn > 0 && (size_t) hn < sizeof(head)) {
        // Headers first (complete, so mg_http_parse returns hlen > 0).
        mg_iobuf_add(&c2->recv, c2->recv.len, head, (size_t) hn);
        // Then a partial body that is shorter than Content-Length claims.
        mg_iobuf_add(&c2->recv, c2->recv.len, body, body_len);

        // Deliver as a READ: non-chunked -> deliver_normal_chunks.
        http_cb(c2, MG_EV_READ, NULL, NULL);

        // Then a CLOSE event: http_cb recomputes
        //   hm.body.len = message.len - (body.ptr - message.ptr)
        // over recv.len, another place the length assumption can break.
        http_cb(c2, MG_EV_CLOSE, NULL, NULL);
      }
    }
  }

  mg_mgr_free(&mgr);
  return 0;
}