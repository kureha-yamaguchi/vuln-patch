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

// Oracle: any chunk delivered via MG_EV_HTTP_CHUNK must lie entirely inside
// the connection's receive buffer. deliver_chunked_chunks memmoves chunk data
// toward the front of the buffer, so a correct implementation can never hand
// out a chunk that extends past recv.buf + recv.len.
static void check_chunk(struct mg_connection *c, struct mg_http_message *hm) {
  const char *b = (const char *) c->recv.buf;
  const char *e = b + c->recv.len;
  if (hm->chunk.len == 0) return;
  if (b == NULL || hm->chunk.ptr < b || hm->chunk.len > c->recv.len ||
      hm->chunk.ptr + hm->chunk.len > e) {
    fprintf(stderr,
            "[oracle:chunk-bounds] chunk ptr/len (%p,%lu) outside recv "
            "(%p,%lu)\n",
            (void *) hm->chunk.ptr, (unsigned long) hm->chunk.len, (void *) b,
            (unsigned long) c->recv.len);
    abort();
  }
}

// Handler for the listener-route (server side, fragmented delivery)
static void lfn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    check_chunk(c, (struct mg_http_message *) ev_data);
  }
  (void) fn_data;
}

// Handler for the anchored client route (same as reference harness)
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_CHUNK) {
    check_chunk(c, (struct mg_http_message *) ev_data);
  } else if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  // NEW ROUTE: http_cb installed via mg_http_listen; the same bytes are
  // delivered as a fragmented TCP stream (two MG_EV_READs) followed by
  // MG_EV_CLOSE. This exercises the c->pfn_data "processed" mark carried
  // across re-entries of deliver_chunked_chunks, and the CLOSE-path body
  // length computation in http_cb.
  {
    struct mg_connection *lc =
        mg_http_listen(&mgr, "http://0.0.0.0:8000", lfn, NULL);
    if (lc != NULL && lc->pfn != NULL) {
      size_t half = size / 2;
      if (half > 0) {
        mg_iobuf_add(&lc->recv, lc->recv.len, data, half);
        lc->pfn(lc, MG_EV_READ, NULL, NULL);
      }
      if (!lc->is_closing) {
        mg_iobuf_add(&lc->recv, lc->recv.len, data + half, size - half);
        lc->pfn(lc, MG_EV_READ, NULL, NULL);
      }
      if (!lc->is_closing && lc->recv.len > 0) {
        lc->pfn(lc, MG_EV_CLOSE, NULL, NULL);
      }
    }
  }

  // ANCHOR: same bytes-to-API mapping as the reference harness.
  {
    const char *url = "http://localhost:12345";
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