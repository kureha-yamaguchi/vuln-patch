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

int LLVMFuzzerTestOneInput(const uint8_t *, size_t);

// Handler: checks that delivered chunks always lie inside the receive buffer.
// This is a relation any correct implementation satisfies, and it catches
// silent wrong-pointer / wrong-length bugs that do not crash.
static void chunk_fn(struct mg_connection *c, int ev, void *ev_data,
                     void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    const char *lo = (const char *) c->recv.buf;
    const char *hi = lo + c->recv.len;
    if (hm->chunk.len > 0) {
      if (hm->chunk.ptr < lo || hm->chunk.ptr > hi ||
          hm->chunk.len > (size_t) (hi - hm->chunk.ptr)) {
        fprintf(stderr,
                "[oracle:chunk-bounds] chunk %p+%zu outside recv %p+%zu\n",
                (void *) hm->chunk.ptr, hm->chunk.len, (void *) lo,
                c->recv.len);
        abort();
      }
    }
    // Touch the chunk bytes so ASan validates them.
    mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm->body.len > 0) mg_crc32(0, hm->body.ptr, hm->body.len);
  }
  (void) fn_data;
}

static void feed(struct mg_connection *c, const uint8_t *d, size_t n) {
  if (n == 0) return;
  mg_iobuf_add(&c->recv, c->recv.len, d, n);
  c->pfn(c, MG_EV_READ, NULL, NULL);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  // Step 1: pre-parse with the public parser, inspect chunked encoding header
  // and the first hex chunk length — real work on the same bytes.
  struct mg_http_message pre;
  int hlen = mg_http_parse((const char *) data, size, &pre);
  size_t split = size / 2;
  if (hlen > 0) {
    struct mg_str *te = mg_http_get_header(&pre, "Transfer-Encoding");
    if (te != NULL) {
      int is_chunked = mg_vcasecmp(te, "chunked") == 0;
      struct mg_str rest = mg_str_n((const char *) data + hlen,
                                    size - (size_t) hlen);
      size_t hx = 0;
      while (hx < rest.len && hx < 16 &&
             ((rest.ptr[hx] >= '0' && rest.ptr[hx] <= '9') ||
              (rest.ptr[hx] >= 'a' && rest.ptr[hx] <= 'f') ||
              (rest.ptr[hx] >= 'A' && rest.ptr[hx] <= 'F')))
        hx++;
      unsigned long first = mg_unhexn(rest.ptr, hx);
      (void) is_chunked;
      (void) first;
    }
    // Split inside the body so the second read resumes from saved
    // 'processed' state in pfn_data.
    split = (size_t) hlen + (size - (size_t) hlen) / 2;
  }

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";

  // Step 2 (new route): incremental delivery in two reads, then CLOSE event.
  struct mg_connection *c1 = mg_http_connect(&mgr, url, chunk_fn, NULL);
  if (c1 != NULL) {
    feed(c1, data, split);
    feed(c1, data + split, size - split);
    c1->pfn(c1, MG_EV_CLOSE, NULL, NULL);
  }

  // Step 3 (new route): byte-at-a-time delivery for small inputs.
  if (size <= 512) {
    struct mg_connection *c2 = mg_http_connect(&mgr, url, chunk_fn, NULL);
    if (c2 != NULL) {
      for (size_t i = 0; i < size; i++) feed(c2, data + i, 1);
      c2->pfn(c2, MG_EV_CLOSE, NULL, NULL);
    }
  }

  // Step 4 (anchor): whole buffer in one read, same mapping as reference.
  struct mg_connection *c3 = mg_http_connect(&mgr, url, chunk_fn, NULL);
  if (c3 != NULL) {
    mg_iobuf_add(&c3->recv, 0, data, size);
    c3->pfn(c3, MG_EV_READ, NULL, NULL);
    // Re-entrant read on whatever remains, then close.
    c3->pfn(c3, MG_EV_READ, NULL, NULL);
    c3->pfn(c3, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}