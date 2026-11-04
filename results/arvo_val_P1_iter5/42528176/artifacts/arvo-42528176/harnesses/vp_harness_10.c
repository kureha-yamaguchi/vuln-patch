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

// User handler: checks an invariant any correct chunk delivery must satisfy:
// the delivered chunk lies entirely inside the connection's receive buffer.
static void ufn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    const char *lo = (const char *) c->recv.buf;
    const char *hi = lo + c->recv.len;
    if (hm->chunk.len > 0 &&
        (hm->chunk.ptr < lo || hm->chunk.ptr > hi ||
         hm->chunk.len > (size_t) (hi - hm->chunk.ptr))) {
      fprintf(stderr,
              "[oracle:chunk-outside-recv] chunk ptr/len %p/%zu outside "
              "recv %p/%zu\n",
              (void *) hm->chunk.ptr, hm->chunk.len, (void *) lo,
              c->recv.len);
      abort();
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm->message.len > c->recv.len) {
      fprintf(stderr, "[oracle:msg-exceeds-recv] message.len %zu > recv %zu\n",
              hm->message.len, c->recv.len);
      abort();
    }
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

  const char *url = "http://localhost:12345";

  // Route 1 (anchor b): deliver the raw fuzz bytes through a FULL HTTP request
  // that we build in the harness so the fuzzer starts inside the chunked
  // dialect. The chunk hex-size token and chunk data come straight from the
  // fuzzer so dl/pl/ofs can be driven negative-ish via underflow.
  //
  // Container: request line + Transfer-Encoding: chunked header, then the
  // fuzz bytes spliced in as the chunk body. We split the fuzz input: a few
  // leading bytes form the hex chunk-size token (attacker-controlled length
  // field) and the rest is raw chunk data.
  {
    // carve: first byte selects how many fuzz bytes become the hex size token
    size_t tokn = (size_t) (data[0] % 8);  // 0..7 hex chars
    if (tokn > size - 1) tokn = size - 1;
    const uint8_t *rest = data + 1;
    size_t restn = size - 1;

    const char *head =
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    size_t headn = strlen(head);

    // total request = head + hex-token + "\r\n" + remaining-fuzz-bytes
    size_t total = headn + tokn + 2 + (restn - (tokn <= restn ? tokn : restn));
    size_t databytes = restn - (tokn <= restn ? tokn : restn);
    char *req = (char *) malloc(total + 1);
    if (req != NULL) {
      size_t off = 0;
      memcpy(req + off, head, headn);
      off += headn;
      if (tokn > 0) {
        memcpy(req + off, rest, tokn);  // attacker hex size token (raw bytes)
        off += tokn;
      }
      req[off++] = '\r';
      req[off++] = '\n';
      if (databytes > 0) {
        memcpy(req + off, rest + tokn, databytes);
        off += databytes;
      }

      struct mg_connection *c = mg_http_connect(&mgr, url, ufn, NULL);
      if (c != NULL) {
        c->is_client = 0;
        c->is_accepted = 1;
        mg_iobuf_add(&c->recv, c->recv.len, req, off);
        // First drive the READ path (real work on the fixed build).
        c->pfn(c, MG_EV_READ, NULL, NULL);
        // Then drive the H1 variant: connection CLOSE mid-chunk, which
        // recomputes hm.message.len/body.len from recv.len before chunk
        // delivery, exercising deliver_chunked_chunks via the close path.
        if (c->recv.buf != NULL && c->recv.len > 0) {
          c->pfn(c, MG_EV_CLOSE, NULL, NULL);
        }
      }
      free(req);
    }
  }

  // Route 2 (close-path on raw fuzz bytes): feed the unmodified fuzz input as
  // the receive buffer and fire MG_EV_CLOSE directly, so if the bytes already
  // parse as a chunked request, deliver_chunked_chunks runs with
  // message.len/body.len derived from recv.len at close time.
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, ufn, NULL);
    if (c != NULL) {
      c->is_client = 0;
      c->is_accepted = 1;
      mg_iobuf_add(&c->recv, c->recv.len, data, size);
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}