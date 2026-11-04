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

static void nfn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Oracle: body must lie within message, both within the recv buffer. */
    struct mg_iobuf *io = &c->recv;
    size_t hlen = (size_t) (hm->body.ptr - hm->message.ptr);
    if (hm->body.len > hm->message.len) {
      fprintf(stderr, "[oracle:body-gt-message] body.len=%zu message.len=%zu\n",
              hm->body.len, hm->message.len);
      abort();
    }
    if (hm->message.len > io->len) {
      fprintf(stderr, "[oracle:message-gt-recv] message.len=%zu recv.len=%zu\n",
              hm->message.len, io->len);
      abort();
    }
    (void) hlen;
  }
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm->chunk.ptr != NULL &&
        hm->chunk.ptr + hm->chunk.len >
            (char *) c->recv.buf + c->recv.len) {
      fprintf(stderr, "[oracle:chunk-oob] chunk past recv end\n");
      abort();
    }
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  /* Carve the controlling field: the first byte picks a Content-Length value
   * that is deliberately allowed to be inconsistent with the actual body. The
   * rest of the input is the fuzzer-owned payload (headers + body). We build a
   * non-chunked HTTP request container in the harness so http_cb takes the
   * else-branch into deliver_normal_chunks. */
  size_t clen = (size_t) data[0];           /* fuzzer owns N, unclamped range */
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  /* Build a request. Request line + Content-Length header + payload as body.
   * We do NOT make Content-Length agree with plen; the fuzzer drives the
   * mismatch that exercises the deliver_normal_chunks length arithmetic. */
  char hdr[128];
  int hn = mg_snprintf(hdr, sizeof(hdr),
                       "POST / HTTP/1.1\r\nContent-Length: %lu\r\n\r\n",
                       (unsigned long) clen);
  if (hn <= 0 || (size_t) hn >= sizeof(hdr)) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, nfn, NULL);
  if (c != NULL) {
    /* Splice the constructed non-chunked request into the recv buffer:
     * fixed header bytes first, then the fuzzer-owned body bytes verbatim
     * (same byte-to-API mapping as the reference harness for the payload). */
    mg_iobuf_add(&c->recv, c->recv.len, hdr, (size_t) hn);
    mg_iobuf_add(&c->recv, c->recv.len, payload, plen);

    /* Pre-parse to exercise mg_http_get_header on the attacker-controlled
     * header boundary before delivering (opens the get_header route). */
    struct mg_http_message hm;
    if (mg_http_parse((char *) c->recv.buf, c->recv.len, &hm) > 0) {
      mg_http_get_header(&hm, "Content-Length");
      mg_http_get_header(&hm, "Transfer-Encoding");
    }

    /* Drive http_cb -> deliver_normal_chunks on the READ path. */
    c->pfn(c, MG_EV_READ, NULL, NULL);

    /* Then drive the CLOSE path: http_cb recomputes message.len/body.len
     * from recv.len, exercising the symmetric length assumption. */
    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);

  return 0;
}