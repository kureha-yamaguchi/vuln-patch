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

  /* ----------------------------------------------------------------------
   * ANCHOR: feed the raw PoC bytes into the recv buffer exactly as the
   * reference harness does (no length prefix, no re-encoding), then drive
   * MG_EV_READ so http_cb parses them. The recorded PoC has a chunked
   * Transfer-Encoding header, so this reaches deliver_chunked_chunks the
   * same way the reference harness does and reproduces the seed crash.
   * -------------------------------------------------------------------- */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, 0, data, size);
      /* Drive the parse/deliver pipeline over the untouched PoC bytes. */
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  }

  /* ----------------------------------------------------------------------
   * EXPLORE (H2): deliver_normal_chunks.
   *
   * Build a NON-chunked request in-harness: a request line, a
   * Content-Length header whose value is carved directly from the fuzz
   * bytes (full range, unclamped), then a short body made of the remaining
   * fuzz bytes. http_cb sees mg_is_chunked()==false and routes into
   * deliver_normal_chunks, where c->recv.len - hlen and message/body
   * lengths are trusted the same way the chunked helper trusts `processed`.
   *
   * We additionally exercise the MG_EV_CLOSE path, where http_cb
   * recomputes hm.message.len / hm.body.len from c->recv.len before
   * delivery -- a second, distinct route into the same region.
   * -------------------------------------------------------------------- */
  {
    /* Carve a Content-Length value from the first bytes. We let the fuzzer
     * own the ASCII digits by splicing a textual length taken from the
     * leading bytes; this keeps the value fully attacker controlled and
     * able to mismatch the actual buffered body size. */
    size_t off = 0;

    /* Derive a decimal length string from up to the first 8 bytes. */
    char lenbuf[24];
    size_t li = 0;
    unsigned long clen = 0;
    while (off < size && li < 8) {
      unsigned char b = data[off++];
      clen = clen * 10 + (b % 10);   /* digits derived from fuzz bytes */
    }
    /* Also allow clen to be large / mismatched: fold in more entropy. */
    if (off < size) clen += (unsigned long) data[off++] * 251u;
    li = (size_t) snprintf(lenbuf, sizeof(lenbuf), "%lu", clen);

    /* Remaining bytes become the body payload. */
    const uint8_t *body = data + off;
    size_t body_len = (off <= size) ? (size - off) : 0;

    /* Assemble: "GET / HTTP/1.1\r\nContent-Length: <clen>\r\n\r\n<body>" */
    const char *reqline = "GET / HTTP/1.1\r\nContent-Length: ";
    const char *crlf2 = "\r\n\r\n";
    size_t total = strlen(reqline) + li + strlen(crlf2) + body_len;

    uint8_t *req = (uint8_t *) malloc(total + 1);
    if (req != NULL) {
      size_t p = 0;
      memcpy(req + p, reqline, strlen(reqline)); p += strlen(reqline);
      memcpy(req + p, lenbuf, li);               p += li;
      memcpy(req + p, crlf2, strlen(crlf2));      p += strlen(crlf2);
      if (body_len > 0) { memcpy(req + p, body, body_len); p += body_len; }
      req[p] = 0;

      /* Route 1: normal READ delivery -> deliver_normal_chunks with a
       * Content-Length that may exceed the buffered body. */
      struct mg_connection *c2 = mg_http_connect(&mgr, url, fn, NULL);
      if (c2 != NULL) {
        mg_iobuf_add(&c2->recv, 0, req, p);
        c2->pfn(c2, MG_EV_READ, NULL, NULL);
      }

      /* Route 2: CLOSE path -- http_cb recomputes message.len/body.len
       * from c->recv.len, then still calls deliver_normal_chunks. Partial
       * body + close exercises the recompute + subtraction path. */
      struct mg_connection *c3 = mg_http_connect(&mgr, url, fn, NULL);
      if (c3 != NULL) {
        /* Add only the header portion plus a truncated body so that
         * message.len (from Content-Length) and recv.len disagree. */
        size_t hdr_only = total - body_len;             /* header bytes */
        size_t partial = hdr_only + (body_len / 2);     /* truncated body */
        if (partial > p) partial = p;
        mg_iobuf_add(&c3->recv, 0, req, partial);
        c3->pfn(c3, MG_EV_CLOSE, NULL, NULL);
      }

      free(req);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}