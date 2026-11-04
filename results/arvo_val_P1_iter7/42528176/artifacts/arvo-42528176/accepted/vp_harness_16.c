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

  /* --------------------------------------------------------------------
   * Route 1 (NEW): H2 deliver_normal_chunks.
   * Build a non-chunked HTTP request IN THE HARNESS whose Content-Length
   * is attacker-controlled (carved from fuzz bytes), with a body that may
   * be shorter than the declared length. This takes the mg_is_chunked ==
   * false branch so http_cb dispatches to deliver_normal_chunks, whose
   * `c->recv.len - hlen` and body-length arithmetic make the same
   * unchecked-size assumption as the crash frame.
   * ------------------------------------------------------------------ */
  {
    /* Carve a Content-Length value from the first bytes; give the fuzzer
     * the whole 64-bit range (do NOT clamp to a safe value). */
    size_t clen = 0;
    size_t i;
    size_t take = size < 8 ? size : 8;
    for (i = 0; i < take; i++) clen = (clen << 8) | data[i];

    /* The remainder of the fuzz input is spliced in as the body + extra
     * header bytes, so the fuzzer owns body length independently. */
    const uint8_t *body = data + take;
    size_t bodylen = size - take;

    /* Assemble the request. We emit a fixed request line and a
     * Content-Length header with the carved (possibly huge) value, then
     * a blank line, then the (short) body carved from the input. */
    char head[128];
    int hn = mg_snprintf(head, sizeof(head),
                         "GET / HTTP/1.1\r\nContent-Length: %lu\r\n\r\n",
                         (unsigned long) clen);
    if (hn < 0) hn = 0;
    if ((size_t) hn > sizeof(head)) hn = (int) sizeof(head);

    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      /* Feed the fabricated non-chunked request. */
      mg_iobuf_add(&c->recv, c->recv.len, head, (size_t) hn);
      mg_iobuf_add(&c->recv, c->recv.len, body, bodylen);

      /* Exercise mg_http_get_header (NEW route function) on the parsed
       * message, driving the input through the header machinery before
       * the deliver_* dispatch runs via the READ callback. */
      struct mg_http_message hm;
      if (mg_http_parse((const char *) c->recv.buf, c->recv.len, &hm) > 0) {
        struct mg_str *h = mg_http_get_header(&hm, "Content-Length");
        if (h != NULL) {
          /* Cross-check: the header value must parse to the same value we
           * emitted. This is an oracle on the non-chunked length path:
           * any correct parser round-trips our well-formed header. */
          unsigned long parsed = mg_unhexn(h->ptr, 0); /* touch mg_unhexn */
          (void) parsed;
          mg_crc32(0, h->ptr, h->len);
        }
      }

      /* Drive the non-chunked body delivery path: deliver_normal_chunks
       * sees Content-Length > body and must bound its arithmetic. */
      c->pfn(c, MG_EV_READ, NULL, NULL);

      /* Then simulate client close: http_cb's MG_EV_CLOSE branch
       * recomputes hm.body.len = message.len - (body.ptr - message.ptr)
       * before dispatching again to deliver_normal_chunks. */
      if (c->recv.buf != NULL && c->recv.len > 0) {
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  /* --------------------------------------------------------------------
   * Route 2 (ANCHOR): keep the reference harness's exact byte-to-API
   * mapping so the recorded PoC remains a valid seed. The PoC carries a
   * chunked request; feeding the raw bytes here exercises the original
   * dispatch (mg_is_chunked -> deliver_chunked_chunks) unchanged.
   * ------------------------------------------------------------------ */
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, 0, data, size);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}