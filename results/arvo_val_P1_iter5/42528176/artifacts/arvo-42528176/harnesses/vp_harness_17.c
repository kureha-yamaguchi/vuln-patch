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
  struct mg_http_serve_opts opts;
  memset(&opts, 0, sizeof(opts));
  opts.root_dir = ".";
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  /* ---------------------------------------------------------------
   * NEW ROUTE (H2): non-chunked body with a fuzzer-controlled
   * Content-Length, delivered through the MG_EV_CLOSE path.
   *
   * On MG_EV_CLOSE http_cb recomputes:
   *     hm.message.len = c->recv.len;
   *     hm.body.len    = hm.message.len - (hm.body.ptr - hm.message.ptr);
   * then, because the request is NOT chunked, dispatches into
   *     deliver_normal_chunks(c, hlen, &hm, &next);
   * which makes the symmetric (len - hlen / message.len) assumption.
   *
   * We build a real HTTP request container in-harness: a request
   * line + "Content-Length: <N>" header where N is carved straight
   * from the fuzz bytes (NOT clamped), then splice the remaining
   * fuzz bytes in as the body. This steers the parser into the
   * non-chunked delivery helper with inconsistent lengths.
   * This route uses mg_call / deliver_normal_chunks via the CLOSE
   * event, which no accepted harness drives.
   * --------------------------------------------------------------- */
  {
    /* carve a declared Content-Length value from the first bytes */
    unsigned long clen = 0;
    size_t take = size < 8 ? size : 8;
    for (size_t i = 0; i < take; i++) clen = clen * 251u + data[i];
    clen %= 100000000ul;  /* keep the decimal token bounded, value still wild */

    char head[128];
    int hn = mg_snprintf(head, sizeof(head),
                         "GET / HTTP/1.1\r\nContent-Length: %lu\r\n\r\n",
                         clen);
    if (hn > 0 && (size_t) hn < sizeof(head)) {
      struct mg_mgr mgr;
      mg_mgr_init(&mgr);
      struct mg_tcpip_if mif;
      memset(&mif, 0, sizeof(mif));
      mif.ip = 0x01020304;
      mif.mask = 255;
      mif.gw = 0x01010101;
      mif.driver = &mg_tcpip_driver_mock;
      mg_tcpip_init(&mgr, &mif);

      const char *url = "http://localhost:12345";
      struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
      if (c != NULL) {
        /* header bytes we built, then the fuzz payload as the body */
        mg_iobuf_add(&c->recv, c->recv.len, head, (size_t) hn);
        mg_iobuf_add(&c->recv, c->recv.len, data, size);
        /* CLOSE path: message.len/body.len recomputed from recv.len,
         * then deliver_normal_chunks with an inconsistent Content-Length */
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }

      mg_mgr_free(&mgr);
      mg_tcpip_free(&mif);
    }
  }

  /* ---------------------------------------------------------------
   * ANCHOR: feed the raw PoC bytes to the API exactly as the
   * reference harness does, so the recorded PoC still reaches its
   * site on the vulnerable build. (If the fix is complete this runs
   * clean and only the new route above matters.)
   * --------------------------------------------------------------- */
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    struct mg_tcpip_if mif;
    memset(&mif, 0, sizeof(mif));
    mif.ip = 0x01020304;
    mif.mask = 255;
    mif.gw = 0x01010101;
    mif.driver = &mg_tcpip_driver_mock;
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