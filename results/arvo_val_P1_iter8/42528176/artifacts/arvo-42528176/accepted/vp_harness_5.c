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

/* H4: drive http_cb via MG_EV_CLOSE on an incomplete/truncated request.
 *
 * Route distinct from the accepted set:
 *   - we deliver the buffered partial request to http_cb with ev==MG_EV_CLOSE,
 *     exercising the close-path body.len computation
 *         hm.body.len = hm.message.len - (hm.body.ptr - hm.message.ptr);
 *     which assumes body.ptr lies after message.ptr within the buffer.
 *   - we call mg_is_chunked() and mg_http_get_header() directly (functions
 *     not yet exercised by the set) as a real pre-step, and run an oracle
 *     over the parsed message before the anchored close delivery.
 *
 * The anchored input mapping stays identical to the reference harness:
 * raw (data,size) bytes are added to c->recv and parsed as HTTP.
 */

static void h4_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /* First, a cheap pure-parse pass to run an oracle and touch
   * mg_is_chunked / mg_http_get_header on the fuzzed bytes directly. */
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse((const char *) data, size, &hm);
    if (hlen > 0) {
      /* mg_is_chunked + mg_http_get_header: not yet exercised by the set. */
      struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");
      bool chunked = mg_is_chunked(&hm);

      /* Oracle: mg_is_chunked claims chunked iff a Transfer-Encoding header
       * exists whose value case-insensitively matches "chunked". If
       * mg_is_chunked returns true but no such header is present, that is a
       * contradiction no correct implementation should produce. */
      if (chunked && te == NULL) {
        fprintf(stderr,
                "[oracle:chunked-without-te] mg_is_chunked true but no "
                "Transfer-Encoding header\n");
        abort();
      }

      /* Oracle: body.ptr must lie within [message.ptr, message.ptr+recv].
       * The close-path arithmetic in http_cb relies on this ordering; if the
       * parser itself places body.ptr before message.ptr, the subtraction in
       * http_cb underflows. Flag it here where we can describe it. */
      if (hm.body.ptr != NULL && hm.message.ptr != NULL) {
        if (hm.body.ptr < hm.message.ptr) {
          fprintf(stderr,
                  "[oracle:body-before-message] body.ptr precedes "
                  "message.ptr\n");
          abort();
        }
      }
    }
    mg_http_parse(NULL, 0, &hm);
  }

  /* Now drive the real transport into http_cb with a CLOSE event on the
   * buffered partial request. */
  {
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, h4_fn, NULL);
    if (c != NULL) {
      /* Buffer the (possibly truncated / malformed) request bytes. */
      mg_iobuf_add(&c->recv, c->recv.len, data, size);

      /* H4 route: deliver as CLOSE, so http_cb takes the MG_EV_CLOSE branch
       * and computes hm.body.len via the message/body subtraction before
       * dispatching into deliver_chunked_chunks / deliver_normal_chunks on
       * the still-incomplete buffer. This is a path the accepted set (which
       * uses MG_EV_READ) does not take. */
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}