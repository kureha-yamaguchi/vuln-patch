#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 0

#include "mongoose.c"

#include "driver_mock.c"

#ifdef __cplusplus
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#else
int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#endif

/* Event handler: do a bit of real region work (metamorphic-ish probing) on
 * the parsed message, then serve. This keeps us inside the http region. */
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    struct mg_http_serve_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.root_dir = ".";
    mg_http_serve_dir(c, hm, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  /* ---- New route probe: run the chunked-detection / header machinery
   * directly on the fuzzed bytes before we drive the connection. This
   * exercises mg_is_chunked / mg_http_get_header / mg_str_n / mg_unhexn on
   * arbitrary input, which the accepted harness set does not do standalone. */
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse((const char *) data, size, &hm);
    if (hlen > 0) {
      /* Route into the delivery-selection helper's dependencies. */
      (void) mg_is_chunked(&hm);
      struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");
      if (te != NULL && te->ptr != NULL && te->len > 0) {
        /* Parse what getchunk would parse: the hex chunk-size at body start.
         * Only read inside the buffer; do NOT feed this anywhere unsafe. */
        const char *bp = hm.body.ptr;
        const char *end = (const char *) data + size;
        if (bp != NULL && bp >= (const char *) data && bp < end) {
          size_t avail = (size_t) (end - bp);
          size_t scan = avail < 16 ? avail : 16;
          (void) mg_unhexn(bp, scan);
          /* Oracle: mg_is_chunked must agree with the presence of a
           * case-insensitive "chunked" token in Transfer-Encoding. */
          struct mg_str want = mg_str("chunked");
          int saw = 0;
          for (size_t i = 0; i + want.len <= te->len; i++) {
            if (mg_ncasecmp(te->ptr + i, want.ptr, want.len) == 0) { saw = 1; break; }
          }
          /* mg_is_chunked may legitimately also require it be the last token;
           * so only flag the case where is_chunked() claims chunked but no
           * "chunked" substring exists at all -- that would be a clear bug. */
          if (mg_is_chunked(&hm) && !saw) {
            fprintf(stderr,
                    "[oracle:is_chunked] claimed chunked with no 'chunked' token\n");
            abort();
          }
        }
      }
    }
    mg_http_parse(NULL, 0, &hm);
  }

  /* ---- Drive the real public API into http_cb / deliver_chunked_chunks,
   * WITHOUT the TCP/IP stack (MG_ENABLE_TCPIP 0) so connection setup does
   * not touch tcpip.c, and WITHOUT ever writing c->pfn_data ourselves. */
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_connection *c = mg_http_connect(&mgr, "http://127.0.0.1:1", fn, NULL);
  if (c != NULL) {
    /* Feed the fuzzed bytes exactly as the reference harness does:
     * the raw (data,size) become the HTTP receive buffer. */
    mg_iobuf_add(&c->recv, c->recv.len, data, size);

    /* First deliver a READ event: the main anchored route through
     * http_cb -> mg_is_chunked -> deliver_chunked_chunks. The library
     * owns and maintains c->pfn_data across this call. */
    if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);

    /* New route the accepted set does not take: the MG_EV_CLOSE branch of
     * http_cb, which recomputes hm.body.len via pointer subtraction and
     * then re-enters the same deliver_* arithmetic. Only drive it if the
     * connection still has a buffer owned by the library. */
    if (c->pfn != NULL && c->recv.buf != NULL && c->recv.len > 0 && !c->is_closing) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  /* mgr owns c and its recv buffer; let the manager free everything. */
  mg_mgr_free(&mgr);

  return 0;
}