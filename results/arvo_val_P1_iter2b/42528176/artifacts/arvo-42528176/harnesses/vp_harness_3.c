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

/* Server-side handler. On each delivered chunk, mutate c->recv so the
 * re-entrancy branch `if (c->recv.len != saved)` inside deliver_chunked_chunks
 * fires -- this is the assumption the negative-size bug violates when
 * hlen + processed / del drift out of range. */
static void srv_fn(struct mg_connection *c, int ev, void *ev_data,
                   void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Touch the header the chunked path depends on. */
    (void) mg_http_get_header(hm, "Transfer-Encoding");
    /* Perturb recv length to exercise the saved!=len recovery path. */
    if (c->recv.len > 1) mg_iobuf_del(&c->recv, 0, 1);
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    struct mg_http_serve_opts opts = {.root_dir = "."};
    mg_http_serve_dir(c, hm, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* NEW ROUTE: server-side listener path into http_cb, not the client
   * connect path used by the reference harness. */
  struct mg_connection *lsn =
      mg_http_listen(&mgr, "http://0.0.0.0:0", srv_fn, NULL);

  if (lsn != NULL) {
    /* Fabricate an accepted connection off the listener so the server
     * branch (is_accepted / is_resp) of http_cb is taken. */
    struct mg_connection *c = mg_alloc_conn(&mgr);
    if (c != NULL) {
      c->mgr = &mgr;
      c->is_accepted = 1;
      c->is_client = 0;
      c->fn = lsn->fn;
      c->fn_data = lsn->fn_data;
      c->pfn = lsn->pfn;        /* http protocol handler == http_cb */
      c->pfn_data = lsn->pfn_data;
      LIST_ADD_HEAD(struct mg_connection, &mgr.conns, c);

      /* Feed the fuzzed bytes verbatim, same bytes->API mapping as the
       * reference harness (mg_iobuf_add then drive the protocol fn). */
      mg_iobuf_add(&c->recv, c->recv.len, data, size);

      if (c->pfn != NULL) {
        c->pfn(c, MG_EV_READ, NULL, NULL);
        /* Second drive: exercise the CLOSE branch of http_cb, which sets
         * hm.message.len = c->recv.len without re-parsing a body length,
         * another entry into deliver_chunked_chunks with different state. */
        if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_closing) {
          c->pfn(c, MG_EV_CLOSE, NULL, NULL);
        }
      }
    }
  }

  mg_mgr_free(&mgr);
  return 0;
}