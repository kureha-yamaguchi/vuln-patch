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

/*
 * ROUTE: reach deliver_chunked_chunks through the SERVER side rather than the
 * reference harness's mg_http_connect() client path. We use mg_http_listen()
 * to create a listening connection, then mg_alloc_conn() to synthesise an
 * accepted inbound connection whose c->pfn is the HTTP handler (http_cb).
 *
 * Difference from the accepted harness:
 *   - new public entry point mg_http_listen()
 *   - inbound (accepted) connection with c->is_accepted = 1, which makes
 *     http_cb take the `if (c->is_accepted) c->is_resp = 1;` branch and the
 *     is_resp break path in a state the client-side harness never reaches.
 *   - we also EXERCISE the input twice: once by feeding the raw bytes to the
 *     chunked path via MG_EV_READ, and once via MG_EV_CLOSE to drive the
 *     "client closed without Content-Length" branch in http_cb that computes
 *     hm.body.len from recv.len — a sibling route into the same region.
 *
 * Also a metamorphic oracle on mg_is_chunked / getchunk via mg_http_parse:
 * a well-formed chunked message parsed twice must yield identical header
 * offset (hlen), since mg_http_parse is a pure function of its input.
 */

static void srv_fn(struct mg_connection *c, int ev, void *ev_data,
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

  /* Metamorphic / sanity: mg_http_parse is deterministic. */
  {
    struct mg_http_message hm1, hm2;
    int r1 = mg_http_parse((const char *) data, size, &hm1);
    int r2 = mg_http_parse((const char *) data, size, &hm2);
    if (r1 != r2) {
      fprintf(stderr, "[oracle:parse-determinism] %d != %d\n", r1, r2);
      abort();
    }
    if (r1 > 0 && mg_is_chunked(&hm1) != mg_is_chunked(&hm2)) {
      fprintf(stderr, "[oracle:chunked-determinism] mismatch\n");
      abort();
    }
  }

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  /* New public entry point: a listening HTTP server connection. */
  struct mg_connection *ls =
      mg_http_listen(&mgr, "http://0.0.0.0:12345", srv_fn, NULL);

  if (ls != NULL) {
    /* Synthesise an accepted inbound connection bound to the HTTP handler. */
    struct mg_connection *c = mg_alloc_conn(&mgr);
    if (c != NULL) {
      c->mgr = &mgr;
      c->is_accepted = 1;
      c->is_client = 0;
      c->pfn = ls->pfn;            /* http_cb installed by mg_http_listen */
      c->pfn_data = ls->pfn_data;
      c->fn = ls->fn;
      c->fn_data = ls->fn_data;

      /* Feed the fuzz bytes into the inbound receive buffer and drive the
       * HTTP state machine -> deliver_chunked_chunks via the server path. */
      mg_iobuf_add(&c->recv, c->recv.len, data, size);
      c->pfn(c, MG_EV_READ, NULL, NULL);

      /* Sibling route: if anything survived, drive the CLOSE branch which
       * recomputes hm.body.len from recv.len in http_cb before delivering
       * chunks — a different way to size the memmove in the region. */
      if (c->recv.buf != NULL && c->recv.len > 0) {
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }

      /* Clean up the synthetic connection. */
      mg_iobuf_free(&c->recv);
      mg_iobuf_free(&c->send);
      free(c);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);

  return 0;
}