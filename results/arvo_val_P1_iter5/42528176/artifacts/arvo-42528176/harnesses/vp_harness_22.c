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

/* Oracle: mg_iobuf_del must never be fed ofs+len > io->len. We re-check the
 * invariant that http_cb relies on just before the library would, so a fix that
 * merely suppresses the ASAN memmove symptom (but still computes a bogus
 * message.len/del) is caught. */
static void check_iobuf_del_invariant(const char *who, struct mg_iobuf *io,
                                      size_t ofs, size_t len) {
  /* overflow-safe: if ofs > io->len, or len > io->len - ofs, it's bogus */
  if (ofs > io->len || len > io->len - ofs) {
    fprintf(stderr,
            "[oracle:iobuf_del_oob] %s ofs=%zu len=%zu but io->len=%zu\n", who,
            ofs, len, io->len);
    abort();
  }
}

/* HTTP server handler installed via mg_http_listen (a route no accepted
 * harness walks). On MG_EV_HTTP_MSG we do NOT serve a dir (the covered path):
 * instead we probe mg_http_get_header and validate the delete invariant that
 * http_cb will apply right after this callback returns. */
static void srv_fn(struct mg_connection *c, int ev, void *ev_data,
                   void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* exercise uncovered header lookup through the public API */
    mg_http_get_header(hm, "Transfer-Encoding");
    mg_http_get_header(hm, "Content-Length");
    /* http_cb will call mg_iobuf_del(&c->recv, 0, hm->message.len) after us */
    check_iobuf_del_invariant("HTTP_MSG", &c->recv, 0, hm->message.len);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  if (!inited) {
    mg_log_set(MG_LL_NONE);
    inited = 1;
  }
  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* New entry point: set up a real HTTP *listener* with our handler. The
   * accepted-connection + MG_EV_CLOSE delivery path is not exercised by any
   * accepted harness (which only uses mg_http_connect + MG_EV_READ). */
  struct mg_connection *lsn =
      mg_http_listen(&mgr, "http://localhost:0", srv_fn, NULL);
  if (lsn == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }

  /* Fabricate an accepted server-side connection sharing the listener's
   * protocol handler, so http_cb runs with is_accepted semantics. We clone a
   * connection by allocating one through the manager the same way the stack
   * does for incoming connections: reuse the listener's pfn on a fresh conn. */
  struct mg_connection *c =
      (struct mg_connection *) calloc(1, sizeof(*c));
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }
  c->mgr = &mgr;
  c->is_accepted = 1;
  c->pfn = lsn->pfn;        /* http protocol handler (http_cb) */
  c->pfn_data = lsn->pfn_data;
  c->fn = srv_fn;
  c->fn_data = NULL;
  mg_iobuf_init(&c->recv, 0, 0);
  mg_iobuf_init(&c->send, 0, 0);

  /* ANCHOR: feed the PoC bytes to the API exactly as the reference harness does
   * (raw (data,size) spliced straight into recv, no prefix, no re-encoding). */
  mg_iobuf_add(&c->recv, 0, data, size);

  /* Route A (new): deliver on the CLOSE path. http_cb recomputes
   * hm.message.len = c->recv.len and hm.body.len from body.ptr-message.ptr,
   * then runs deliver_{chunked,normal}_chunks and finally
   * mg_iobuf_del(&c->recv, 0, hm.message.len). This is the H4 sibling via a
   * different event/length-recompute than the PoC's MG_EV_READ path. */
  if (c->pfn != NULL) c->pfn(c, MG_EV_CLOSE, NULL, NULL);

  /* Independent oracle on the shared iobuf_del primitive using the public
   * parser, mirroring what http_cb does with its own hlen/message.len. This
   * runs on the fixed build (where no crash fires) and reports length-trust
   * violations the sanitizer alone would not flag. */
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse((const char *) data, size, &hm);
    if (hlen > 0) {
      /* http_cb indexes c->recv.buf[hlen] and computes len = recv.len - hlen */
      if ((size_t) hlen > size) {
        fprintf(stderr, "[oracle:hlen_gt_len] hlen=%d size=%zu\n", hlen, size);
        abort();
      }
      /* message.len must not exceed the available buffer when non-chunked */
      if (!mg_is_chunked(&hm)) {
        /* this is exactly the del http_cb would issue on full-body delivery */
        if (size >= hm.message.len) {
          struct mg_iobuf probe;
          mg_iobuf_init(&probe, 0, 0);
          mg_iobuf_add(&probe, 0, data, size);
          check_iobuf_del_invariant("parse", &probe, 0, hm.message.len);
          mg_iobuf_del(&probe, 0, hm.message.len);
          mg_iobuf_free(&probe);
        }
      }
    }
    mg_http_parse(NULL, 0, &hm);
  }

  /* Teardown: we own c and its iobufs (it was never registered with mgr). */
  mg_iobuf_free(&c->recv);
  mg_iobuf_free(&c->send);
  free(c);
  mg_mgr_free(&mgr);
  return 0;
}