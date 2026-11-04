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

static void sfn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    // Oracle: body must lie within message for any correct parse/close path.
    if (hm->body.ptr != NULL && hm->message.ptr != NULL) {
      if (hm->body.ptr < hm->message.ptr ||
          hm->body.ptr > hm->message.ptr + hm->message.len) {
        fprintf(stderr,
                "[oracle:body-out-of-message] body.ptr outside message bounds\n");
        abort();
      }
      if (hm->body.len > hm->message.len) {
        fprintf(stderr,
                "[oracle:body-len-overflow] body.len=%lu > message.len=%lu\n",
                (unsigned long) hm->body.len, (unsigned long) hm->message.len);
        abort();
      }
    }
    struct mg_http_serve_opts opts = {.root_dir = "."};
    mg_http_serve_dir(c, hm, &opts);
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
  mg_tcpip_init(&mgr, &mif);  // properly set up built-in interface (mgr.priv)

  // Real listener: produces genuine accepted connections through the stack.
  struct mg_connection *lsn = mg_http_listen(&mgr, "http://0.0.0.0:12345", sfn, NULL);

  if (lsn != NULL) {
    // Walk the accepted server connections created by the TCP/IP stack and
    // feed the fuzz bytes into their recv buffer EXACTLY as the reference
    // harness maps (data,size) -> recv, then drive the state machine first
    // through MG_EV_READ (parsing happens), then through MG_EV_CLOSE, which
    // recomputes hm.body.len = hm.message.len - (body.ptr - message.ptr).
    //
    // We create a fresh accepted-style connection off the listener so we do
    // NOT corrupt the library-owned listener itself.
    struct mg_connection *c = mg_alloc_conn(&mgr);
    if (c != NULL) {
      c->mgr = &mgr;
      c->is_accepted = 1;
      c->is_client = 0;
      c->is_listening = 0;
      c->is_resp = 0;
      c->fd = NULL;
      c->pfn = lsn->pfn;          // same protocol handler (http_cb)
      c->pfn_data = lsn->pfn_data;
      c->fn = lsn->fn;            // deliver MG_EV_HTTP_MSG to sfn
      c->fn_data = lsn->fn_data;
      // Link into mgr list so teardown owns and frees it cleanly.
      LIST_ADD_HEAD(struct mg_connection, &mgr.conns, c);

      // Feed the PoC bytes verbatim into recv (same mapping as reference).
      mg_iobuf_add(&c->recv, 0, data, size);

      // First: normal READ path (parses headers, may enter chunked path).
      if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);

      // Then: CLOSE path (H4) — body.len recomputed from body.ptr/message.ptr.
      // Only if the connection still has buffered data and was not errored.
      if (!c->is_closing && c->recv.buf != NULL && c->recv.len > 0 &&
          c->pfn != NULL) {
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }

      // Mark for cleanup by the library; do not free manually.
      c->is_closing = 1;
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}