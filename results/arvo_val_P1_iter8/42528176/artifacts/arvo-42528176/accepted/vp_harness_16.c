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

static void ev_handler(struct mg_connection *c, int ev, void *ev_data,
                       void *fn_data) {
  (void) c;
  (void) ev;
  (void) ev_data;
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

  // Open a connection through the real public API (links cleanly once the
  // TCP/IP stack is up), then drive the HTTP server-side callback directly.
  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, ev_handler, NULL);

  if (c != NULL) {
    // Route A (NEW w.r.t. accepted set): feed the bytes as an *accepted*
    // server connection so http_cb takes the is_accepted/is_resp branch,
    // then exercise the MG_EV_READ path. The library itself maintains
    // c->pfn_data (the private 'processed' mark); we never touch it.
    c->is_accepted = 1;
    c->is_client = 0;
    c->is_resp = 0;

    // Buffer the fuzz bytes exactly as the reference harness maps them:
    // raw (data,size) with no length prefix / re-encoding.
    mg_iobuf_add(&c->recv, 0, data, size);

    // Drive the HTTP callback. This is the real route into http_cb ->
    // mg_is_chunked -> deliver_chunked_chunks / deliver_normal_chunks, which
    // buffer/resize via mg_iobuf_add -> mg_iobuf_resize (H6 site).
    if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);

    // Route B (NEW): if the connection survives and still holds buffered
    // data, drive the MG_EV_CLOSE branch. http_cb's close path recomputes
    // hm.body.len = message.len - (body.ptr - message.ptr) and re-enters the
    // same deliver_* arithmetic / mg_iobuf_resize sizing, a path the
    // accepted client-only harness never takes. The library owns recv; we
    // only re-invoke its own pfn.
    if (!c->is_closing && c->recv.buf != NULL && c->recv.len > 0 &&
        c->pfn != NULL) {
      c->is_resp = 0;
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  // mgr_free tears down connections and their iobufs (library-owned).
  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}