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

static void h4_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  struct mg_http_serve_opts opts;
  memset(&opts, 0, sizeof(opts));
  opts.root_dir = ".";
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

// H4: drive a (possibly truncated / incomplete) HTTP request into http_cb
// via the MG_EV_CLOSE path. On close, http_cb computes
//   hm.body.len = hm.message.len - (hm.body.ptr - hm.message.ptr)
// assuming body.ptr lies after message.ptr within the buffer. A truncated
// request where the parser places body.ptr past the end (or message.ptr
// after body.ptr) makes that subtraction underflow and feeds a huge length
// downstream.
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  struct mg_tcpip_if mif;
  memset(&mif, 0, sizeof(mif));
  mif.ip = 0x01020304;
  mif.mask = 255;
  mif.gw = 0x01010101;
  mif.driver = &mg_tcpip_driver_mock;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, h4_fn, NULL);

  if (c != NULL) {
    // Splice the fuzz bytes directly into the receive buffer, same
    // bytes-to-API mapping as the reference harness (no re-encoding).
    mg_iobuf_add(&c->recv, 0, data, size);

    // Route H4: deliver this buffered (potentially incomplete) request via
    // the connection-close event, so http_cb takes the MG_EV_CLOSE branch
    // and performs the body.len subtraction that the normal MG_EV_READ path
    // does not. This reaches deliver_chunked_chunks / deliver_normal_chunks
    // with a message.len/body.len derived from recv.len rather than the
    // parsed Content-Length.
    if (c->pfn != NULL) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);

  return 0;
}