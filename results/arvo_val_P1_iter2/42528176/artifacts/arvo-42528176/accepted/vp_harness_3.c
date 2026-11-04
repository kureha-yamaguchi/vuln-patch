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

// Handler that exercises the chunked path further: it serves a dir on MSG,
// and clears/reads the chunk body on each CHUNK event, re-entering the
// buffer management logic that sits at the crash root cause.
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    // Touch the delivered chunk slice - same memory deliver_chunked_chunks
    // computed with (possibly negative) sizes.
    if (hm->chunk.ptr != NULL && hm->chunk.len > 0) {
      mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
    }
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

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }

  // Same byte-to-API mapping as the reference harness: raw bytes appended to
  // the connection recv buffer, then drive the HTTP state machine via the
  // connection's protocol function with MG_EV_READ. This routes directly into
  // http_cb -> deliver_chunked_chunks when the input is a chunked request.
  mg_iobuf_add(&c->recv, 0, data, size);
  c->pfn(c, MG_EV_READ, NULL, NULL);

  // EXPLORE: if the connection still has buffered data, drive a MG_EV_CLOSE
  // pass. http_cb takes a different branch on close (sets message/body lens
  // from recv.len) before re-entering deliver_chunked_chunks - a sibling path
  // through the same size arithmetic.
  if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_closing) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  return 0;
}