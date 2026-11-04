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

/* Handler that drives uncovered region functions on the chunked state.
 * During MG_EV_HTTP_CHUNK the message is mid-parse: poke at header lookup
 * (mg_http_get_header) and chunk framing, exercising paths the reference
 * generic driver never touches. */
static void chunk_fn(struct mg_connection *c, int ev, void *ev_data,
                     void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK || ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    struct mg_str *te = mg_http_get_header(hm, "Transfer-Encoding");
    if (te != NULL) mg_crc32(0, te->ptr, te->len);
    /* touch chunk slice reported by deliver_chunked_chunks */
    mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
    mg_crc32(0, hm->body.ptr, hm->body.len);
  }
  (void) fn_data;
  (void) c;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* Route A: listening/accepted connection path (is_accepted set), which
   * makes http_cb set c->is_resp = 1 on MG_EV_HTTP_MSG -- a branch the
   * client-side reference harness never reaches. We synthesize an accepted
   * connection by allocating one through the listener's accept helper is
   * not public, so instead we create a connection and mark it accepted. */
  const char *url = "http://localhost:12345";
  struct mg_connection *lc = mg_http_listen(&mgr, url, chunk_fn, NULL);
  struct mg_connection *c = mg_http_connect(&mgr, url, chunk_fn, NULL);

  if (c != NULL) {
    /* Mark as an accepted (server-side) connection to drive the is_accepted
     * branch of http_cb, distinct from the reference client path. */
    c->is_accepted = 1;
    c->is_resp = 0;

    /* Route B: re-entrant / split delivery. Feed the buffer in two chunks
     * across two MG_EV_READ invocations so deliver_chunked_chunks runs with
     * carried-over pfn_data (partially processed) state -- the condition
     * under which processed/del/ofs accounting can wrap and feed a
     * negative-size into memmove / mg_iobuf_del / mg_iobuf_resize. */
    size_t split = size / 2;
    if (split == 0) split = 1;

    /* first slice */
    mg_iobuf_add(&c->recv, c->recv.len, data, split);
    if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);

    /* second slice appended to whatever remains, re-entering http_cb with
     * pfn_data (processed mark) still set from the first call */
    if (c->recv.buf != NULL) {
      mg_iobuf_add(&c->recv, c->recv.len, data + split, size - split);
      if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    /* Route C: deliver the whole buffer again in one shot then signal CLOSE,
     * driving the MG_EV_CLOSE branch of http_cb (body.len computed from
     * message span) which the reference harness never exercises. */
    if (c->recv.buf != NULL) {
      mg_iobuf_add(&c->recv, c->recv.len, data, size);
      if (c->pfn != NULL) c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  (void) lc;
  mg_mgr_free(&mgr);
  return 0;
}