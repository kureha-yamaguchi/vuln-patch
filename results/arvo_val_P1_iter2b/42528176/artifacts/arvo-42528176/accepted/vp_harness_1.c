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

// User handler: exercise chunk delivery events, and in response to the
// final HTTP message, serve a directory (same as reference). We also
// deliberately do NOT clear is_resp, letting the state machine advance
// naturally through deliver_chunked_chunks across multiple READ events.
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    // Touch the delivered chunk fields; this is the per-chunk callback
    // that deliver_chunked_chunks invokes via mg_call().
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm != NULL) {
      volatile uint32_t sink = mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
      (void) sink;
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_serve_opts opts = {.root_dir = "."};
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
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

  // ANCHOR: feed the raw PoC bytes exactly as the reference harness does,
  // into the connection recv buffer, then drive the protocol handler.
  // This reproduces the chunked-request parsing path that reaches
  // deliver_chunked_chunks() via http_cb().
  mg_iobuf_add(&c->recv, 0, data, size);

  // First delivery: this parses headers, detects Transfer-Encoding: chunked,
  // and enters deliver_chunked_chunks(). The crash (negative-size-param in
  // memmove inside deliver_chunked_chunks) is driven from here.
  c->pfn(c, MG_EV_READ, NULL, NULL);

  // EXPLORE 1: re-enter the READ path. deliver_chunked_chunks stores progress
  // in c->pfn_data (processed bytes | MG_DMARK). A second READ with the same
  // already-buffered (but partially-processed) state exercises the
  // "processed <= len" accounting and the incremental resume logic along a
  // path the first delivery did not take.
  if (c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  // EXPLORE 2: split the input so chunked parsing is resumed across two
  // feeds. Carve a split point from the first byte to vary where the
  // boundary falls (inside a chunk size, inside chunk data, inside the
  // trailing \r\n), stressing the getchunk()/processed bookkeeping that
  // deliver_chunked_chunks relies on.
  {
    struct mg_connection *c2 = mg_http_connect(&mgr, url, fn, NULL);
    if (c2 != NULL && size >= 2) {
      size_t split = (size_t) data[0] % size;
      if (split == 0) split = 1;
      mg_iobuf_add(&c2->recv, 0, data, split);
      c2->pfn(c2, MG_EV_READ, NULL, NULL);
      if (c2->recv.buf != NULL) {
        mg_iobuf_add(&c2->recv, c2->recv.len, data + split, size - split);
        c2->pfn(c2, MG_EV_READ, NULL, NULL);
        // One more resume to fully drain any remaining chunks.
        if (c2->recv.buf != NULL && c2->recv.len > 0) {
          c2->pfn(c2, MG_EV_READ, NULL, NULL);
        }
      }
    }
  }

  // EXPLORE 3: drive the MG_EV_CLOSE branch of http_cb, which synthesizes
  // hm.message.len / hm.body.len from c->recv.len before invoking the
  // chunked delivery. This is a distinct way of setting up the sizes that
  // deliver_chunked_chunks subtracts, stressing the same underflow origin.
  {
    struct mg_connection *c3 = mg_http_connect(&mgr, url, fn, NULL);
    if (c3 != NULL) {
      mg_iobuf_add(&c3->recv, 0, data, size);
      c3->pfn(c3, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  return 0;
}