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

static void harness_fn(struct mg_connection *c, int ev, void *ev_data,
                       void *fn_data) {
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  // Carve a split point so the fuzzer owns how the chunked body is fragmented
  // across multiple MG_EV_READ deliveries. This drives the accumulated
  // c->pfn_data "processed" mark through deliver_chunked_chunks across reads,
  // forcing mg_iobuf_add / mg_iobuf_resize buffer growth with attacker-sized
  // chunk declarations (H6 route).
  size_t split = (size_t) data[0] % size;
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;
  if (split > plen) split = plen;

  // Build a chunked HTTP request container in the harness, then splice the
  // fuzz bytes into the chunk-body region so the parser starts inside the
  // chunked dialect. The hex chunk-size field is taken from the fuzz bytes
  // (unclamped) so getchunk can report sizes far exceeding the buffered data.
  static const char hdr[] =
      "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
  size_t hdrlen = sizeof(hdr) - 1;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, harness_fn, NULL);
  if (c == NULL) {
    mg_tcpip_free(&mif);
    mg_mgr_free(&mgr);
    return 0;
  }

  // ---- First delivery: headers + first fragment of the chunk stream ----
  mg_iobuf_add(&c->recv, c->recv.len, hdr, hdrlen);
  if (split > 0) mg_iobuf_add(&c->recv, c->recv.len, payload, split);

  // Metamorphic oracle: mg_is_chunked must be stable (idempotent) for the
  // same parsed message. Parse the current buffer twice and require the
  // chunked verdict to agree -- any correct implementation is deterministic.
  if (c->recv.len > 0 && c->recv.buf != NULL) {
    struct mg_http_message a, b;
    int ha = mg_http_parse((char *) c->recv.buf, c->recv.len, &a);
    int hb = mg_http_parse((char *) c->recv.buf, c->recv.len, &b);
    if (ha > 0 && hb > 0) {
      bool ca = mg_is_chunked(&a);
      bool cb = mg_is_chunked(&b);
      if (ca != cb) {
        fprintf(stderr,
                "[oracle:is_chunked_idempotent] mg_is_chunked disagreed on "
                "identical buffers: %d vs %d\n",
                (int) ca, (int) cb);
        abort();
      }
    }
  }

  // Drive the chunked delivery path on the partial buffer. This enters
  // http_cb -> deliver_chunked_chunks with buffering in effect, so the
  // "processed" mark is stored back into c->pfn_data for the next read.
  if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);

  // ---- Second delivery: the remaining fragment appended, re-entering ----
  // This forces deliver_chunked_chunks to recover the accumulated processed
  // mark and re-run getchunk arithmetic against a grown buffer -- the
  // multi-read re-entry that stresses mg_iobuf_add / mg_iobuf_resize growth.
  if (c->recv.buf != NULL && c->is_closing == 0 && c->is_draining == 0) {
    if (split < plen) {
      mg_iobuf_add(&c->recv, c->recv.len, payload + split, plen - split);
    }
    if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  // ---- Close path: exercises http_cb's MG_EV_CLOSE body-length math on the
  // same parsed state, feeding whatever remains into deliver_chunked_chunks.
  if (c->recv.buf != NULL && c->is_closing == 0) {
    if (c->pfn != NULL) c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_tcpip_free(&mif);
  mg_mgr_free(&mgr);
  return 0;
}