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

/* HTTP handler that mirrors the reference harness: serve on full MSG,
 * but also clear is_resp so the state machine keeps running and we keep
 * re-entering http_cb / deliver_chunked_chunks across subsequent reads. */
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  if (ev == MG_EV_HTTP_CHUNK) {
    /* Touch the chunk slice the same way deliver_chunked_chunks produced it,
     * exercising the hm->chunk pointer/len that getchunk computed. */
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    volatile uint32_t crc = mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
    (void) crc;
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);

  if (c != NULL) {
    /*
     * The root cause lives in deliver_chunked_chunks: it tracks `processed`
     * across multiple MG_EV_READ deliveries using c->pfn_data, and recomputes
     * len = recv.len - hlen and buf offsets. When the recv buffer is fed in
     * fragments the arithmetic (len - ofs, hlen + processed, del) can underflow
     * and be handed to memmove / mg_iobuf_del as a negative (huge) size.
     *
     * The reference harness delivers all bytes in ONE read. To reach the
     * chunked path along a route it does NOT take, we split the PoC into
     * several reads so the incremental-processing state machine is driven
     * across calls. The first byte of the fuzz input chooses the split point;
     * the remainder is the actual HTTP payload (so the recorded PoC, used as a
     * single blob, still parses as a chunked request).
     */
    size_t split = (size_t) data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    if (plen == 0) {
      /* degenerate: just feed the single byte as-is */
      mg_iobuf_add(&c->recv, c->recv.len, data, size);
      if (c->pfn) c->pfn(c, MG_EV_READ, NULL, NULL);
    } else {
      if (split == 0) split = 1;
      if (split > plen) split = plen;

      /* First fragment */
      mg_iobuf_add(&c->recv, c->recv.len, payload, split);
      if (c->pfn) c->pfn(c, MG_EV_READ, NULL, NULL);

      /* Second fragment (may itself be split further by mutation of byte0) */
      if (split < plen && c->recv.buf != NULL) {
        size_t rest = plen - split;
        /* feed remaining in two halves to add another re-entry */
        size_t half = rest / 2;
        if (half > 0) {
          mg_iobuf_add(&c->recv, c->recv.len, payload + split, half);
          if (c->pfn) c->pfn(c, MG_EV_READ, NULL, NULL);
        }
        if (c->recv.buf != NULL && (rest - half) > 0) {
          mg_iobuf_add(&c->recv, c->recv.len, payload + split + half,
                       rest - half);
          if (c->pfn) c->pfn(c, MG_EV_READ, NULL, NULL);
        }
      }

      /* Also exercise the MG_EV_CLOSE delivery path in http_cb, which
       * recomputes hm.body.len / hm.message.len for a connection that never
       * sent a terminating chunk -- same deliver_chunked_chunks arithmetic. */
      if (c->recv.buf != NULL && c->recv.len > 0 && c->pfn) {
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);

  return 0;
}