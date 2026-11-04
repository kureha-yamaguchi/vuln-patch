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

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  // ---------------------------------------------------------------
  // ROUTE A (new): drive the SAME bytes into http_cb via MG_EV_CLOSE.
  // This exercises the close-path body-length arithmetic
  //   hm.body.len = message.len - (body.ptr - message.ptr)
  // and then feeds the result into deliver_chunked_chunks /
  // deliver_normal_chunks -> mg_iobuf_del with offsets the normal
  // MG_EV_READ path does not produce. This is a route no accepted
  // harness takes, and it exercises mg_iobuf_del / getchunk /
  // mg_is_chunked in the chunked branch along the CLOSE entry.
  // ---------------------------------------------------------------
  {
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      // Feed the fuzz bytes into the receive buffer exactly like the
      // reference harness (same byte-to-API mapping, no re-encoding).
      mg_iobuf_add(&c->recv, 0, data, size);

      // Snapshot pre-call state so we can run an oracle on the real
      // library behaviour (not fabricated inputs).
      size_t len_before = c->recv.len;

      // Drive the CLOSE path: http_cb sets hm.message.len = recv.len
      // and recomputes body.len from pointer arithmetic, then routes
      // into the chunked / normal delivery -> mg_iobuf_del.
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);

      // ORACLE (metamorphic/invariant on real library state):
      // mg_iobuf_del's contract requires it never grow the buffer; a
      // correct run over our bytes must leave recv.len <= len_before.
      // If delivery underflowed an offset/length, the buffer length
      // would wrap upward. This catches a suppressed-symptom fix that
      // no longer ASAN-faults but still corrupts the length.
      if (c->recv.buf != NULL && c->recv.len > len_before) {
        fprintf(stderr,
                "[oracle:iobuf-del-grow] recv.len grew on CLOSE path: "
                "before=%zu after=%zu\n",
                len_before, c->recv.len);
        abort();
      }
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  // ---------------------------------------------------------------
  // ROUTE B (anchor): drive the SAME bytes via MG_EV_READ, exactly as
  // the reference harness does, so the recorded PoC still reaches
  // deliver_chunked_chunks -> mg_iobuf_del along the known chunked
  // path. This preserves the seed's byte-to-API mapping.
  // ---------------------------------------------------------------
  {
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, 0, data, size);

      size_t len_before = c->recv.len;

      c->pfn(c, MG_EV_READ, NULL, NULL);

      // Same invariant on the real READ-path delivery.
      if (c->recv.buf != NULL && c->recv.len > len_before) {
        fprintf(stderr,
                "[oracle:iobuf-del-grow] recv.len grew on READ path: "
                "before=%zu after=%zu\n",
                len_before, c->recv.len);
        abort();
      }
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}