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

static void h6_fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /* ----------------------------------------------------------------
   * H6: interrogate mg_http_parse's hlen boundary assumption.
   * Standalone parse first, with an oracle: http_cb trusts hlen to
   * index c->recv.buf[hlen] and computes len = recv.len - hlen; any
   * correct parse that returns hlen > 0 must return hlen <= size,
   * otherwise every downstream subtraction underflows.
   * ---------------------------------------------------------------- */
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse((const char *) data, size, &hm);
    if (hlen > 0) {
      if ((size_t) hlen > size) {
        fprintf(stderr,
                "[oracle:parse-hlen] mg_http_parse returned hlen=%d > size=%zu\n",
                hlen, size);
        abort();
      }
      /* body pointer must lie within the parsed buffer region */
      if (hm.message.ptr != NULL && hm.body.ptr != NULL) {
        if (hm.body.ptr < hm.message.ptr) {
          fprintf(stderr,
                  "[oracle:parse-body] body.ptr before message.ptr\n");
          abort();
        }
        size_t body_off = (size_t) (hm.body.ptr - hm.message.ptr);
        if (body_off > size) {
          fprintf(stderr,
                  "[oracle:parse-body] body offset %zu > size %zu\n",
                  body_off, size);
          abort();
        }
      }
      /* Touch the chunked header the way deliver_chunked_chunks' gate
       * (mg_is_chunked) depends on, exercising mg_http_get_header. */
      struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");
      if (te != NULL && te->ptr != NULL) {
        (void) mg_vcasecmp(te, "chunked");
      }
      (void) mg_is_chunked(&hm);
    }
    mg_http_parse(NULL, 0, &hm);
  }

  /* ----------------------------------------------------------------
   * Drive the SAME bytes deep into the region via the MG_EV_CLOSE
   * path of http_cb -- a different entry than the reference harness's
   * MG_EV_READ.  On close, http_cb recomputes hm.message.len and
   * hm.body.len from c->recv.len *before* deliver_chunked_chunks /
   * deliver_normal_chunks run, so the hlen-vs-recv.len invariant that
   * H6 targets is re-established from untrusted parse output along a
   * path the fix did not necessarily harden.
   * ---------------------------------------------------------------- */
  {
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, h6_fn, NULL);
    if (c != NULL) {
      /* Splice the whole fuzz range into the recv iobuf unmodified,
       * preserving the PoC's bytes-to-API mapping. */
      mg_iobuf_add(&c->recv, 0, data, size);
      /* Enter http_cb through the close branch: hm.message.len/body.len
       * are recomputed from recv.len, feeding deliver_*_chunks. */
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}