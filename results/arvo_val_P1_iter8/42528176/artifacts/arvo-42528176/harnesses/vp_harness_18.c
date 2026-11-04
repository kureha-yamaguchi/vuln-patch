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

  // ---- NEW ROUTE (H7): directly interrogate mg_is_chunked and the
  // Transfer-Encoding routing decision on the parsed message, BEFORE
  // we reach the anchored crash path, so on the fixed build this runs
  // fully and the fuzzer explores header casing/whitespace variants.
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse((const char *) data, size, &hm);
    if (hlen > 0) {
      // Drive mg_is_chunked (not yet exercised directly in this set).
      bool chunked = mg_is_chunked(&hm);

      // Pull the Transfer-Encoding header out via the public helper
      // (mg_http_get_header) and cross-check with mg_is_chunked's view.
      struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");

      // Oracle: mg_is_chunked claims "chunked" only when a
      // Transfer-Encoding header exists whose value case-insensitively
      // equals "chunked" (per the library's own semantics). If
      // mg_is_chunked says true, a Transfer-Encoding header MUST be
      // present -- otherwise the routing into deliver_chunked_chunks
      // happened without the header that is supposed to gate it, which
      // is exactly the mis-route H7 warns about.
      if (chunked && te == NULL) {
        fprintf(stderr,
                "[oracle:chunked-without-te] mg_is_chunked==true but no "
                "Transfer-Encoding header present\n");
        abort();
      }

      // Conversely, if a Transfer-Encoding header exists and its value
      // case-insensitively matches "chunked", mg_is_chunked must agree.
      if (!chunked && te != NULL) {
        struct mg_str want = mg_str("chunked");
        if (te->len == want.len &&
            mg_ncasecmp(te->ptr, want.ptr, want.len) == 0) {
          fprintf(stderr,
                  "[oracle:te-chunked-not-routed] Transfer-Encoding: "
                  "chunked present but mg_is_chunked==false\n");
          abort();
        }
      }

      // Exercise mg_str_n / mg_unhexn on the body region to touch more
      // of the region's helpers on fuzzer-varied bytes.
      if (hm.body.ptr != NULL && hm.body.len >= 2) {
        struct mg_str s = mg_str_n(hm.body.ptr, hm.body.len);
        (void) mg_unhexn(s.ptr, s.len < 8 ? s.len : 8);
      }
    }
    mg_http_parse(NULL, 0, &hm);
  }

  // ---- ANCHOR: reproduce the reference harness byte-to-API mapping so
  // the recorded PoC still drives http_cb -> mg_is_chunked ->
  // deliver_chunked_chunks exactly as it did for the reference target.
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
      // Same construction as the reference harness: whole buffer added
      // to recv, then MG_EV_READ fires http_cb which routes via
      // mg_is_chunked into deliver_chunked_chunks / deliver_normal_chunks.
      mg_iobuf_add(&c->recv, 0, data, size);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}