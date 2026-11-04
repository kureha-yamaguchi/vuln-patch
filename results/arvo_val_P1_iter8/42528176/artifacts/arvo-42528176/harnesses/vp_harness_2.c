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

  // ------------------------------------------------------------------
  // ANCHOR: keep the reference harness's byte-to-API mapping exactly.
  // The PoC bytes are pushed verbatim into c->recv and the connection's
  // protocol handler is invoked with MG_EV_READ. This routes through
  // http_cb -> mg_is_chunked -> {deliver_chunked_chunks |
  // deliver_normal_chunks}.
  //
  // H2 EXPLORATION: after the READ pass, we also deliver MG_EV_CLOSE.
  // In http_cb's MG_EV_CLOSE branch it computes
  //    hm.message.len = c->recv.len;
  //    hm.body.len = hm.message.len - (hm.body.ptr - hm.message.ptr);
  // then calls deliver_normal_chunks when no Transfer-Encoding header is
  // present (Content-Length path). A truncated/short request can make
  // that body-length subtraction underflow and feed a bad length into
  // the hlen/body arithmetic of deliver_normal_chunks -> mg_iobuf_del.
  // We want the fuzzer to land in the non-chunked else branch, so we
  // give it the whole input range (no clamping, no forced header).
  // ------------------------------------------------------------------

  // Pass 1: the exact reference mapping, driven by MG_EV_READ.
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
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  // Pass 2: H2 exploration. Fresh connection, same bytes, but we feed
  // the body incrementally and finish with MG_EV_CLOSE. This drives the
  // Content-Length / non-chunked path where http_cb rewrites
  // hm.message.len / hm.body.len from a partial buffer, exercising the
  // same unchecked length arithmetic inside deliver_normal_chunks.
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
      // Deliver only a prefix of the bytes so the request is likely
      // "incomplete" relative to any Content-Length it advertises; this
      // makes the recv buffer shorter than message.len, which is exactly
      // what the deliver_normal_chunks arithmetic assumes never happens.
      size_t half = size / 2;
      if (half == 0) half = size;
      mg_iobuf_add(&c->recv, 0, data, half);
      c->pfn(c, MG_EV_READ, NULL, NULL);

      // Now the client "closes". http_cb will recompute body.len from the
      // short buffer and route into deliver_normal_chunks (no TE header).
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  // Pass 3: H2 exploration variant. Deliver the FULL bytes, then close.
  // Here message.len == recv.len at close, but a crafted body.ptr beyond
  // message boundaries (truncated header region) can still underflow
  // hm.body.len. Give the fuzzer the whole range.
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
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}