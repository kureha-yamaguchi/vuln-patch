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

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";

  /* ---- ANCHOR: exact reference byte-to-API mapping ----
   * Feed the whole PoC into recv in one shot, then drive MG_EV_READ.
   * This reproduces the recorded crash path verbatim: mg_iobuf_add with
   * (data, size) then c->pfn(c, MG_EV_READ) -> http_cb -> deliver_chunked_chunks
   * -> the underflowed length reaching mg_iobuf_resize/mg_iobuf_del.
   */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, 0, data, size);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  }

  /* ---- EXPLORE: NEW ROUTE — incremental delivery across multiple
   * MG_EV_READ events so c->pfn_data accumulates `processed` between reads.
   * This exercises mg_iobuf_add / mg_iobuf_resize repeatedly with
   * attacker-controlled byte counts (the H5 allocation site) and drives
   * deliver_chunked_chunks with a non-zero carried `processed` value — a
   * path the single-feed reference harness never reaches. The split point
   * is carved directly from the fuzz bytes and left unclamped so libFuzzer
   * can steer `processed` vs `len` into inconsistency.
   */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL && size >= 1) {
      /* Carve a split offset from the first byte; wrap into [0, size]. */
      size_t split = (size_t) data[0] % (size + 1);

      /* First slice feeds headers (+ maybe partial body) into recv. */
      mg_iobuf_add(&c->recv, c->recv.len, data, split);
      c->pfn(c, MG_EV_READ, NULL, NULL);

      /* Second slice: remainder of the stream appended into the same recv
       * buffer, forcing another mg_iobuf_resize and another trip through
       * deliver_chunked_chunks with pfn_data carrying prior `processed`. */
      if (c->recv.buf != NULL && split < size) {
        mg_iobuf_add(&c->recv, c->recv.len, data + split, size - split);
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }

      /* Third: deliver what is left at connection close, hitting the
       * MG_EV_CLOSE branch in http_cb that recomputes message.len from
       * recv.len before chunk delivery (sibling delivery path). */
      if (c->recv.buf != NULL && c->recv.len > 0) {
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}