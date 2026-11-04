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

  // Carve: first byte selects how many chunks we split the stream into.
  // The remainder is the actual HTTP payload (same bytes-to-API mapping as
  // the reference harness: raw bytes fed straight into c->recv, no re-encode).
  size_t nsplits = (size_t) (data[0] % 4) + 1;  // 1..4 incremental reads
  const uint8_t *payload = data;
  size_t plen = size;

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
    // NEW ROUTE: feed the payload across several MG_EV_READ invocations.
    // Each partial feed re-enters http_cb -> deliver_chunked_chunks with a
    // non-zero `processed` mark carried in c->pfn_data, exercising the
    // `processed <= len` / `buf += processed` accounting path that the
    // single-shot reference harness never reaches. Underflow in
    // `len - ofs` / `c->recv.len - hlen` here reaches the same
    // negative-size-param sink via mg_str_n -> getchunk -> memmove.
    size_t off = 0;
    size_t step = plen / nsplits;
    if (step == 0) step = plen;
    for (size_t i = 0; i < nsplits && off < plen; i++) {
      size_t chunk = (i == nsplits - 1) ? (plen - off) : step;
      if (chunk > plen - off) chunk = plen - off;
      mg_iobuf_add(&c->recv, c->recv.len, payload + off, chunk);
      off += chunk;
      // Drive the parse/deliver pipeline on each partial feed.
      c->pfn(c, MG_EV_READ, NULL, NULL);
      if (c->is_closing) break;
    }
    // Flush any remaining bytes in one final read.
    if (off < plen && !c->is_closing) {
      mg_iobuf_add(&c->recv, c->recv.len, payload + off, plen - off);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    // Different entry path into http_cb: the MG_EV_CLOSE branch, which
    // recomputes hm.message.len / hm.body.len from c->recv.len and can feed
    // a differently-sized buffer into deliver_chunked_chunks.
    if (!c->is_closing && c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);

  return 0;
}