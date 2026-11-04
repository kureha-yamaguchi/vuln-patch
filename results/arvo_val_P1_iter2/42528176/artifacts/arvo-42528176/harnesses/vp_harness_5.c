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

  if (size < 1) return 0;

  // Carve: first byte selects how many pieces we split the payload into
  // when feeding it incrementally into the HTTP connection's recv buffer.
  // The remainder is the actual HTTP/chunked payload (same bytes-to-API
  // mapping as the reference harness: raw bytes appended to c->recv).
  uint8_t nparts = (uint8_t) (1 + (data[0] & 0x07));  // 1..8 pieces
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;
  if (plen == 0) return 0;

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  // NEW ROUTE: drive the SAME parsed/chunked state through deliver_chunked_chunks
  // across MULTIPLE MG_EV_READ deliveries, exercising the re-entrant resume path
  // (processed carried in c->pfn_data, the `if (processed <= len)` and
  // `if (c->recv.len != saved)` branches) that a single-shot delivery never hits.
  size_t chunk = plen / nparts;
  if (chunk == 0) chunk = plen;
  size_t ofs = 0;
  while (ofs < plen && c->recv.buf != NULL) {
    size_t n = plen - ofs;
    if (n > chunk) n = chunk;
    // Append this slice to the connection's receive buffer, then signal READ.
    mg_iobuf_add(&c->recv, c->recv.len, payload + ofs, n);
    ofs += n;
    // Each READ re-enters http_cb -> mg_http_parse -> deliver_chunked_chunks
    // with partially-available chunk data: the hex-declared chunk length can
    // exceed what has arrived so far, probing the len/ofs/processed arithmetic.
    if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  // Finally drive the CLOSE path: http_cb recomputes hm.message.len/body.len
  // from c->recv.len (a different arithmetic entry into the same region) and
  // still routes through deliver_chunked_chunks for chunked messages.
  if (c->pfn != NULL && c->recv.buf != NULL) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}