#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 0

#include "mongoose.c"

#include "driver_mock.c"

#ifdef __cplusplus
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#else
int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#endif

static void h5_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  // Intentionally do NOT consume/delete recv here: let deliver_chunked_chunks
  // manage c->recv and c->pfn_data across the two reads so a stale `processed`
  // mark survives into the next delivery (the H5 route into mg_iobuf_del).
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  // Carve a split point from the first byte: how many bytes are delivered
  // in the FIRST MG_EV_READ. The remainder goes in the SECOND read.
  // This is the controlling field for H5 (the fragmentation boundary that
  // determines what `processed` carries over). Give the fuzzer the full range.
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;
  size_t split = (size_t) data[0];
  if (split > plen) split = split % (plen + 1);  // keep in [0, plen]

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  // Create a connection without touching the TCP/IP stack. mg_http_connect
  // with MG_ENABLE_TCPIP=0 / sockets off yields a connection whose pfn is the
  // HTTP callback (http_cb); we then feed it bytes directly and poke pfn.
  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, h5_fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }

  // --- First partial read: deliver the first `split` bytes.
  // This should parse the headers (if complete) and run one pass of
  // deliver_chunked_chunks, leaving a `processed` mark in c->pfn_data and
  // possibly a partially-consumed c->recv buffer.
  if (split > 0) {
    mg_iobuf_add(&c->recv, c->recv.len, payload, split);
  }
  if (c->pfn != NULL) {
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  // --- Second read: deliver the rest. Now c->pfn_data may carry a stale
  // `processed` that is larger than the freshly-recomputed `len`, so the
  // `hlen + processed` / `del` operands passed to mg_iobuf_del are
  // inconsistent with the current buffer contents (the H5 assumption break).
  if (c->recv.buf != NULL && split < plen) {
    mg_iobuf_add(&c->recv, c->recv.len, payload + split, plen - split);
  }
  if (c->pfn != NULL && c->recv.buf != NULL) {
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  // --- Optional third re-entry via MG_EV_CLOSE: exercises the close-path
  // body.len computation feeding the deliver_* helpers once more with the
  // accumulated pfn_data mark, a further twist on the same arithmetic.
  if (c->pfn != NULL && c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  // mg_mgr_free releases connections/iobufs. No TCP/IP stack was initialised,
  // so there is no freed tx buffer to be polled during teardown.
  mg_mgr_free(&mgr);

  return 0;
}