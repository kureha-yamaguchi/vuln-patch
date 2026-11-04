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
  // Minimal handler: do NOT serve anything; just observe chunk/msg events so
  // the library drives deliver_chunked_chunks / mg_iobuf_del internally.
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  // Carve: first byte controls how many fragments we split the payload into.
  // This is the NEW ROUTE: instead of feeding the whole request in one
  // MG_EV_READ, we feed it in pieces across several pfn(MG_EV_READ) calls,
  // so c->pfn_data (the running `processed` mark) is accumulated re-entrantly.
  // This drives deliver_chunked_chunks -> mg_iobuf_del with offsets derived
  // from a processed mark that spans multiple partial reads.
  uint8_t nfrag = (uint8_t) (1 + (data[0] % 7));  // 1..7 fragments
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  // Mark as accepted-style server connection path so http_cb takes the
  // request-parsing branch (is_resp stays 0 for inbound data).
  c->is_client = 0;

  // Feed the payload into c->recv in `nfrag` chunks, invoking the protocol
  // callback (c->pfn == http_cb) after each piece. This exercises the
  // re-entrant read path: processed is carried in c->pfn_data between calls,
  // which is exactly the controlling state for mg_iobuf_del's offset.
  size_t off = 0;
  size_t base = plen / nfrag;
  for (uint8_t i = 0; i < nfrag && c->recv.buf != NULL; i++) {
    size_t this_len;
    if (i == (uint8_t) (nfrag - 1)) {
      this_len = plen - off;  // last fragment gets remainder
    } else {
      this_len = base;
    }
    if (this_len == 0 && off < plen) this_len = plen - off;

    // Append this fragment to the connection recv buffer the same way the
    // reference harness turns bytes into recv data (mg_iobuf_add, raw bytes).
    mg_iobuf_add(&c->recv, c->recv.len, payload + off, this_len);
    off += this_len;

    // Drive the protocol handler (http_cb) over the currently buffered data.
    // On the chunked path this reaches deliver_chunked_chunks and then
    // mg_iobuf_del(&c->recv, hlen + processed, del).
    if (c->pfn != NULL) {
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    // Connection may have been errored/closed by mg_error; stop if so.
    if (c->is_closing || c->is_draining) break;
  }

  // Finally deliver a CLOSE event to exercise the MG_EV_CLOSE branch of
  // http_cb (the truncated-request body.len subtraction path), which also
  // funnels into deliver_chunked_chunks / mg_iobuf_del with the accumulated
  // processed mark.
  if (c->recv.buf != NULL && c->recv.len > 0 && c->pfn != NULL &&
      !c->is_closing) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}