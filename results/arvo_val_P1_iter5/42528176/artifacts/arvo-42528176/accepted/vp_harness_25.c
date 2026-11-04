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

static void h5_fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_http_reply(c, 200, "", "ok %ld\n", (long) hm->body.len);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  // Carve: first byte controls how we split the incremental stream.
  // Low nibble: number of incremental feed segments (1..8).
  // Everything is otherwise passed to the recv iobuf verbatim, keeping the
  // PoC's bytes->API mapping (raw HTTP request text on c->recv).
  uint8_t ctrl = data[0];
  size_t nseg = (ctrl & 0x07) + 1;       // 1..8 segments
  int do_close = (ctrl & 0x08) != 0;     // also drive MG_EV_CLOSE path

  const uint8_t *payload = data;         // keep PoC seed valid: full buffer
  size_t plen = size;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_free(NULL);  // no-op guard; keep symmetry, harmless

  // Use a listening connection: server-side accept sets is_accepted,
  // a distinct public entry path vs mg_http_connect used by other harnesses.
  struct mg_connection *lc = mg_http_listen(&mgr, "http://0.0.0.0:0", h5_fn, NULL);
  if (lc == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }

  // Fabricate an accepted connection off the listener so http_cb is its pfn
  // and is_accepted is set (exercises the is_resp/response branch too).
  struct mg_connection *c = mg_alloc_conn(&mgr);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }
  c->mgr = &mgr;
  c->is_accepted = 1;
  c->is_client = 0;
  c->pfn = lc->pfn;          // http_cb
  c->pfn_data = lc->pfn_data;
  c->fn = lc->fn;
  c->fn_data = lc->fn_data;
  // Link into mgr connection list so mg_mgr_free cleans it up.
  LIST_ADD_HEAD(struct mg_connection, &mgr.conns, c);

  // Feed the payload incrementally across nseg segments, driving an
  // MG_EV_READ after each append. This makes mg_iobuf_add / mg_iobuf_resize
  // run repeatedly with the recv buffer in partially-parsed chunked state,
  // and lets c->pfn_data (the accumulated `processed` count) persist across
  // reads -- the exact cross-read invariant that can underflow the
  // hlen+processed / len-ofs subtractions and feed a negative size to
  // mg_iobuf_resize.
  size_t off = 0;
  size_t base = plen / nseg;
  if (base == 0) base = 1;
  for (size_t seg = 0; seg < nseg && off < plen; seg++) {
    size_t take = (seg == nseg - 1) ? (plen - off) : base;
    if (take > plen - off) take = plen - off;
    if (take == 0) take = plen - off;

    // Append this segment to the recv iobuf (grows via mg_iobuf_resize).
    mg_iobuf_add(&c->recv, c->recv.len, payload + off, take);
    off += take;

    // Drive the HTTP state machine on the current (partial) buffer.
    if (c->recv.buf != NULL) {
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
    if (c->is_closing || c->is_draining) break;
  }

  // Ensure the whole payload reached the buffer at least once, then read again
  // so a final short/odd tail triggers the body-length reconstruction path.
  if (off < plen && !c->is_closing) {
    mg_iobuf_add(&c->recv, c->recv.len, payload + off, plen - off);
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  // Optionally drive the MG_EV_CLOSE path: http_cb recomputes
  // hm.message.len = c->recv.len and hm.body.len from it, then calls the
  // chunked/normal delivery helper with the processed count still carried in
  // pfn_data -- a sibling route into the same underflow via a different event.
  if (do_close && !c->is_closing && c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  return 0;
}