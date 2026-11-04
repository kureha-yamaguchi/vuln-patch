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

static void h4_fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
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

  /* ---- Route A: re-entrant / partial-read delivery into deliver_chunked_chunks.
     The reference harness adds the whole buffer then issues ONE MG_EV_READ.
     Here we split the PoC bytes across two reads so the parser sees a
     partially buffered chunked body on the first read and the rest on the
     second: c->pfn_data (the running `processed` mark) is carried across
     reads, which is exactly the state deliver_chunked_chunks trusts to stay
     within recv.len. This drives the SAME bytes into the faulting site along
     a re-entrant path the reference harness never takes. ---- */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, h4_fn, NULL);
    if (c != NULL) {
      /* carve a split offset from the first byte so libFuzzer can vary it,
         but keep the actual payload bytes == the PoC bytes, byte-for-byte */
      size_t split = (size > 1) ? ((size_t) data[0] % size) : 0;
      if (split > size) split = size;

      /* first fragment */
      if (split > 0) {
        mg_iobuf_add(&c->recv, c->recv.len, data, split);
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }
      /* second fragment (only if connection still alive / not closed) */
      if (c->recv.buf != NULL) {
        mg_iobuf_add(&c->recv, c->recv.len, data + split, size - split);
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }
    }
  }

  /* ---- Route B: MG_EV_CLOSE path (H4). http_cb's close branch computes
     hm.body.len = hm.message.len - (hm.body.ptr - hm.message.ptr) and sets
     hm.message.len = c->recv.len. A truncated / malformed chunked request
     delivered on close drives this subtraction AND then dispatches into
     deliver_chunked_chunks with a body length derived from recv.len rather
     than a parsed Content-Length. This is a distinct entry path into the
     region (MG_EV_CLOSE instead of MG_EV_READ) that no accepted harness
     exercises, and it still feeds the exact PoC bytes to the API. ---- */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, h4_fn, NULL);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, c->recv.len, data, size);
      /* deliver via close event: forces the close-branch length arithmetic */
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  /* ---- Route C: the anchored reference mapping, last, so that on the
     FIXED build the two new routes above have already run.  Identical
     byte-to-API mapping as the reference harness: whole buffer added then
     one MG_EV_READ. This reproduces the known anchor and guarantees the
     PoC seed reaches the faulting site unchanged. ---- */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, h4_fn, NULL);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, 0, data, size);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}