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

static void h1_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  // Keep the MG_EV_HTTP_CHUNK event alive so deliver_chunked_chunks runs its
  // mg_call path; do no serving so per-input work stays tiny.
  (void) c, (void) ev, (void) ev_data, (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  if (!inited) {
    mg_log_set(MG_LL_NONE);
    inited = 1;
  }

  if (size < 1) return 0;

  // --- Carve a split offset from the first byte, keep the rest as the raw
  // HTTP request bytes (same bytes-to-API mapping as the reference harness:
  // the remainder is fed verbatim as the request, no re-encoding). ---
  size_t split = (size_t) data[0];
  const uint8_t *req = data + 1;
  size_t reqlen = size - 1;
  if (reqlen == 0) return 0;

  // Clamp the split into the payload range so we feed the request in two
  // chunks across two separate reads. This drives the RE-ENTRANT path:
  // c->pfn_data accumulates a `processed` mark between reads, which is exactly
  // the running-offset assumption deliver_chunked_chunks makes.
  if (split > reqlen) split = reqlen;

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, h1_fn, NULL);
  if (c != NULL) {
    // First partial read: feed the header + leading chunk bytes.
    if (split > 0) {
      mg_iobuf_add(&c->recv, c->recv.len, req, split);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    // Second read: feed the trailing bytes. Because the first read may have
    // left a `processed` mark in c->pfn_data and partially consumed recv,
    // the chunked arithmetic now runs with an already-advanced offset — the
    // sibling condition where processed/ofs can walk past recv.len.
    if (c->recv.buf != NULL && split < reqlen) {
      mg_iobuf_add(&c->recv, c->recv.len, req + split, reqlen - split);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    } else if (split == reqlen) {
      // Whole request arrived in the first read; nothing more to feed.
    }

    // NEW ROUTE: drive the MG_EV_CLOSE branch of http_cb on whatever remains
    // buffered. That branch recomputes hm.message.len/hm.body.len from
    // recv.len and (hm.body.ptr - hm.message.ptr) and re-dispatches into
    // deliver_chunked_chunks / deliver_normal_chunks — a path no accepted
    // harness exercises. A truncated/malformed chunked body here makes the
    // same hlen+processed arithmetic underflow from a different entry.
    if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_resp) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}