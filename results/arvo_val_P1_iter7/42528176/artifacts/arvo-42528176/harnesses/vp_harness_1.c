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

struct vstate {
  uint8_t flags;
};

// Anchor handler: identical behaviour to the project's reference target.
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

// Variant handler: Content-Length (non-chunked) route into deliver_normal_chunks.
static void fn2(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct vstate *st = (struct vstate *) fn_data;
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (st != NULL && (st->flags & 2)) {
      // Same thing a user does via the "delete chunk" pattern: drop the
      // delivered chunk from recv and set the deletion mark.
      if (c->recv.buf != NULL && hm->chunk.ptr >= (char *) c->recv.buf) {
        size_t ofs = (size_t) (hm->chunk.ptr - (char *) c->recv.buf);
        mg_iobuf_del(&c->recv, ofs, hm->chunk.len);
        c->pfn_data = (void *) ((size_t) c->pfn_data | MG_DMARK);
      }
    } else {
      // Touch the chunk so a bogus length/pointer is caught by ASan.
      mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (st == NULL || !(st->flags & 2)) {
      mg_crc32(0, hm->body.ptr, hm->body.len);
    }
    if (st != NULL && (st->flags & 4)) c->is_resp = 0;  // allow pipelining
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  if (!inited) {
    mg_log_set(MG_LL_NONE);
    inited = 1;
  }
  if (size == 0) return 0;

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  struct vstate st;
  st.flags = data[0];  // fuzzer owns the delivery/behaviour flags

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn2, &st);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  // The remaining fuzz bytes ARE the HTTP wire payload, same bytes-to-API
  // mapping as the reference harness (raw bytes appended to recv, then the
  // connection's protocol handler invoked). This keeps the recorded PoC a
  // valid seed while steering flow toward the Content-Length / non-chunked
  // deliver_normal_chunks branch (H2) when Transfer-Encoding is absent.
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  if (st.flags & 1) {
    // Fragmented delivery: split the payload at a fuzzer-chosen point so the
    // Content-Length / body arithmetic is driven across multiple MG_EV_READ
    // re-entries (processed/hlen state carried in c->pfn_data).
    size_t split = plen ? ((size_t) data[0] * 7u + 1u) % (plen + 1) : 0;
    if (split > 0) {
      mg_iobuf_add(&c->recv, c->recv.len, payload, split);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
    if (c->recv.buf != NULL && split < plen) {
      mg_iobuf_add(&c->recv, c->recv.len, payload + split, plen - split);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  } else {
    mg_iobuf_add(&c->recv, c->recv.len, payload, plen);
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  // Exercise the MG_EV_CLOSE delivery path too (H4-adjacent: hm.body.len
  // computed from message bounds) after the normal read path.
  if ((st.flags & 8) && c->recv.buf != NULL && c->recv.len > 0) {
    c->is_resp = 0;
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}