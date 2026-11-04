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

/* HTTP event handler: exercise message delivery on the fixed build. */
static void h4_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Touch body fields that H4's underflow would corrupt. */
    if (hm->body.ptr != NULL) (void) mg_crc32(0, hm->body.ptr, hm->body.len);
    if (hm->message.ptr != NULL)
      (void) mg_crc32(0, hm->message.ptr, hm->message.len);
    struct mg_http_serve_opts opts = {.root_dir = "."};
    mg_http_serve_dir(c, hm, &opts);
  } else if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm->chunk.ptr != NULL) (void) mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  }
  (void) c;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /* Build the request container in the harness: start with a header block
   * that steers http_cb through mg_http_parse, then splice the fuzz bytes as
   * the payload. We deliberately omit Content-Length so the MG_EV_CLOSE path
   * computes hm.body.len = message.len - (body.ptr - message.ptr), which is
   * H4's assumption that body.ptr lies within the message. The fuzzer owns the
   * header/body bytes shaping body.ptr, so it can drive that subtraction
   * toward underflow. */

  /* Carve a one-byte selector so mutations can pick the delivery flavour. */
  uint8_t mode = data[0];
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  mg_mgr_init_state_unused:;  /* label no-op to keep structure readable */

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* Initialise the built-in TCP/IP interface so mgr->priv is valid and the
   * library's connection machinery has its interface pointer set. This is the
   * API contract that the earlier harness violated. */
  struct mg_tcpip_if mif = {.ip = mg_htonl(0x01020304),
                            .mask = mg_htonl(0xffffff00),
                            .gw = mg_htonl(0x01010101),
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  /* Create a real, library-owned HTTP listener. http_cb is installed as its
   * protocol handler (c->pfn) by mg_http_listen. We will drive that handler
   * directly on a library-owned connection, through recv bytes loaded with the
   * public mg_iobuf_add, without touching any internal flags/ownership. */
  struct mg_connection *lc =
      mg_http_listen(&mgr, "http://0.0.0.0:12345", h4_fn, NULL);

  if (lc != NULL && lc->pfn != NULL) {
    /* Compose header block + fuzz payload into recv via the public iobuf API.
     * The library owns lc->recv; we only append to it (never free/overwrite
     * internal state). This yields a well-formed-enough header prefix that
     * mg_http_parse returns hlen > 0, then arbitrary body bytes after \r\n\r\n
     * so the MG_EV_CLOSE branch's body.len arithmetic operates on attacker
     * data. */
    static const char hdr[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";

    /* Depending on the selector, let the fuzzer either keep our clean header
     * prefix or supply its own entire header block (so it can shape body.ptr
     * relative to message bounds, and test chunked spellings too). */
    if ((mode & 1) == 0) {
      mg_iobuf_add(&lc->recv, lc->recv.len, hdr, sizeof(hdr) - 1);
    }
    if (plen > 0) {
      mg_iobuf_add(&lc->recv, lc->recv.len, payload, plen);
    }

    if (lc->recv.len > 0) {
      /* H4 route: deliver via MG_EV_CLOSE so http_cb overrides
       * hm.message.len / hm.body.len before calling the deliver_* helpers.
       * This is the path the PoC's MG_EV_READ harness never takes. */
      if ((mode & 2) == 0) {
        lc->pfn(lc, MG_EV_CLOSE, NULL, NULL);
      } else {
        /* Alternative: feed through READ first (building parsed state), then
         * close, re-entering http_cb with accumulated pfn_data. */
        lc->pfn(lc, MG_EV_READ, NULL, NULL);
        if (lc->recv.buf != NULL && lc->recv.len > 0) {
          lc->pfn(lc, MG_EV_CLOSE, NULL, NULL);
        }
      }
    }
  }

  /* Let the library tear everything down; it owns all connections. */
  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);

  return 0;
}