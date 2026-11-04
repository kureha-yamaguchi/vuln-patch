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

static void nop_fn(struct mg_connection *c, int ev, void *ev_data,
                   void *fn_data) {
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  /* Full TCP/IP interface setup, exactly like the reference harness, so that
     mg_http_connect / mg_connect_resolved do not dereference a NULL iface. */
  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, nop_fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  /* Build the H4 container: a valid-looking request header whose body is
     deliberately incomplete, then buffer the fuzz bytes verbatim. We splice
     the fuzz payload after a minimal header prefix so the parser sees a header
     end and computes body.ptr, while the body is shorter than any announced
     Content-Length. The fuzzer mutates the whole tail freely. */

  /* Anchor header prefix. The remaining fuzz bytes are the request's tail,
     spliced in as-is (no re-encoding) so the recorded PoC remains a valid
     seed: it is itself a request with a header block followed by a body. */
  mg_iobuf_add(&c->recv, c->recv.len, data, size);

  /* Pre-check the parse so we can run an oracle on the MG_EV_CLOSE arithmetic
     that http_cb performs: hm.body.len = recv.len - (body.ptr - message.ptr).
     The library assumes body.ptr lies within [message.ptr, message.ptr+len].
     If a truncated/odd header makes body.ptr precede message.ptr, the
     subtraction underflows to a huge size_t — the H4 sibling bug. */
  if (c->recv.buf != NULL && c->recv.len > 0) {
    struct mg_http_message hm;
    int hlen = mg_http_parse((char *) c->recv.buf, c->recv.len, &hm);
    if (hlen > 0) {
      /* Reconstruct http_cb's MG_EV_CLOSE computation and validate the
         assumption before the real call does it unchecked. */
      size_t msg_len = c->recv.len;  /* http_cb sets hm.message.len = recv.len */
      if (hm.body.ptr != NULL && hm.message.ptr != NULL) {
        if (hm.body.ptr < hm.message.ptr) {
          fprintf(stderr,
                  "[oracle:h4-bodyptr] body.ptr precedes message.ptr: "
                  "offset would underflow\n");
          abort();
        }
        size_t off = (size_t) (hm.body.ptr - hm.message.ptr);
        if (off > msg_len) {
          fprintf(stderr,
                  "[oracle:h4-bodyoff] body offset %zu exceeds message len %zu: "
                  "body.len would be negative\n",
                  off, msg_len);
          abort();
        }
      }
    }
  }

  /* Distinct route: drive MG_EV_CLOSE (not MG_EV_READ) through the connection's
     protocol handler. This takes the ev == MG_EV_CLOSE branch inside http_cb,
     where hm.message.len is forced to recv.len and hm.body.len is recomputed by
     subtraction — the H4 site. The buffered incomplete request has no complete
     body, so this exercises the close-on-incomplete path. */
  if (c->pfn != NULL) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  /* Second, re-entrant close to exercise the running-mark / re-buffered state
     path (c->pfn_data persistence) without re-reading. */
  if (c->pfn != NULL && c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}