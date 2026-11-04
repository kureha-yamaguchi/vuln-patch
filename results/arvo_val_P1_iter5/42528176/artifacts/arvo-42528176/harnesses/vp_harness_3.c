#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 1

#include "mongoose.c"

#include "driver_mock.c"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#else
int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#endif

// Minimal handler: exercise mg_http_get_header (not yet covered) and
// the serve path, but do not clear/own the recv buffer.
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    // Touch a header-lookup route the reference harness never drives through
    // http_cb: forces mg_http_get_header / mg_vcasecmp over the parsed msg.
    struct mg_str *h = mg_http_get_header(hm, "Content-Length");
    if (h != NULL) mg_crc32(0, h->ptr, h->len);
    struct mg_http_serve_opts opts = {.root_dir = "."};
    mg_http_serve_dir(c, hm, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  // Need at least a few control bytes + room for a request.
  if (size < 4) return 0;

  // Carve control fields from the first bytes; give libFuzzer the full range
  // of the declared Content-Length and the amount of trailing body actually
  // delivered, so the two can disagree (message.len > recv.len).
  uint8_t ctl = data[0];
  // Declared content-length value, attacker controlled (0..255 enough to
  // drive inconsistency vs. buffered bytes; large values stress the
  // recv.len < hm.message.len comparison and the iobuf_del tail).
  unsigned decl_len = (unsigned) data[1] | ((unsigned) data[2] << 8);
  // How many of the remaining bytes we actually append as body.
  size_t body_avail = size - 3;
  size_t body_take = ((size_t) data[3]) % (body_avail + 1);

  const uint8_t *payload = data + 4;
  size_t payload_len = (size >= 4) ? size - 4 : 0;
  if (body_take > payload_len) body_take = payload_len;

  // Build a non-chunked HTTP request container in the harness. Fixed magic
  // (request line + header terminator) steers http_cb down the
  // deliver_normal_chunks branch; the Content-Length header overshoots or
  // undershoots the real body so hm.message.len vs c->recv.len diverge.
  // The payload bytes are spliced raw as the body so the fuzzer mutates it.
  char head[128];
  int hn = snprintf(head, sizeof(head),
                    "GET / HTTP/1.1\r\nContent-Length: %u\r\n\r\n", decl_len);
  if (hn <= 0 || (size_t) hn >= sizeof(head)) return 0;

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

  // Splice headers + (partial) body into the recv iobuf.
  mg_iobuf_add(&c->recv, c->recv.len, head, (size_t) hn);
  if (body_take > 0) {
    mg_iobuf_add(&c->recv, c->recv.len, payload, body_take);
  }

  c->is_accepted = 1;  // so http_cb may set is_resp on MG_EV_HTTP_MSG

  // Drive the non-chunked request through http_cb. Depending on the carved
  // control byte we take the MG_EV_READ path (Content-Length-driven delivery)
  // or the MG_EV_CLOSE path (message.len recomputed from recv.len and body
  // pointer) -- the latter is a route the reference harness never exercises.
  if (ctl & 1) {
    // Deliver as a normal read first: deliver_normal_chunks + the
    // recv.len < message.len comparison + mg_iobuf_del(&recv,0,message.len).
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  if (!(ctl & 2)) {
    // Close path: http_cb sets hm.message.len = c->recv.len and recomputes
    // hm.body.len from the parsed body pointer, then runs delivery and the
    // shared mg_iobuf_del tail. If the body pointer offset vs recv.len is
    // inconsistent, the subtraction underflows just like the chunked site.
    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  } else if (ctl & 1) {
    // Re-entrant read: push a second request fragment so http_cb loops and
    // mg_iobuf_del offsets stack against partially consumed recv data.
    if (c->recv.buf != NULL) {
      mg_iobuf_add(&c->recv, c->recv.len, head, (size_t) hn);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}