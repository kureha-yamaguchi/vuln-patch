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

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

/*
 * H2: deliver_normal_chunks.
 *
 * Root cause: http_cb and the deliver_* helpers trust that the running
 * processed/body-length arithmetic stays within c->recv.len. For the
 * non-chunked path, deliver_normal_chunks does the same hlen/body-length
 * arithmetic on recv.len. If Content-Length (hence hm.message.len /
 * hm.body.len) names more bytes than are actually buffered, or if the
 * MG_EV_CLOSE branch computes a bogus body.len from body.ptr - message.ptr,
 * the subtraction/offset can underflow and feed a bad length to
 * mg_iobuf_del / memmove.
 *
 * Strategy: build a well-formed NON-chunked request header in the harness
 * (no Transfer-Encoding), with a Content-Length that the fuzzer controls,
 * then splice fuzzed payload bytes as the (deliberately partial) body.
 * We drive it through the real public API by pushing the bytes into
 * c->recv via mg_iobuf_add and invoking c->pfn(..., MG_EV_READ/CLOSE, ...),
 * exactly as the reference harness does. We additionally exercise the
 * MG_EV_CLOSE branch which the reference harness never takes, to reach the
 * hm.body.len = message.len - (body.ptr - message.ptr) subtraction.
 */

static void run_once(const uint8_t *buf, size_t len, int ev) {
  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c != NULL) {
    mg_iobuf_add(&c->recv, 0, buf, len);
    c->pfn(c, ev, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  /* Carve controlling fields from the fuzz bytes:
   *   byte0: Content-Length selector (fuzzer owns the magnitude)
   *   byte1: event / mode selector
   *   rest : raw body payload spliced after the header
   */
  size_t clen_sel = (size_t) data[0];
  unsigned mode = data[1];
  const uint8_t *body = data + 2;
  size_t body_len = size - 2;

  /* Let the fuzzer drive Content-Length over a wide range, including values
   * far larger than the body we actually supply (the whole point of H2:
   * message.len / body.len exceed buffered bytes). Scale selector so it can
   * overshoot the real body. */
  size_t content_length;
  switch (mode & 3) {
    case 0: content_length = clen_sel; break;                       /* small */
    case 1: content_length = clen_sel * 256 + body_len; break;      /* medium */
    case 2: content_length = (size_t) clen_sel << 20; break;        /* huge */
    default: content_length = body_len + clen_sel; break;           /* just over */
  }

  /* Build a non-chunked request header: request line + Content-Length, NO
   * Transfer-Encoding, so http_cb routes into deliver_normal_chunks. */
  char hdr[128];
  int hn = mg_snprintf(hdr, sizeof(hdr),
                       "GET / HTTP/1.1\r\nContent-Length: %lu\r\n\r\n",
                       (unsigned long) content_length);
  if (hn <= 0 || (size_t) hn >= sizeof(hdr)) return 0;

  size_t total = (size_t) hn + body_len;
  uint8_t *req = (uint8_t *) malloc(total);
  if (req == NULL) return 0;
  memcpy(req, hdr, (size_t) hn);
  if (body_len > 0) memcpy(req + hn, body, body_len);

  /* Mode selects how we drive the parsed state into the region:
   *  - MG_EV_READ: normal delivery path (partial body kept buffered).
   *  - MG_EV_CLOSE: client-closed path, exercising the
   *      hm.body.len = message.len - (body.ptr - message.ptr) subtraction
   *      which the reference harness never reaches.
   */
  int ev = (mode & 4) ? MG_EV_CLOSE : MG_EV_READ;
  run_once(req, total, ev);

  /* Also push just the header first, then the body in a second read, to
   * drive the re-entrant / incremental path through the same arithmetic. */
  if ((mode & 8) && body_len > 0) {
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);
    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, 0, req, (size_t) hn);
      c->pfn(c, MG_EV_READ, NULL, NULL);
      mg_iobuf_add(&c->recv, c->recv.len, body, body_len);
      c->pfn(c, ev, NULL, NULL);
    }
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  free(req);
  return 0;
}