#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 1

#include "mongoose.c"
#include "driver_mock.c"

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  /* Carve two controlling fields out of the fuzz bytes:
   *   byte0 -> number of bytes used for the Transfer-Encoding header value
   *   byte1 -> whether to use MG_EV_CLOSE instead of MG_EV_READ
   * Remainder is spliced as the chunk body (chunk-size HEXNUM + data),
   * so the fuzzer owns both the header spelling AND the malformed framing.
   */
  size_t te_len = (size_t) data[0] % 48u;   /* arbitrary-case TE value length */
  int use_close = (data[1] & 1);
  const uint8_t *rest = data + 2;
  size_t rest_len = size - 2;

  if (te_len > rest_len) te_len = rest_len;
  const uint8_t *te_val = rest;
  const uint8_t *body = rest + te_len;
  size_t body_len = rest_len - te_len;

  /* Build the request container in the harness. Fixed request-line and header
   * name, fuzzer-owned header *value* (so casing/spacing of chunked varies),
   * then fuzzer-owned chunk framing as the body. */
  static const char line[] = "GET / HTTP/1.1\r\nTransfer-Encoding:";
  static const char crlf2[] = "\r\n\r\n";

  size_t cap = sizeof(line) - 1 + te_len + sizeof(crlf2) - 1 + body_len + 1;
  char *req = (char *) malloc(cap);
  if (req == NULL) return 0;

  size_t off = 0;
  memcpy(req + off, line, sizeof(line) - 1); off += sizeof(line) - 1;
  memcpy(req + off, te_val, te_len);         off += te_len;
  memcpy(req + off, crlf2, sizeof(crlf2) - 1); off += sizeof(crlf2) - 1;
  memcpy(req + off, body, body_len);         off += body_len;
  req[off] = '\0';

  size_t req_len = off;

  /* ---- Oracle around the gatekeeper mg_is_chunked ----
   * mg_is_chunked returns true iff the Transfer-Encoding header value
   * case-insensitively equals "chunked". Cross-check that verdict against a
   * raw header lookup + mg_vcasecmp: any correct implementation must agree.
   * This exercises mg_http_get_header + mg_vcasecmp as a real route and can
   * catch a fix that narrows/alters the chunked gate inconsistently. */
  struct mg_http_message hm;
  int hlen = mg_http_parse(req, req_len, &hm);
  if (hlen > 0) {
    bool chunked = mg_is_chunked(&hm);
    struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");
    bool raw_chunked = (te != NULL && mg_vcasecmp(te, "chunked") == 0);
    if (chunked != raw_chunked) {
      fprintf(stderr,
              "[oracle:mg_is_chunked] disagreement: is_chunked=%d raw=%d\n",
              (int) chunked, (int) raw_chunked);
      abort();
    }
  }

  /* ---- Drive the input deep into the region via the public connection API.
   * The reference harness only uses MG_EV_READ; this harness additionally
   * takes the MG_EV_CLOSE delivery path into http_cb -> deliver_* helpers,
   * a route the accepted set does not exercise. */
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
    mg_iobuf_add(&c->recv, c->recv.len, req, req_len);
    /* Take the close path first (new route), then the normal read path on
     * whatever remains, so both branches of http_cb are driven on the same
     * mutated chunked request. */
    if (use_close) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    } else {
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
    /* Re-entrant / fragmented re-delivery: push the body again and read,
     * so accumulated c->pfn_data (processed mark) crosses deliveries. */
    if (c->recv.buf != NULL && body_len > 0) {
      mg_iobuf_add(&c->recv, c->recv.len, body, body_len);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  free(req);
  return 0;
}