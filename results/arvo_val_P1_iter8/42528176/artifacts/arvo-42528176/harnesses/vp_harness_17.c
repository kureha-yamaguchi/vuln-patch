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

// Independent reference: does the parsed message carry a "chunked"
// Transfer-Encoding header value (case-insensitive), ignoring surrounding
// whitespace? This is the relation mg_is_chunked must honour.
static bool ref_is_chunked(struct mg_http_message *hm) {
  struct mg_str *te = mg_http_get_header(hm, "Transfer-Encoding");
  if (te == NULL || te->ptr == NULL) return false;
  // trim leading/trailing whitespace
  const char *p = te->ptr;
  size_t n = te->len;
  while (n > 0 && (p[0] == ' ' || p[0] == '\t')) p++, n--;
  while (n > 0 && (p[n - 1] == ' ' || p[n - 1] == '\t')) n--;
  struct mg_str v = mg_str_n(p, n);
  return mg_vcasecmp(&v, "chunked") == 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  // --- Carve controlling fields from the fuzz bytes ---
  // byte0: length of the Transfer-Encoding value (controlling field for H7)
  // byte1: number of leading whitespace chars injected before the value
  size_t te_vlen = data[0];
  size_t te_ws = data[1] & 0x07;  // 0..7 whitespace chars
  const uint8_t *rest = data + 2;
  size_t rest_len = size - 2;

  if (te_vlen > rest_len) te_vlen = rest_len;
  const uint8_t *te_val = rest;
  const uint8_t *body = rest + te_vlen;
  size_t body_len = rest_len - te_vlen;

  // --- Build the variant container: a fixed HTTP request header with a
  //     fuzzer-controlled Transfer-Encoding value spliced in, so the library
  //     starts inside the right dialect and mg_is_chunked makes the call. ---
  // We compose into a heap buffer, then stream it into the connection's recv
  // buffer across multiple reads to drive the re-entrant chunked path.
  const char *prefix = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding:";
  size_t prefix_len = strlen(prefix);
  const char *hdr_tail = "\r\n\r\n";
  size_t hdr_tail_len = strlen(hdr_tail);

  size_t req_cap = prefix_len + te_ws + te_vlen + hdr_tail_len + body_len + 1;
  char *req = (char *) malloc(req_cap);
  if (req == NULL) return 0;

  size_t off = 0;
  memcpy(req + off, prefix, prefix_len);
  off += prefix_len;
  for (size_t i = 0; i < te_ws; i++) req[off++] = ' ';
  if (te_vlen > 0) {
    memcpy(req + off, te_val, te_vlen);
    off += te_vlen;
  }
  memcpy(req + off, hdr_tail, hdr_tail_len);
  off += hdr_tail_len;
  if (body_len > 0) {
    memcpy(req + off, body, body_len);
    off += body_len;
  }
  size_t req_len = off;

  // --- Metamorphic oracle: mg_is_chunked must agree with a plain
  //     case-insensitive/whitespace-trimmed check of the TE value. A flip
  //     here is exactly the mis-routing H7 warns about. ---
  {
    struct mg_http_message hm;
    if (mg_http_parse(req, req_len, &hm) > 0) {
      bool lib = mg_is_chunked(&hm);
      bool ref = ref_is_chunked(&hm);
      if (lib != ref) {
        fprintf(stderr,
                "[oracle:mg_is_chunked] routing disagreement: lib=%d ref=%d\n",
                (int) lib, (int) ref);
        abort();
      }
    }
    mg_http_parse(NULL, 0, &hm);
  }

  // --- Drive the request through the real HTTP state machine via the public
  //     API, fragmenting the stream into multiple MG_EV_READ deliveries so the
  //     re-entrant processed-mark path (c->pfn_data across reads) is exercised
  //     for whichever deliver_* branch mg_is_chunked selected. ---
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);

    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      // Feed the header in one read first, so hlen is established, then feed
      // body bytes in small chunks to repeatedly re-enter http_cb / the chunk
      // delivery helpers with a running processed mark.
      size_t header_end = prefix_len + te_ws + te_vlen + hdr_tail_len;
      if (header_end > req_len) header_end = req_len;

      mg_iobuf_add(&c->recv, c->recv.len, req, header_end);
      c->pfn(c, MG_EV_READ, NULL, NULL);

      size_t pos = header_end;
      // step size derived from a fuzz byte for variety, min 1
      size_t step = (size >= 1) ? (size_t) (data[0] & 0x0f) + 1 : 1;
      int guard = 0;
      while (pos < req_len && guard++ < 64) {
        size_t n = req_len - pos;
        if (n > step) n = step;
        mg_iobuf_add(&c->recv, c->recv.len, req + pos, n);
        pos += n;
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }

      // Finally, drive a CLOSE to exercise the incomplete-request body.len
      // arithmetic path through the same (possibly mis-routed) branch.
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  free(req);
  return 0;
}