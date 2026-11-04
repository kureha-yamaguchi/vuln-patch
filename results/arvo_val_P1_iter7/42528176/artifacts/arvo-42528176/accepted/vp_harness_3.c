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

/*
 * H3 harness: getchunk.
 *
 * Route: same chunked HTTP path as the PoC, but the harness builds the
 * container itself -- it emits fixed HTTP request headers that force the
 * chunked branch (Transfer-Encoding: chunked), and splices fuzz-controlled
 * bytes directly into the chunk-size HEXNUM field and the chunk body. The
 * fuzzer owns the hex digits, so it can make getchunk hand back a datalen
 * that exceeds the buffered data (or that overflows via mg_unhexn), which
 * deliver_chunked_chunks trusts as a memmove size.
 *
 * New routes vs. the accepted set:
 *   - we call getchunk() directly as an ORACLE on the carved chunk-size
 *     field BEFORE delivering the request, exercising getchunk / mg_unhexn /
 *     mg_str_n which no accepted harness calls, and
 *   - we assert a bounding relation (datalen must not exceed the bytes we
 *     actually handed getchunk) that no sanitizer performs -- catching a fix
 *     that only suppressed the memmove symptom while leaving getchunk
 *     unbounded.
 *
 * Only after that oracle pass do we drive the full request through the real
 * public API (mg_http_connect + c->pfn MG_EV_READ), reproducing the chunked
 * delivery path through http_cb -> deliver_chunked_chunks.
 */

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

/* Fixed request prefix forcing the chunked path through mg_is_chunked. */
static const char kHdr[] =
    "POST / HTTP/1.1\r\n"
    "Transfer-Encoding: chunked\r\n"
    "\r\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  /* 1) Carve the chunk-size field and body from the fuzz bytes.
   *    Layout: [1 byte hexlen][hex digits...][rest = chunk body + trailer]
   */
  if (size < 1) return 0;
  size_t hexlen = data[0] & 0x1f;  /* 0..31 hex chars for the size field */
  const uint8_t *p = data + 1;
  size_t rem = size - 1;
  if (hexlen > rem) hexlen = rem;

  /* ORACLE: feed getchunk a string whose size-field is the carved hex and
   * whose trailing bytes come straight from the fuzz input. getchunk must
   * never report a datalen larger than the data it was handed past the
   * prefix -- any correct chunk parser bounds the declared chunk length by
   * the available buffer. */
  {
    /* Build a small in-memory chunk: "<hex>\r\n<body>" */
    size_t bodylen = rem - hexlen;
    size_t clen = hexlen + 2 + bodylen;
    char *cbuf = (char *) malloc(clen + 1);
    if (cbuf != NULL) {
      size_t o = 0;
      memcpy(cbuf + o, p, hexlen);
      o += hexlen;
      cbuf[o++] = '\r';
      cbuf[o++] = '\n';
      memcpy(cbuf + o, p + hexlen, bodylen);
      o += bodylen;
      cbuf[o] = '\0';

      size_t pl = 0, dl = 0;
      struct mg_str cs = mg_str_n(cbuf, o);
      if (getchunk(cs, &pl, &dl)) {
        /* prefix + declared data must stay within what getchunk saw. */
        if (pl > o) {
          fprintf(stderr,
                  "[oracle:getchunk-prefix] pl=%zu exceeds buffer len=%zu\n",
                  pl, o);
          abort();
        }
        if (dl > o || pl + dl > o) {
          fprintf(stderr,
                  "[oracle:getchunk-datalen] dl=%zu pl=%zu buffer len=%zu "
                  "(declared chunk exceeds available bytes)\n",
                  dl, pl, o);
          abort();
        }
      }
      free(cbuf);
    }
  }

  /* 2) Drive the same carved chunk through the real public API so that on a
   *    fixed build the whole chunked delivery path still runs and the fuzzer
   *    explores it.  Assemble a full HTTP request in memory. */
  {
    size_t bodylen = rem - hexlen;
    size_t total = (sizeof(kHdr) - 1) + hexlen + 2 + bodylen;
    uint8_t *req = (uint8_t *) malloc(total);
    if (req != NULL) {
      size_t o = 0;
      memcpy(req + o, kHdr, sizeof(kHdr) - 1);
      o += sizeof(kHdr) - 1;
      memcpy(req + o, p, hexlen);
      o += hexlen;
      req[o++] = '\r';
      req[o++] = '\n';
      memcpy(req + o, p + hexlen, bodylen);
      o += bodylen;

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
        mg_iobuf_add(&c->recv, 0, req, o);
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }

      mg_mgr_free(&mgr);
      mg_tcpip_free(&mif);
      free(req);
    }
  }

  return 0;
}