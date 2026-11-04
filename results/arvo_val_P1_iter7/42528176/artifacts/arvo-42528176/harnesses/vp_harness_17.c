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

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

/* Oracle: getchunk must not claim a chunk that extends past its input slice.
 * For any correct implementation, when getchunk() returns true on slice s,
 * the reported prefix+data+CRLF must fit within s.len.  A fix that only
 * suppresses the ASan memmove symptom but still lets getchunk hand back an
 * out-of-range dl is caught here. */
static void oracle_getchunk(struct mg_str s) {
  size_t pl = 0, dl = 0;
  if (getchunk(s, &pl, &dl)) {
    /* pl + dl must not overflow and must stay within the slice (final chunk
     * dl==0 still needs its terminator inside the slice). */
    if (pl > s.len || dl > s.len - pl) {
      fprintf(stderr,
              "[oracle:getchunk-range] pl=%zu dl=%zu exceed slice len=%zu\n",
              pl, dl, s.len);
      abort();
    }
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  /* --- Carve the controlling field: a fuzzer-owned hex chunk-size string. ---
   * Layout of the fuzz input:
   *   byte 0        : split point selector (how to fragment the delivery)
   *   byte 1        : hexlen  (how many of the following bytes form the hex
   *                   chunk-size field; the fuzzer owns these digits fully)
   *   bytes 2..2+hl : the hex chunk-size field (not clamped to anything safe)
   *   remainder     : chunk data / trailing bytes
   */
  uint8_t split_sel = data[0];
  size_t hexlen = (size >= 2) ? (data[1] % 32u) : 1u;
  const uint8_t *rest = data + (size >= 2 ? 2 : 1);
  size_t restn = size - (size >= 2 ? 2 : 1);
  if (hexlen > restn) hexlen = restn;

  const char *hdr =
      "POST / HTTP/1.1\r\n"
      "Transfer-Encoding: chunked\r\n"
      "\r\n";
  size_t hdrlen = strlen(hdr);

  /* Build the full request: headers + <hexsize>\r\n + payload bytes.
   * The hex field comes straight from the fuzzer; the trailing payload is the
   * (possibly truncated / missing-CRLF) chunk body that drives getchunk's
   * length arithmetic. */
  size_t total = hdrlen + hexlen + 2 /*CRLF after size*/ + (restn - hexlen);
  char *req = (char *) malloc(total + 1);
  if (req == NULL) return 0;

  size_t off = 0;
  memcpy(req + off, hdr, hdrlen);
  off += hdrlen;
  memcpy(req + off, rest, hexlen);  /* hex chunk-size field */
  off += hexlen;
  req[off++] = '\r';
  req[off++] = '\n';
  memcpy(req + off, rest + hexlen, restn - hexlen);  /* chunk body / trailer */
  off += (restn - hexlen);
  req[off] = '\0';

  /* --- Oracle pass: run getchunk directly on the body slice the real
   * deliver_chunked_chunks would feed it, and check the range invariant. --- */
  {
    /* body begins right after the request headers */
    if (off > hdrlen) {
      oracle_getchunk(mg_str_n(req + hdrlen, off - hdrlen));
    }
  }

  /* --- New route: fragmented MG_EV_READ delivery exercising the accumulated
   * c->pfn_data 'processed' mark re-entry path, then an MG_EV_CLOSE delivery
   * (hm.body.len = message.len - (body.ptr - message.ptr)). No accepted
   * harness drives these multi-read / close paths. --- */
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
      /* Choose a split point inside the request so the chunked body arrives in
       * two reads -> deliver_chunked_chunks re-enters with a non-zero
       * 'processed' recovered from c->pfn_data. */
      size_t split = 0;
      if (off > 0) split = (size_t) split_sel % (off + 1);
      if (split > hdrlen) {  /* only meaningful once headers are complete */
        mg_iobuf_add(&c->recv, c->recv.len, req, split);
        c->pfn(c, MG_EV_READ, NULL, NULL);
        /* deliver the remainder as a second read */
        mg_iobuf_add(&c->recv, c->recv.len, req + split, off - split);
        c->pfn(c, MG_EV_READ, NULL, NULL);
      } else {
        /* single read (anchors the original PoC mapping) */
        mg_iobuf_add(&c->recv, c->recv.len, req, off);
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }

      /* Now drive the MG_EV_CLOSE delivery path on whatever remains buffered,
       * which recomputes body.len via pointer subtraction before entering the
       * same chunked helper. */
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  free(req);
  return 0;
}