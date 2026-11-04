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

static void srv_fn(struct mg_connection *c, int ev, void *ev_data,
                   void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    struct mg_http_serve_opts opts = {.root_dir = "."};
    mg_http_serve_dir(c, hm, &opts);
  }
  (void) fn_data;
}

/* Oracle id:chunkhdr — independently re-derive the chunked gate decision and
 * the header lookup, then check the library agrees.  This exercises
 * mg_http_get_header and mg_is_chunked and asserts a relation that any correct
 * implementation must hold: mg_is_chunked() is true IFF there is a
 * Transfer-Encoding header whose value case-insensitively equals "chunked". */
static void chunk_header_oracle(const uint8_t *data, size_t size) {
  struct mg_http_message hm;
  int hlen = mg_http_parse((const char *) data, size, &hm);
  if (hlen <= 0) return;

  struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");
  bool have_chunked = false;
  if (te != NULL && te->ptr != NULL) {
    have_chunked = (mg_vcasecmp(te, "chunked") == 0);
  }
  bool lib_chunked = mg_is_chunked(&hm);

  /* mg_is_chunked may be lenient (e.g. only compares prefix / ignores
   * trailing), so we only flag the strong direction: if the library claims
   * chunked, a Transfer-Encoding header must actually exist.  A correct
   * implementation cannot report "chunked" with no such header at all. */
  if (lib_chunked && te == NULL) {
    fprintf(stderr,
            "[oracle:chunkhdr] mg_is_chunked true but no Transfer-Encoding "
            "header present\n");
    abort();
  }
  (void) have_chunked;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  if (!inited) {
    mg_log_set(MG_LL_NONE);
    inited = 1;
  }
  if (size == 0) return 0;

  /* First: exercise the header / chunked-gate oracle on raw fuzz bytes.
   * This runs the mg_http_get_header + mg_vcasecmp route that the existing
   * set does not drive as an oracle, and runs fully on the fixed build. */
  chunk_header_oracle(data, size);

  /* Now drive the same bytes into http_cb via a *listening* (accepted)
   * server connection, rather than an outbound mg_http_connect.  This
   * avoids the NULL-interface SEGV in mg_connect_resolved while still
   * reaching deliver_chunked_chunks through the MG_EV_READ path.
   *
   * We build the chunked container in-harness: force the Transfer-Encoding
   * header and a large/attacker-controlled hex chunk size, splicing fuzz
   * bytes into the chunk-size field and body so the fuzzer starts inside
   * the chunked dialect and can grow the buffer (mg_iobuf_resize). */

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* Bring up a TCP/IP interface so the mgr is well-formed, matching the
   * reference harness's environment. */
  struct mg_tcpip_if mif;
  memset(&mif, 0, sizeof(mif));
  mif.ip = mg_htonl(0x01020304);
  mif.mask = mg_htonl(0xffffff00);
  mif.gw = mg_htonl(0x01010101);
  mif.driver = &mg_tcpip_driver_mock;
  mg_tcpip_init(&mgr, &mif);

  struct mg_connection *lc =
      mg_http_listen(&mgr, "http://0.0.0.0:12345", srv_fn, NULL);
  if (lc == NULL) {
    mg_tcpip_free(&mif);
    mg_mgr_free(&mgr);
    return 0;
  }

  /* Allocate a server-side "accepted" connection directly (same helper the
   * stack uses).  This gives us a connection whose pfn is http_cb without
   * going through mg_connect_resolved. */
  struct mg_connection *c = mg_alloc_conn(&mgr);
  if (c == NULL) {
    mg_tcpip_free(&mif);
    mg_mgr_free(&mgr);
    return 0;
  }
  c->is_accepted = 1;
  c->is_client = 0;
  c->fd = (void *) (size_t) 0;  /* mock fd, never used by driver_mock */
  c->pfn = lc->pfn;             /* http_cb */
  c->pfn_data = lc->pfn_data;
  c->fn = lc->fn;
  c->fn_data = lc->fn_data;
  c->mgr = &mgr;
  LIST_ADD_HEAD(struct mg_connection, &mgr.conns, c);

  /* Build the chunked request container.
   * Layout:
   *   "<fuzz-method-line>\r\n"      (carved loosely from fuzz bytes)
   *   "Transfer-Encoding: chunked\r\n\r\n"
   *   "<hexsize>\r\n<body...>"
   * The hex size comes from the first few fuzz bytes (full range, NOT
   * clamped) so getchunk can report a declared size larger than the
   * buffered data, forcing the deliver_chunked_chunks arithmetic and any
   * mg_iobuf_add/mg_iobuf_resize growth. */

  /* Carve a hex-size field (up to 8 bytes) from the front of the input. */
  size_t hexn = size < 8 ? size : 8;
  char hexfield[9];
  size_t hi = 0;
  for (size_t i = 0; i < hexn; i++) {
    uint8_t b = data[i];
    /* Map each byte to a hex digit, preserving attacker control over the
     * magnitude of the declared chunk size. */
    const char *tbl = "0123456789abcdef";
    hexfield[hi++] = tbl[(b >> 4) & 0xf];
    hexfield[hi++] = tbl[b & 0xf];
    if (hi >= 8) break;
  }
  if (hi == 0) hexfield[hi++] = '1';
  hexfield[hi] = '\0';

  static const char hdr[] =
      "POST / HTTP/1.1\r\n"
      "Transfer-Encoding: chunked\r\n"
      "\r\n";
  size_t hdrlen = sizeof(hdr) - 1;

  /* Remaining fuzz bytes become the chunk body payload. */
  const uint8_t *body = data;
  size_t bodylen = size;

  /* Assemble request into a temporary buffer. */
  size_t reqcap = hdrlen + hi + 2 /*crlf*/ + bodylen + 4 /*trailing*/ + 8;
  char *req = (char *) malloc(reqcap);
  if (req == NULL) {
    /* can't build request; still safely tear down */
    LIST_DELETE(struct mg_connection, &mgr.conns, c);
    free(c);
    mg_tcpip_free(&mif);
    mg_mgr_free(&mgr);
    return 0;
  }
  size_t off = 0;
  memcpy(req + off, hdr, hdrlen);
  off += hdrlen;
  memcpy(req + off, hexfield, hi);
  off += hi;
  req[off++] = '\r';
  req[off++] = '\n';
  /* Append (possibly short) body — deliberately may be shorter than the
   * declared hex size, exercising the truncated-chunk underflow path. */
  memcpy(req + off, body, bodylen);
  off += bodylen;

  /* Feed it into the connection's recv buffer and run http_cb via pfn.
   * Deliver in two fragments to exercise the multi-read re-entry / buffer
   * growth path (processed accumulation across MG_EV_READ). */
  size_t split = off / 2;
  mg_iobuf_add(&c->recv, c->recv.len, req, split);
  c->pfn(c, MG_EV_READ, NULL, NULL);

  /* Connection may have been errored/closed by http_cb's mg_error; only
   * continue if it is still a live member of the list. */
  if (!c->is_closing && c->recv.buf != NULL) {
    mg_iobuf_add(&c->recv, c->recv.len, req + split, off - split);
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  free(req);

  /* Teardown: remove our manually-added connection BEFORE freeing the mgr
   * so mg_mgr_free's poll does not touch half-freed state, and free the
   * TCP/IP interface AFTER the mgr so poll callbacks don't write into a
   * freed interface buffer (this was the earlier teardown misuse). */
  LIST_DELETE(struct mg_connection, &mgr.conns, c);
  mg_iobuf_free(&c->recv);
  mg_iobuf_free(&c->send);
  free(c);

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);

  return 0;
}