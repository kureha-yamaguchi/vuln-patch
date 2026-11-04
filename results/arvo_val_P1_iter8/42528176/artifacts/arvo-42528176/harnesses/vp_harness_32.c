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

/* Minimal HTTP protocol handler, mirroring mongoose's internal use. */
static void http_fn(struct mg_connection *c, int ev, void *ev_data,
                    void *fn_data) {
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  if (!inited) {
    mg_log_set(MG_LL_NONE);
    inited = 1;
  }

  if (size < 2) return 0;

  /* --- NEW ROUTE: exercise getchunk / mg_is_chunked / mg_http_get_header
   *     on a harness-built chunked container, BEFORE reaching the anchor. ---
   *
   * We carve a hex chunk-size token from the fuzz bytes and append fewer
   * data bytes than declared, driving getchunk's length arithmetic with
   * attacker-controlled values.
   */

  /* Split the fuzz input: first part is the hex chunk-size token,
   * remainder is the (short) chunk data. */
  size_t split = (data[0] % (size)) ;
  if (split == 0) split = 1;
  if (split > size) split = size;

  const uint8_t *hexpart = data;
  size_t hexlen = split;
  const uint8_t *datapart = data + split;
  size_t datalen = size - split;

  /* Build the full HTTP chunked request in a heap buffer:
   *   "POST /x HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n<hex>\r\n<data>" */
  static const char hdr[] =
      "POST /x HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n";
  size_t hdrlen = sizeof(hdr) - 1;

  /* total = header + hexpart + "\r\n" + datapart */
  size_t total = hdrlen + hexlen + 2 + datalen;
  char *msg = (char *) malloc(total + 1);
  if (msg == NULL) return 0;
  size_t off = 0;
  memcpy(msg + off, hdr, hdrlen);
  off += hdrlen;
  memcpy(msg + off, hexpart, hexlen);
  off += hexlen;
  msg[off++] = '\r';
  msg[off++] = '\n';
  memcpy(msg + off, datapart, datalen);
  off += datalen;
  msg[off] = '\0';

  /* --- Route work: run the parser + header selection helpers directly on
   *     the constructed message so the fuzzer explores getchunk/mg_is_chunked
   *     paths even on a fixed build where the downstream crash is gone. --- */
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse(msg, total, &hm);
    if (hlen > 0) {
      /* exercise mg_http_get_header + mg_is_chunked (header casing route) */
      struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");
      (void) te;
      bool chunked = mg_is_chunked(&hm);
      if (chunked && (size_t) hlen <= total) {
        /* Drive getchunk directly over the body region with the
         * attacker-controlled hex length token. This reaches getchunk and
         * mg_unhexn / mg_unhex_nimble without going through the anchor yet. */
        const char *bufp = msg + hlen;
        size_t blen = total - (size_t) hlen;
        size_t pl = 0, dl = 0;
        getchunk(mg_str_n(bufp, blen), &pl, &dl);
      }
    }
  }

  /* --- ANCHOR: drive the same bytes through http_cb -> deliver_chunked_chunks
   *     via a manually constructed connection, NO TCP/IP stack, NO socket,
   *     NO resolver.  We only need a mg_connection with a recv iobuf and a
   *     protocol function. --- */
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);

    struct mg_connection *c = mg_alloc_conn(&mgr);
    if (c != NULL) {
      c->mgr = &mgr;
      c->is_closing = 0;
      c->is_resp = 0;
      c->is_accepted = 0;
      c->fn = http_fn;
      c->pfn = http_cb;       /* HTTP protocol handler */
      c->pfn_data = NULL;

      /* Feed the constructed chunked request into the connection's recv
       * buffer, exactly as the reference harness feeds its bytes. */
      mg_iobuf_add(&c->recv, c->recv.len, msg, total);

      /* Invoke the HTTP protocol function -> http_cb -> deliver_chunked_chunks.
       * This is the anchored call that reproduces the region's behaviour. */
      c->pfn(c, MG_EV_READ, NULL, NULL);

      /* Also exercise the MG_EV_CLOSE path (H4-adjacent body.len arithmetic)
       * only if the connection still has buffered data and is not closing. */
      if (!c->is_closing && c->recv.buf != NULL && c->recv.len > 0) {
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }

      /* Clean up the recv buffer we own; mg_mgr_free will free the conn. */
      mg_iobuf_free(&c->recv);
    }

    mg_mgr_free(&mgr);
  }

  free(msg);
  return 0;
}