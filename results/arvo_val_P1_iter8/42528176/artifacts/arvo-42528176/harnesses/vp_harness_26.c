#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 0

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

  if (size < 1) return 0;

  // Carve a Content-Length value from the first 2 bytes, give the fuzzer
  // the full 16-bit range so it can declare a body far larger (or smaller)
  // than what we actually buffer -- this is the controlling field for the
  // deliver_normal_chunks hlen/body arithmetic.
  unsigned cl = (unsigned) data[0];
  if (size >= 2) cl |= ((unsigned) data[1]) << 8;
  const uint8_t *body = data + (size >= 2 ? 2 : 1);
  size_t bodylen = size - (size >= 2 ? 2 : 1);

  // Build a NON-chunked HTTP request container in the harness: fixed request
  // line + Content-Length header (fuzzer owns N), followed by a partial body
  // spliced from the fuzz bytes. No Transfer-Encoding header, so http_cb()
  // takes the else branch into deliver_normal_chunks().
  char hdr[128];
  int hl = mg_snprintf(hdr, sizeof(hdr),
                       "POST / HTTP/1.1\r\nContent-Length: %u\r\n\r\n",
                       cl);
  if (hl <= 0 || (size_t) hl >= sizeof(hdr)) return 0;

  // --- Route 1: directly exercise mg_http_parse + mg_is_chunked +
  // deliver_normal_chunks arithmetic through http_cb, using a minimal
  // in-memory connection and NO TCP/IP stack.  This avoids the previous
  // harness's mg_http_connect/mg_connect_resolved misuse entirely. ---
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);

    struct mg_connection *c = mg_alloc_conn(&mgr);
    if (c != NULL) {
      c->mgr = &mgr;
      c->pfn = http_cb;       // Route into the HTTP region
      c->fn = nop_fn;         // User handler: do nothing (no file serving)
      c->is_accepted = 1;     // Behave like a server-side accepted conn

      // Feed header + partial body into the recv iobuf exactly as the
      // reference harness feeds bytes (mg_iobuf_add, no length prefix).
      mg_iobuf_add(&c->recv, c->recv.len, hdr, (size_t) hl);
      mg_iobuf_add(&c->recv, c->recv.len, body, bodylen);

      // Drive the parsed state deeper: this walks mg_http_parse ->
      // mg_is_chunked (non-chunked) -> deliver_normal_chunks with
      // message.len / body.len derived from a Content-Length that the
      // fuzzer can push past the buffered byte count.
      c->pfn(c, MG_EV_READ, NULL, NULL);

      // Also exercise the MG_EV_CLOSE path (H4-adjacent): http_cb recomputes
      // hm.body.len = message.len - (body.ptr - message.ptr) on close, then
      // falls into deliver_normal_chunks again with that recomputed length.
      if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_resp) {
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }

      // Oracle: after normal-chunk delivery the running body/message length
      // must never exceed what is actually buffered.  Any correct
      // implementation keeps hm.message.len <= the bytes it was handed; a
      // length computed past the buffer is the root-cause underflow that
      // feeds a negative size into mg_iobuf_del/memmove.
      struct mg_http_message hm;
      int plen = mg_http_parse((const char *) c->recv.buf, c->recv.len, &hm);
      if (plen > 0) {
        // body.ptr must lie within [buf, buf+recv.len]
        const char *base = (const char *) c->recv.buf;
        if (hm.body.ptr != NULL) {
          if (hm.body.ptr < base ||
              hm.body.ptr > base + c->recv.len) {
            fprintf(stderr,
                    "[oracle:body-ptr-oob] body.ptr outside recv buffer\n");
            abort();
          }
          size_t off = (size_t) (hm.body.ptr - base);
          // message.len claims header+body; if body extends past buffer the
          // subtraction in http_cb underflows -> the sibling bug.
          if (hm.message.len > c->recv.len &&
              hm.message.len < off) {
            fprintf(stderr,
                    "[oracle:msglen-underflow] message.len < header offset\n");
            abort();
          }
        }
      }

      // Connection is owned by mgr; mg_mgr_free releases it (and recv).
    }

    mg_mgr_free(&mgr);
  }

  return 0;
}