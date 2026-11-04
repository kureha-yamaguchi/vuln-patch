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

static void close_fn(struct mg_connection *c, int ev, void *ev_data,
                     void *fn_data) {
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /* --------------------------------------------------------------------
   * ORACLE / METAMORPHIC CHECK on the http_cb MG_EV_CLOSE arithmetic.
   *
   * http_cb, on MG_EV_CLOSE, computes:
   *     hm.message.len = recv.len;
   *     hm.body.len    = hm.message.len - (hm.body.ptr - hm.message.ptr);
   *
   * This assumes body.ptr lies within [message.ptr, message.ptr+message.len].
   * A correct parse must keep body.ptr >= message.ptr and the header length
   * (hlen) must not exceed message.len.  We verify these invariants directly
   * from mg_http_parse before driving the close path, so that even on a
   * FIXED build (where the ASan crash is gone) a violated invariant is
   * surfaced.
   * ------------------------------------------------------------------ */
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse((const char *) data, size, &hm);
    if (hlen > 0) {
      /* Simulate the MG_EV_CLOSE recomputation that http_cb performs. */
      size_t msglen = size;  /* recv.len at close time */
      if (hm.body.ptr != NULL && hm.message.ptr != NULL) {
        /* body.ptr must not precede message.ptr */
        if (hm.body.ptr < hm.message.ptr) {
          fprintf(stderr,
                  "[oracle:body_before_message] body.ptr < message.ptr\n");
          abort();
        }
        size_t boff = (size_t) (hm.body.ptr - hm.message.ptr);
        /* header offset must fit within the buffer that close() reports */
        if (boff > msglen) {
          fprintf(stderr,
                  "[oracle:body_offset_overflow] body offset %zu > recv.len "
                  "%zu => negative body.len\n",
                  boff, msglen);
          abort();
        }
      }
      if ((size_t) hlen > size) {
        fprintf(stderr,
                "[oracle:hlen_overflow] hlen %d > size %zu\n", hlen, size);
        abort();
      }
    }
  }

  /* --------------------------------------------------------------------
   * NEW ROUTE: drive the buffered (possibly incomplete) request through the
   * MG_EV_CLOSE branch of http_cb, instead of the MG_EV_READ branch the
   * existing harnesses use.  This exercises the close-time body.len
   * recomputation and the subsequent deliver_normal_chunks / mg_iobuf_del
   * arithmetic on a truncated request.
   *
   * We feed the raw fuzz bytes verbatim (same bytes-to-API mapping as the
   * reference harness: mg_iobuf_add of (data,size)), so the recorded PoC
   * remains a valid seed.
   * ------------------------------------------------------------------ */
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, close_fn, NULL);
    if (c != NULL) {
      /* Buffer the partial / full request. */
      mg_iobuf_add(&c->recv, 0, data, size);

      /* Make sure the HTTP protocol handler is attached and that we are
       * treated as a request (not a response) so http_cb proceeds past the
       * is_resp guard into the body-length computation. */
      c->is_resp = 0;

      /* Drive the CLOSE event: http_cb recomputes message.len/body.len from
       * recv.len and then calls deliver_normal_chunks or
       * deliver_chunked_chunks on the buffered bytes. */
      if (c->pfn != NULL) {
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }
    }

    mg_mgr_free(&mgr);
  }

  return 0;
}