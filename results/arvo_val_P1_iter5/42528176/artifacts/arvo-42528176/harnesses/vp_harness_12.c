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
 * H2: deliver_normal_chunks.
 *
 * Route: public mg_http_connect() + the connection's recv iobuf + its
 * protocol callback (c->pfn == http_cb), exactly like the reference harness,
 * BUT we build a NON-chunked HTTP request in the harness so that http_cb
 * takes the `else` branch into deliver_normal_chunks() instead of the
 * chunked path the recorded PoC exercises.
 *
 * The controlling field is Content-Length. deliver_normal_chunks /
 * http_cb trust that message.len (derived from Content-Length) is
 * consistent with the buffered bytes (c->recv.len - hlen). We let the
 * fuzzer own the Content-Length value and the body bytes so it can drive
 * a Content-Length far larger (or smaller/inconsistent) than the actual
 * buffered body, violating the same length-trust invariant named in the
 * root cause.
 *
 * We also deliver the same parsed state along the MG_EV_CLOSE path, which
 * recomputes hm.message.len/body.len from c->recv.len -- a second untrusted
 * route into the same helpers.
 */

/* Oracle: deliver_normal_chunks must never set message.len beyond what the
 * subsequent mg_iobuf_del can safely consume. We can't peek inside it, but
 * we CAN assert the shared primitive's precondition on the recv buffer
 * before/after driving the events, to catch an underflow that the sanitizer
 * might miss if the fix merely clamped a size. */

static void cb_h2(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  /* Need at least: 4 control bytes + some payload room. */
  if (size < 8) return 0;

  /* Carve a 32-bit Content-Length value from the first 4 bytes. Give the
   * fuzzer the whole range -- do NOT clamp to the body length. */
  uint32_t clen = (uint32_t) data[0] | ((uint32_t) data[1] << 8) |
                  ((uint32_t) data[2] << 16) | ((uint32_t) data[3] << 24);

  const uint8_t *body = data + 4;
  size_t body_len = size - 4;

  /* Build a well-formed, NON-chunked HTTP request in-harness so the library
   * starts inside the right dialect. Request line + Content-Length header +
   * CRLF CRLF + the fuzzed body. mg_is_chunked() will be false, so http_cb
   * routes into deliver_normal_chunks(). */
  char head[128];
  int hn = mg_snprintf(head, sizeof(head),
                       "POST / HTTP/1.1\r\nContent-Length: %lu\r\n\r\n",
                       (unsigned long) clen);
  if (hn <= 0 || (size_t) hn >= sizeof(head)) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, cb_h2, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  /* Stage the request header, then splice the fuzzed body in. The body
   * may be shorter (or longer) than the declared Content-Length: that
   * mismatch is exactly what we want deliver_normal_chunks to see. */
  mg_iobuf_add(&c->recv, c->recv.len, head, (size_t) hn);
  mg_iobuf_add(&c->recv, c->recv.len, body, body_len);

  /* Oracle precondition snapshot: the recv buffer length before delivery. */
  size_t recv_before = c->recv.len;

  /* Drive the HTTP protocol callback the same way the reference harness
   * does -- but now with a non-chunked message, taking the else branch. */
  if (c->pfn != NULL) {
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  /* Oracle: http_cb only deletes message.len bytes after confirming
   * recv.len >= message.len. If a buggy/clamped path advanced the buffer
   * past its allocated length, recv.len would now exceed recv.size -- an
   * impossible state for any correct implementation. */
  if (c->recv.buf != NULL && c->recv.len > c->recv.size) {
    fprintf(stderr,
            "[oracle:h2-normal-recvlen] recv.len=%lu exceeds recv.size=%lu "
            "(before=%lu)\n",
            (unsigned long) c->recv.len, (unsigned long) c->recv.size,
            (unsigned long) recv_before);
    abort();
  }

  /* Second route into the same helpers: the MG_EV_CLOSE path recomputes
   * hm.message.len / hm.body.len from c->recv.len before delivery. Drive
   * it on the (possibly partially-consumed) buffer so the fuzzer can reach
   * deliver_normal_chunks with the close-time length recomputation. */
  if (c->pfn != NULL && c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);

    if (c->recv.buf != NULL && c->recv.len > c->recv.size) {
      fprintf(stderr,
              "[oracle:h2-close-recvlen] recv.len=%lu exceeds recv.size=%lu\n",
              (unsigned long) c->recv.len, (unsigned long) c->recv.size);
      abort();
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}