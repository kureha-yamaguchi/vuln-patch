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

/* User handler: exercise the MG_EV_HTTP_CHUNK / MG_EV_HTTP_MSG events that
 * deliver_chunked_chunks delivers via mg_call(). We do NOT serve files here;
 * we only read the chunk/message boundaries so the compiler keeps the calls. */
static void h6_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Touch chunk fields to make the event path real work. */
    volatile size_t n = hm->chunk.len;
    (void) n;
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    volatile size_t n = hm->body.len + hm->message.len;
    (void) n;
  }
  (void) c;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  /* Carve a "pre-processed" offset from the first byte. deliver_chunked_chunks
   * reads processed = ((size_t) c->pfn_data) & ~MG_DMARK and uses it to seed
   * len -= processed, buf += processed. By stuffing an attacker-scaled value
   * here we can push processed/ofs past recv.len so the size arithmetic that
   * feeds mg_iobuf_del -> mg_iobuf_resize underflows. Give the fuzzer the whole
   * range: do not clamp. */
  size_t seed_processed = (size_t) data[0];
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  /* Build a minimal manager WITHOUT bringing up the TCP/IP stack or opening
   * any socket/listener. We only need a connection object with a recv iobuf
   * and a protocol handler. This avoids mg_http_connect/mg_connect_resolved. */
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_connection *c = (struct mg_connection *) calloc(1, sizeof(*c));
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }
  c->mgr = &mgr;
  c->is_accepted = 1;
  c->is_resp = 0;

  /* Container: ensure the parsed request carries a Transfer-Encoding: chunked
   * header so mg_is_chunked() routes into deliver_chunked_chunks(). We emit the
   * fixed scaffold here and splice fuzz bytes into the body, so the fuzzer
   * starts inside the chunked dialect. The PoC itself is already a valid
   * chunked request, so passing it unchanged as the body also works. */
  static const char hdr[] =
      "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
  size_t hdrlen = sizeof(hdr) - 1;

  /* First, buffer the fixed header + fuzz payload exactly as the reference
   * harness buffers raw bytes: mg_iobuf_add into c->recv. mg_iobuf_add calls
   * mg_iobuf_resize -- our first route into the named allocation site. */
  mg_iobuf_add(&c->recv, c->recv.len, hdr, hdrlen);
  mg_iobuf_add(&c->recv, c->recv.len, payload, plen);

  /* Seed the running processed mark so deliver_chunked_chunks' arithmetic
   * starts offset. This is the H6 lever: a large processed makes hlen+processed
   * and the del length cross recv.len and reach mg_iobuf_resize with a bad
   * size. Preserve the MG_DMARK bit so the "last" path can also fire. */
  c->pfn_data = (void *) (seed_processed & ~MG_DMARK);

  /* Drive the request through the HTTP protocol handler directly. http_cb is
   * the normal pfn for an HTTP connection; invoking it on MG_EV_READ walks the
   * parse -> mg_is_chunked -> deliver_chunked_chunks -> mg_iobuf_del ->
   * mg_iobuf_resize chain without any socket activity. */
  c->pfn = http_cb;
  c->pfn_data = c->pfn_data;  /* keep seeded value */
  c->fn = h6_fn;

  http_cb(c, MG_EV_READ, NULL, NULL);

  /* Second pass: a close event drives the alternate body-length arithmetic in
   * http_cb (hm.body.len = message.len - (body.ptr - message.ptr)) and then
   * again into deliver_chunked_chunks, re-entering mg_iobuf_resize along a
   * different path for the same buffered bytes. Guard against the connection
   * being marked done. */
  if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_closing) {
    http_cb(c, MG_EV_CLOSE, NULL, NULL);
  }

  /* We own c and its recv buffer (nothing else holds them); free cleanly. */
  mg_iobuf_free(&c->recv);
  free(c);
  mg_mgr_free(&mgr);
  return 0;
}