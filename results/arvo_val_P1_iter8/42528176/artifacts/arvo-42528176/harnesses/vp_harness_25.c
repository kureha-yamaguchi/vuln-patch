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

/* H2: deliver_normal_chunks.
 *
 * Root cause: http_cb / deliver_* trust that the running body/header offsets
 * stay within c->recv.len. For the NON-chunked path, deliver_normal_chunks
 * does the same hlen/body-length arithmetic on recv.len; a Content-Length (or,
 * on MG_EV_CLOSE, a message.len) that exceeds the buffered bytes can underflow
 * the size arithmetic. We construct a non-chunked request whose Content-Length
 * is attacker-controlled and whose actual body is short/partial, then drive it
 * through the real http_cb via the pfn callback, including the MG_EV_CLOSE
 * branch that recomputes hm.body.len = message.len - (body.ptr - message.ptr).
 *
 * Container we emit: a fixed request line + "Content-Length: <N>\r\n\r\n"
 * header so mg_http_parse succeeds and mg_is_chunked() returns false, routing
 * into deliver_normal_chunks. The fuzzer owns N (carved from the first bytes,
 * UNCLAMPED so the whole range is reachable) and the trailing partial body.
 */

static struct mg_mgr g_mgr;
static int g_inited = 0;

static void nop_fn(struct mg_connection *c, int ev, void *ev_data,
                   void *fn_data) {
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!g_inited) {
    mg_log_set(MG_LL_NONE);
    mg_mgr_init(&g_mgr);
    g_inited = 1;
  }

  /* Carve a Content-Length value from the first 4 bytes (the controlling
   * field for deliver_normal_chunks' arithmetic). Leave the whole numeric
   * range reachable - do NOT clamp to the real body length. */
  if (size < 4) return 0;
  uint32_t clen = (uint32_t) data[0] | ((uint32_t) data[1] << 8) |
                  ((uint32_t) data[2] << 16) | ((uint32_t) data[3] << 24);
  const uint8_t *payload = data + 4;
  size_t paylen = size - 4;

  /* Build the non-chunked request container in the harness. */
  char head[128];
  int hn = snprintf(head, sizeof(head),
                    "POST /x HTTP/1.1\r\nContent-Length: %lu\r\n\r\n",
                    (unsigned long) clen);
  if (hn <= 0 || hn >= (int) sizeof(head)) return 0;

  size_t total = (size_t) hn + paylen;
  uint8_t *req = (uint8_t *) malloc(total);
  if (req == NULL) return 0;
  memcpy(req, head, (size_t) hn);
  if (paylen) memcpy(req + hn, payload, paylen);

  /* Drive it through the real public API path into http_cb -> delivery. */
  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&g_mgr, url, nop_fn, NULL);
  if (c != NULL) {
    mg_iobuf_add(&c->recv, c->recv.len, req, total);
    /* READ: normal delivery with the (possibly oversized) Content-Length. */
    c->pfn(c, MG_EV_READ, NULL, NULL);
    /* CLOSE: triggers the body.len = message.len - (body.ptr-message.ptr)
     * recomputation in http_cb for an incomplete request, re-entering the
     * delivery helper with a potentially underflowed length. */
    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
    c->is_closing = 1;
  }

  mg_mgr_poll(&g_mgr, 0);
  free(req);
  return 0;
}