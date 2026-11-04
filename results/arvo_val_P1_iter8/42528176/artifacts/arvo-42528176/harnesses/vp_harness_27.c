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

static void h2_evh(struct mg_connection *c, int ev, void *ev_data,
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

  if (size < 1) return 0;

  // Carve the Content-Length value from the first bytes, give the fuzzer
  // the whole range (do NOT clamp to the actual body size).
  // First 4 bytes -> declared Content-Length; remainder -> partial body.
  size_t clen = 0;
  size_t header_bytes = 0;
  if (size >= 4) {
    clen = ((size_t) data[0] << 24) | ((size_t) data[1] << 16) |
           ((size_t) data[2] << 8) | ((size_t) data[3]);
    header_bytes = 4;
  } else {
    clen = data[0];
    header_bytes = size;  // all consumed as length seed
  }

  const uint8_t *body = data + header_bytes;
  size_t body_len = size - header_bytes;

  // Build a non-chunked HTTP request container in the harness:
  // request line + Content-Length header (no Transfer-Encoding), then
  // a partial body. http_cb routes this to deliver_normal_chunks.
  char lenbuf[32];
  int ln = mg_snprintf(lenbuf, sizeof(lenbuf), "%lu", (unsigned long) clen);
  if (ln < 0) ln = 0;
  if ((size_t) ln >= sizeof(lenbuf)) ln = (int) sizeof(lenbuf) - 1;

  const char *reqhead = "POST / HTTP/1.1\r\nContent-Length: ";
  const char *reqtail = "\r\n\r\n";
  size_t headlen = strlen(reqhead);
  size_t taillen = strlen(reqtail);

  size_t total = headlen + (size_t) ln + taillen + body_len;
  char *req = (char *) malloc(total + 1);
  if (req == NULL) return 0;

  size_t off = 0;
  memcpy(req + off, reqhead, headlen);
  off += headlen;
  memcpy(req + off, lenbuf, (size_t) ln);
  off += (size_t) ln;
  memcpy(req + off, reqtail, taillen);
  off += taillen;
  if (body_len > 0) {
    memcpy(req + off, body, body_len);
    off += body_len;
  }
  req[off] = '\0';

  // Minimal manager + bare connection, wired directly to http_cb via pfn.
  // We avoid mg_http_connect / the TCP-IP stack (which SEGVs with the mock
  // driver when no interface is configured) and instead allocate a bare
  // connection and feed the parsed state straight into http_cb.
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_connection *c = mg_alloc_conn(&mgr);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    free(req);
    return 0;
  }
  c->mgr = &mgr;
  c->fn = h2_evh;
  c->is_client = 0;
  c->is_accepted = 0;  // avoid is_resp latch so loop keeps delivering
  c->pfn = NULL;
  c->pfn_data = NULL;

  // Fill the receive buffer with our crafted request (library owns copy).
  mg_iobuf_add(&c->recv, c->recv.len, req, off);

  // Drive the HTTP state machine: this calls mg_http_parse then routes to
  // deliver_normal_chunks because there is no Transfer-Encoding header.
  // Content-Length (clen) is attacker-controlled and may exceed the actual
  // buffered body, exercising the hlen/body-length arithmetic (H2).
  http_cb(c, MG_EV_READ, NULL, NULL);

  // Also exercise the MG_EV_CLOSE branch (H4-adjacent), which recomputes
  // hm.body.len from message.len; feed the same parsed state through it.
  if (c->recv.buf != NULL && c->recv.len > 0) {
    http_cb(c, MG_EV_CLOSE, NULL, NULL);
  }

  // Teardown: mgr_free closes/frees the connection and its iobuf.
  mg_mgr_free(&mgr);
  free(req);
  return 0;
}