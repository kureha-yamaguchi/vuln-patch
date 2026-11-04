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

/* Drive a buffer of raw bytes through http_cb exactly like the reference
 * harness does: stuff into c->recv, then invoke the protocol callback. */
static void drive_http(const uint8_t *buf, size_t len) {
  if (len == 0) return;
  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c != NULL) {
    mg_iobuf_add(&c->recv, 0, buf, len);
    c->pfn(c, MG_EV_READ, NULL, NULL);
    /* Also exercise the MG_EV_CLOSE branch of http_cb, which recomputes
     * hm.message.len/body.len from c->recv.len before delivery. */
    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /* ---- ANCHOR ----
   * Feed the raw fuzz bytes to http_cb exactly as the reference harness does.
   * This preserves the PoC's byte-to-API mapping so the seeded PoC still
   * reaches deliver_chunked_chunks via mg_is_chunked(). */
  drive_http(data, size);

  /* ---- EXPLORE: H2 deliver_normal_chunks ----
   * Build a NON-chunked request in the harness so http_cb takes the else
   * branch. The fuzzer owns:
   *   - the Content-Length value N (carved from the first bytes), given the
   *     full integer range so it can exceed / mismatch the buffered body;
   *   - the request-line / body payload bytes.
   * We do NOT clamp N to a sane value: the whole point is to make
   * c->recv.len - hlen and hm.message.len inconsistent at this site. */
  {
    /* Carve a 32-bit Content-Length from the first 4 bytes (little endian). */
    unsigned long clen = 0;
    size_t off = 0;
    if (size >= 4) {
      clen = (unsigned long) data[0] | ((unsigned long) data[1] << 8) |
             ((unsigned long) data[2] << 16) | ((unsigned long) data[3] << 24);
      off = 4;
    } else {
      clen = (unsigned long) data[0];
      off = 1;
    }

    const uint8_t *body = data + off;
    size_t bodylen = size - off;

    /* Assemble: request line + headers + blank line + body. */
    const char *reqline = "GET / HTTP/1.1\r\n";
    char hdr[64];
    int hn = snprintf(hdr, sizeof(hdr), "Content-Length: %lu\r\n\r\n", clen);
    if (hn < 0) hn = 0;
    if ((size_t) hn >= sizeof(hdr)) hn = (int) sizeof(hdr) - 1;

    size_t rl = strlen(reqline);
    size_t total = rl + (size_t) hn + bodylen;
    uint8_t *msg = (uint8_t *) malloc(total ? total : 1);
    if (msg != NULL) {
      memcpy(msg, reqline, rl);
      memcpy(msg + rl, hdr, (size_t) hn);
      if (bodylen) memcpy(msg + rl + hn, body, bodylen);
      drive_http(msg, total);
      free(msg);
    }
  }

  /* ---- EXPLORE variant: fuzzer-controlled method/uri on the request line ----
   * Let the parse-boundary (hlen) vary while keeping a Content-Length that
   * mismatches the body, so deliver_normal_chunks / the message.len path sees
   * inconsistent lengths relative to c->recv.len. */
  if (size >= 8) {
    /* Method token derived from a couple of fuzz bytes (kept printable-ish). */
    char method[8];
    size_t ml = 0;
    for (size_t i = 0; i < 4 && i < size; i++) {
      uint8_t b = data[i];
      if (b >= 'A' && b <= 'Z') method[ml++] = (char) b;
    }
    if (ml == 0) { method[0] = 'G'; method[1] = 'E'; method[2] = 'T'; ml = 3; }
    method[ml] = '\0';

    unsigned long clen = (unsigned long) data[4] |
                         ((unsigned long) data[5] << 8) |
                         ((unsigned long) data[6] << 16) |
                         ((unsigned long) data[7] << 24);

    const uint8_t *body = data + 8;
    size_t bodylen = size - 8;

    char head[128];
    int hn = snprintf(head, sizeof(head),
                      "%s / HTTP/1.1\r\nContent-Length: %lu\r\n\r\n",
                      method, clen);
    if (hn < 0) hn = 0;
    if ((size_t) hn >= sizeof(head)) hn = (int) sizeof(head) - 1;

    size_t total = (size_t) hn + bodylen;
    uint8_t *msg = (uint8_t *) malloc(total ? total : 1);
    if (msg != NULL) {
      memcpy(msg, head, (size_t) hn);
      if (bodylen) memcpy(msg + hn, body, bodylen);
      drive_http(msg, total);
      free(msg);
    }
  }

  return 0;
}