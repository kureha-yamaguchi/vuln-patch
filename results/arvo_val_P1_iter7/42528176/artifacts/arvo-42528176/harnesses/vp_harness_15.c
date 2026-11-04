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

static void h2_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  // Minimal handler: on full message, just touch the body to force
  // the library to have computed consistent lengths.
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_crc32(0, hm->body.ptr, hm->body.len);
    mg_crc32(0, hm->message.ptr, hm->message.len);
  }
  (void) c;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  // Need at least a couple of control bytes.
  if (size < 2) return 0;

  // Carve controlling fields from the fuzz input:
  //  byte[0]      : selects delivery mode (READ vs CLOSE vs split)
  //  byte[1]      : number of ASCII decimal digits to take for Content-Length
  //  then the next 'cl_digits' bytes seed the Content-Length value
  //  the remainder is spliced in as the (short / truncated) body.
  uint8_t mode = data[0];
  size_t cl_digits = (size_t) (data[1] % 20u);  // 0..19 digits
  const uint8_t *p = data + 2;
  size_t rem = size - 2;

  if (cl_digits > rem) cl_digits = rem;

  // Build the Content-Length numeric string straight from fuzz bytes,
  // forcing each selected byte into an ASCII digit so it parses but the
  // VALUE is attacker-controlled across the whole 0..huge range.
  char clbuf[32];
  size_t cln = 0;
  if (cl_digits == 0) {
    // Let the fuzzer still reach a value via an explicit large default seed,
    // but keep the field attacker-influenced by mixing in one byte.
    unsigned v = (p < data + size) ? *p : 0;
    cln = (size_t) snprintf(clbuf, sizeof(clbuf), "%u", 100000u + v);
  } else {
    for (size_t i = 0; i < cl_digits && cln < sizeof(clbuf) - 1; i++) {
      clbuf[cln++] = (char) ('0' + (p[i] % 10u));
    }
    clbuf[cln] = '\0';
  }

  // Advance past the digits we consumed; the rest is the body payload.
  size_t consumed = (cl_digits <= rem) ? cl_digits : rem;
  const uint8_t *body = p + consumed;
  size_t bodylen = rem - consumed;

  // Build an HTTP/1.1 request container in-harness:
  //   "GET / HTTP/1.1\r\nContent-Length: <N>\r\n\r\n<body>"
  // NO Transfer-Encoding header => mg_is_chunked() is false =>
  // deliver_normal_chunks() is taken. Content-Length is attacker-controlled
  // and may hugely exceed the actual (short / truncated) body.
  const char *prefix = "GET / HTTP/1.1\r\nContent-Length: ";
  const char *sep = "\r\n\r\n";
  size_t plen = strlen(prefix);
  size_t slen = strlen(sep);

  size_t total = plen + cln + slen + bodylen;
  uint8_t *req = (uint8_t *) malloc(total ? total : 1);
  if (req == NULL) return 0;

  size_t off = 0;
  memcpy(req + off, prefix, plen);
  off += plen;
  memcpy(req + off, clbuf, cln);
  off += cln;
  memcpy(req + off, sep, slen);
  off += slen;
  if (bodylen) memcpy(req + off, body, bodylen);
  off += bodylen;

  // Set up the TCP/IP + HTTP connection stack, same init as reference.
  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, h2_fn, NULL);
  if (c != NULL) {
    // Feed the crafted request into the connection recv buffer.
    // Depending on 'mode', drive deliver_normal_chunks along:
    //   - a single full READ,
    //   - a split READ (partial then rest) so hlen vs recv.len can diverge,
    //   - a CLOSE path (http_cb MG_EV_CLOSE branch: body.len derived from
    //     message.len - (body.ptr - message.ptr), feeding deliver_*).
    switch (mode & 3) {
      case 0: {
        // Single full READ: Content-Length >> body => recv.len - hlen small,
        // normal-chunk arithmetic sees declared len exceeding buffered.
        mg_iobuf_add(&c->recv, c->recv.len, req, off);
        c->pfn(c, MG_EV_READ, NULL, NULL);
        break;
      }
      case 1: {
        // Split delivery: deliver headers only first (up to sep end),
        // then the body in a second READ. This stresses multi-read re-entry
        // of the normal-chunks path with a persisted parse state.
        size_t hdr_end = plen + cln + slen;
        if (hdr_end > off) hdr_end = off;
        mg_iobuf_add(&c->recv, c->recv.len, req, hdr_end);
        c->pfn(c, MG_EV_READ, NULL, NULL);
        if (c->recv.buf != NULL && off > hdr_end) {
          mg_iobuf_add(&c->recv, c->recv.len, req + hdr_end, off - hdr_end);
          c->pfn(c, MG_EV_READ, NULL, NULL);
        }
        break;
      }
      case 2: {
        // CLOSE path: deliver buffer, then signal close so http_cb's
        // MG_EV_CLOSE branch recomputes body.len / message.len before
        // dispatching into deliver_normal_chunks.
        mg_iobuf_add(&c->recv, c->recv.len, req, off);
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
        break;
      }
      default: {
        // READ then CLOSE: process partially, then force the close-branch
        // length recomputation on whatever remains buffered.
        mg_iobuf_add(&c->recv, c->recv.len, req, off);
        c->pfn(c, MG_EV_READ, NULL, NULL);
        if (c->recv.buf != NULL && c->recv.len > 0) {
          c->pfn(c, MG_EV_CLOSE, NULL, NULL);
        }
        break;
      }
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  free(req);

  return 0;
}