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

// H6: mg_iobuf_resize — drive the chunked delivery path with a large declared
// chunk-size that forces buffer growth, and feed the request FRAGMENTED across
// several MG_EV_READ deliveries so the accumulated `processed` mark in
// c->pfn_data wraps the length arithmetic. This is a different route than the
// single-shot MG_EV_READ of the reference harness: it drives mg_iobuf_del /
// mg_iobuf_resize re-entry that no accepted harness exercises.

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size < 3) return 0;

  // Carve a chunk-size-hex field and a fragmentation count from the head bytes.
  // Byte 0: number of fragments (1..8). Byte 1: hex digit count for chunk size
  // (clamped 1..16). Remainder = attacker-controlled payload spliced after the
  // declared chunk size. The fuzzer owns the full range of these fields.
  size_t nfrag = (size_t) (data[0] & 0x07) + 1;
  size_t hexlen = (size_t) (data[1] & 0x0f) + 1;  // 1..16 hex digits
  const uint8_t *payload = data + 2;
  size_t paylen = size - 2;

  // Build the chunked request container in-harness. Fixed headers select the
  // chunked branch (mg_is_chunked); the chunk-size HEXNUM comes straight from
  // the fuzz bytes (NOT clamped to a safe value), followed by partial data so
  // delivery buffers and may request a huge resize.
  static const char hdr[] =
      "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
  size_t hdrlen = sizeof(hdr) - 1;

  // Compose the chunk size field from payload bytes mapped into hex alphabet,
  // so the fuzzer can easily reach large / malformed HEXNUM values.
  char hexbuf[17];
  for (size_t i = 0; i < hexlen; i++) {
    uint8_t b = (i < paylen) ? payload[i] : (uint8_t) 'f';
    static const char hx[] = "0123456789abcdef";
    hexbuf[i] = hx[b & 0x0f];
  }
  hexbuf[hexlen] = '\0';

  // Remaining payload becomes the (deliberately short / partial) chunk body.
  const uint8_t *body = (paylen > hexlen) ? payload + hexlen : payload;
  size_t bodylen = (paylen > hexlen) ? paylen - hexlen : 0;

  // Assemble the full message: headers + "HEXNUM\r\n" + partial body.
  size_t total = hdrlen + hexlen + 2 + bodylen;
  uint8_t *msg = (uint8_t *) malloc(total + 1);
  if (msg == NULL) return 0;
  size_t off = 0;
  memcpy(msg + off, hdr, hdrlen);
  off += hdrlen;
  memcpy(msg + off, hexbuf, hexlen);
  off += hexlen;
  msg[off++] = '\r';
  msg[off++] = '\n';
  if (bodylen) {
    memcpy(msg + off, body, bodylen);
    off += bodylen;
  }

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
    // Deliver the assembled request FRAGMENTED: split `total` bytes into
    // `nfrag` pieces, each pushed via mg_iobuf_add then a separate MG_EV_READ.
    // This forces http_cb -> deliver_chunked_chunks re-entry with an
    // accumulating c->pfn_data mark and repeated buffer growth / mg_iobuf_del.
    size_t chunk = (total + nfrag - 1) / nfrag;
    if (chunk == 0) chunk = total;
    size_t pos = 0;
    while (pos < total) {
      size_t take = total - pos;
      if (take > chunk) take = chunk;

      // Metamorphic oracle on mg_iobuf_resize growth: the recv buffer's
      // allocated size must always be >= its logical length. A correct
      // resize/add never leaves len > size (an underflowed size request would).
      size_t before_len = c->recv.len;

      mg_iobuf_add(&c->recv, c->recv.len, msg + pos, take);

      if (c->recv.len < before_len || c->recv.len > c->recv.size) {
        fprintf(stderr,
                "[oracle:iobuf_invariant] recv.len=%zu recv.size=%zu "
                "before=%zu add=%zu\n",
                c->recv.len, c->recv.size, before_len, take);
        abort();
      }

      if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);
      pos += take;

      // The connection may have been closed/errored by mg_error on a bad
      // parse; stop driving it in that case.
      if (c->is_closing) break;
    }

    // Final poke via MG_EV_CLOSE path: exercises the close-time body.len
    // computation that also feeds the deliver_* helpers.
    if (!c->is_closing && c->pfn != NULL) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  free(msg);
  return 0;
}