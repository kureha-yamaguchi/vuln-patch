#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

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
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* touch fields to surface any bad lengths downstream */
    mg_crc32(0, hm->body.ptr, hm->body.len);
    mg_crc32(0, hm->message.ptr, hm->message.len);
  } else if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size < 2) return 0;

  /* Carve a control byte: how many fragments to split the body into, and
     a flag selecting whether to splice an oversized hex chunk-size field. */
  uint8_t nfrag = (uint8_t) (1 + (data[0] & 0x07));   /* 1..8 fragments */
  uint8_t mode = data[1];
  const uint8_t *body = data + 2;
  size_t blen = size - 2;
  if (blen == 0) return 0;

  /* Build a chunked HTTP request container in the harness so the fuzzer
     starts inside the right dialect. We keep a fixed header that forces
     mg_is_chunked() true, then splice the fuzz payload as the chunk body.
     The key H6 lever: an attacker-scaled chunk-size hex field fed into
     getchunk -> deliver_chunked_chunks arithmetic -> mg_iobuf_resize. */
  static const char hdr[] =
      "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
  size_t hdrlen = sizeof(hdr) - 1;

  /* Carve an explicit hex chunk-size string from fuzz bytes. Give the
     fuzzer the full range: large/bogus hex sizes are exactly what drives
     the resize/arithmetic underflow. */
  char hexfield[32];
  size_t hn = 0;
  {
    /* Use the low nibble of mode to pick a width 1..16 hex digits */
    size_t width = 1 + (mode & 0x0f);
    for (size_t i = 0; i < width && i < sizeof(hexfield) - 1; i++) {
      /* draw hex digits from the body bytes if present, else 'f' */
      uint8_t src = (i < blen) ? body[i] : 0xff;
      static const char hx[] = "0123456789abcdef";
      hexfield[hn++] = hx[src & 0x0f];
    }
    hexfield[hn] = 0;
  }

  /* Assemble: header + hexsize + CRLF + payload. We deliberately may NOT
     append a matching amount of data / trailing CRLF so that dl/pl from
     getchunk can exceed the remaining buffer. */
  size_t total = hdrlen + hn + 2 + blen;
  char *msg = (char *) malloc(total + 1);
  if (msg == NULL) return 0;
  size_t off = 0;
  memcpy(msg + off, hdr, hdrlen); off += hdrlen;
  memcpy(msg + off, hexfield, hn); off += hn;
  msg[off++] = '\r'; msg[off++] = '\n';
  memcpy(msg + off, body, blen); off += blen;
  msg[off] = 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c == NULL) {
    free(msg);
    mg_mgr_free(&mgr);
    return 0;
  }

  /* NEW ROUTE: deliver the message in multiple fragments, each triggering
     an MG_EV_READ. This exercises the re-entrant processed-mark path in
     deliver_chunked_chunks (c->pfn_data carried across reads) and drives
     mg_iobuf_add -> mg_iobuf_resize repeatedly with growing buffered len,
     rather than one shot. Each add can force a resize sized from the
     running arithmetic. */
  size_t per = total / nfrag;
  if (per == 0) per = total;
  size_t pos = 0;
  while (pos < total && c->recv.buf != NULL) {
    size_t chunk = per;
    if (pos + chunk > total) chunk = total - pos;
    /* buffer this fragment into the connection recv iobuf */
    mg_iobuf_add(&c->recv, c->recv.len, msg + pos, chunk);
    pos += chunk;
    /* drive the parser/chunk delivery on the partially-buffered data */
    if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);
    if (c->is_closing) break;
  }

  /* Finally, if anything is still buffered and the connection is live,
     drive a CLOSE event: this hits the http_cb MG_EV_CLOSE branch which
     recomputes body.len via subtraction and then runs the same delivery
     helpers -- another arithmetic/length path into mg_iobuf_resize. */
  if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_closing &&
      c->pfn != NULL) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  free(msg);
  mg_mgr_free(&mgr);
  return 0;
}