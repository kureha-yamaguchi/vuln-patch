#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 1

#include "mongoose.c"

#include "driver_mock.c"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#else
int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#endif

static void sink_fn(struct mg_connection *c, int ev, void *ev_data,
                    void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Touch the chunk fields so a bad length is observed early. */
    if (hm->chunk.ptr != NULL) mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Sibling API not exercised by accepted harnesses: header lookup on the
     * fully-parsed message, plus a correctness oracle. */
    struct mg_str *te = mg_http_get_header(hm, "Transfer-Encoding");
    if (te != NULL) {
      /* Oracle: if the message was classified as chunked, body.len must never
       * exceed message.len; any correct implementation keeps body inside the
       * message window. A size_t underflow in deliver_chunked_chunks would
       * make body.len huge. */
      if (hm->body.len > hm->message.len) {
        fprintf(stderr,
                "[oracle:chunked-body-overrun] body.len=%lu > message.len=%lu\n",
                (unsigned long) hm->body.len,
                (unsigned long) hm->message.len);
        abort();
      }
    }
  }
  (void) fn_data;
}

/* Build a chunked HTTP request container with a large declared chunk size,
 * splicing fuzz bytes into the hex-size field and the partial body so the
 * fuzzer starts inside the chunked dialect and can drive buffer growth. */
static size_t build_chunked(const uint8_t *data, size_t size, char **out) {
  /* Carve a hex size field from the first bytes. We want the fuzzer to be
   * able to produce both huge and malformed sizes, so we do NOT clamp it. */
  char hexfield[32];
  size_t hn = 0;
  for (size_t i = 0; i < size && hn < sizeof(hexfield) - 1; i++) {
    uint8_t b = data[i];
    /* Stop the hex field at a newline so the remainder becomes body. */
    if (b == '\n' || b == '\r') break;
    hexfield[hn++] = (char) b;
  }
  if (hn == 0) {
    hexfield[hn++] = 'f';
    hexfield[hn++] = 'f';
    hexfield[hn++] = 'f';
    hexfield[hn++] = 'f';
  }
  hexfield[hn] = '\0';

  /* The payload (body bytes) is whatever fuzz bytes follow the first few. */
  size_t body_off = (size >= 8) ? 8 : size;
  const uint8_t *body = data + body_off;
  size_t blen = size - body_off;

  const char *head =
      "POST / HTTP/1.1\r\nTransfEr-Encoding: chuNked\r\n\r\n";
  size_t headlen = strlen(head);

  size_t cap = headlen + hn + 2 + blen + 16;
  char *buf = (char *) malloc(cap);
  if (buf == NULL) return 0;

  size_t off = 0;
  memcpy(buf + off, head, headlen);
  off += headlen;
  memcpy(buf + off, hexfield, hn);
  off += hn;
  buf[off++] = '\r';
  buf[off++] = '\n';
  if (blen > 0) {
    memcpy(buf + off, body, blen);
    off += blen;
  }

  *out = buf;
  return off;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, sink_fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  /* NEW ROUTE: fragmented, re-entrant delivery that exercises
   * mg_iobuf_add -> mg_iobuf_resize growth across multiple MG_EV_READ calls,
   * and a final MG_EV_CLOSE that drives http_cb's distinct body.len
   * computation (hm.message.len - (body.ptr - message.ptr)). */
  char *req = NULL;
  size_t reqlen = build_chunked(data, size, &req);

  if (reqlen > 0 && req != NULL) {
    /* First fragment: deliver the headers plus the chunk-size line but NOT the
     * full chunk body, so the chunked state machine must buffer and grow. */
    size_t frag = reqlen / 2;
    if (frag == 0) frag = reqlen;

    mg_iobuf_add(&c->recv, c->recv.len, req, frag);
    c->pfn(c, MG_EV_READ, NULL, NULL);

    /* Second fragment: remaining bytes delivered on a subsequent read, forcing
     * accumulation of c->pfn_data (the "processed" mark) across reads. */
    if (c->recv.buf != NULL && frag < reqlen) {
      mg_iobuf_add(&c->recv, c->recv.len, req + frag, reqlen - frag);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    /* Finally deliver a close event: this takes http_cb's MG_EV_CLOSE branch,
     * recomputing body.len from message bounds before the deliver_* helpers
     * run again on whatever is still buffered. */
    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }

    free(req);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}