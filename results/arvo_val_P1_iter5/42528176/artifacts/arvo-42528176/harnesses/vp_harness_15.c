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

/*
 * H2 harness: drive deliver_normal_chunks (the else-branch of http_cb)
 * via the MG_EV_CLOSE path, so http_cb recomputes hm.message.len/body.len
 * from c->recv.len *before* delivery. This is a different route into the
 * region than the MG_EV_READ chunked path already walked:
 *   - non-chunked request (no Transfer-Encoding: chunked header)
 *   - a Content-Length header that lies about the body size
 *   - delivery driven by MG_EV_CLOSE instead of MG_EV_READ
 *
 * We keep the reference harness's byte-to-API mapping (raw data copied
 * into c->recv via mg_iobuf_add) so the recorded PoC remains a valid seed,
 * but we steer the request into the normal-chunks helper and the close path.
 *
 * Project functions used that no accepted harness calls:
 *   - deliver_normal_chunks (reached, not called)
 *   - mg_call / mg_str_n (reached via normal delivery)
 *   - the MG_EV_CLOSE branch of http_cb (distinct entry path)
 */

static void h2_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* touch the parsed fields so wrong lengths get exercised */
    mg_crc32(0, hm->body.ptr, hm->body.len);
    mg_crc32(0, hm->message.ptr, hm->message.len);
  }
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  }
  (void) c;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  if (!inited) {
    mg_log_set(MG_LL_NONE);
    inited = 1;
  }

  if (size == 0) return 0;

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";

  /*
   * Route A: build a non-chunked request container in the harness.
   * Fixed request line + headers that force the NON-chunked branch
   * (deliver_normal_chunks), with an attacker-controlled Content-Length
   * taken from the first fuzz bytes, and the remaining fuzz bytes as body.
   * Then deliver via MG_EV_CLOSE so http_cb recomputes message.len/body.len
   * from c->recv.len first.
   */
  {
    /* carve a Content-Length value from the first up-to-8 bytes as digits */
    char clbuf[32];
    size_t cllen = 0;
    size_t take = size < 8 ? size : 8;
    for (size_t i = 0; i < take && cllen < sizeof(clbuf) - 1; i++) {
      /* map arbitrary byte to a decimal digit so CL is always numeric and
         the fuzzer fully controls its magnitude via the low digits */
      clbuf[cllen++] = (char) ('0' + (data[i] % 10));
    }
    if (cllen == 0) clbuf[cllen++] = '0';
    clbuf[cllen] = '\0';

    const char *body = (const char *) data;
    size_t bodylen = size;

    /* assemble the request: fixed magic/header bytes + spliced fuzz fields */
    char hdr[256];
    int hn = mg_snprintf(hdr, sizeof(hdr),
                         "GET / HTTP/1.1\r\nContent-Length: %s\r\n\r\n", clbuf);
    if (hn < 0) hn = 0;
    if ((size_t) hn > sizeof(hdr)) hn = (int) sizeof(hdr);

    struct mg_connection *c = mg_http_connect(&mgr, url, h2_fn, NULL);
    if (c != NULL) {
      /* push fixed container header, then raw fuzz bytes as the body;
         Content-Length (carved) can be far larger/smaller than bodylen */
      mg_iobuf_add(&c->recv, c->recv.len, hdr, (size_t) hn);
      mg_iobuf_add(&c->recv, c->recv.len, body, bodylen);
      /* deliver via CLOSE: http_cb sets hm.message.len = c->recv.len and
         hm.body.len = message.len - (body.ptr - message.ptr), then
         deliver_normal_chunks does the subtractions on untrusted lengths */
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  /*
   * Route B: same non-chunked container but delivered via MG_EV_READ, so
   * deliver_normal_chunks runs with the parsed (not recomputed) message.len.
   * Separate connection to keep states clean. This feeds the raw PoC bytes
   * to the same recv-iobuf mapping the reference harness uses, keeping the
   * seed valid while taking the normal-chunks route rather than chunked.
   */
  {
    struct mg_connection *c2 = mg_http_connect(&mgr, url, h2_fn, NULL);
    if (c2 != NULL) {
      /* Feed the raw fuzz bytes exactly as the reference harness does:
         mg_iobuf_add(&c->recv, 0, data, size) then drive MG_EV_READ.
         Mutations that drop "chunked" or add Content-Length land in
         deliver_normal_chunks. */
      mg_iobuf_add(&c2->recv, 0, data, size);
      c2->pfn(c2, MG_EV_READ, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}