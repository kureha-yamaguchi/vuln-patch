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

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  // Carve: first byte = hex-token length (bounded), second byte = flags.
  size_t hexlen = (size_t) (data[0] & 0x0f);     // 0..15 hex chars
  uint8_t flags = data[1];
  const uint8_t *rest = data + 2;
  size_t restn = size - 2;

  // Build a chunked HTTP request container in-harness:
  //   "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
  //   <HEX-SIZE-TOKEN>\r\n<BODY...>
  // The HEX-SIZE-TOKEN is carved from the fuzz bytes so getchunk sees
  // an attacker-controlled (possibly oversized/overflowing) length, while
  // the actual BODY is whatever the fuzzer supplies -- typically shorter
  // than the declared chunk size, which is the H3 variant.

  static const char hdr[] =
      "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
  size_t hdrlen = sizeof(hdr) - 1;

  // The hex token itself is carved from the start of 'rest'.
  if (hexlen > restn) hexlen = restn;
  const uint8_t *hextok = rest;
  const uint8_t *body = rest + hexlen;
  size_t bodyn = restn - hexlen;

  // Total request = header + hextok + "\r\n" + body
  size_t total = hdrlen + hexlen + 2 + bodyn;
  char *req = (char *) malloc(total + 1);
  if (req == NULL) return 0;

  size_t off = 0;
  memcpy(req + off, hdr, hdrlen);
  off += hdrlen;
  memcpy(req + off, hextok, hexlen);
  off += hexlen;
  req[off++] = '\r';
  req[off++] = '\n';
  memcpy(req + off, body, bodyn);
  off += bodyn;
  req[off] = '\0';

  // --- Proper TCP/IP + mgr init so mg_http_connect does not NULL-deref ---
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
    // Optionally pre-seed a running 'processed' mark so the chunked path
    // starts mid-stream on some inputs (flags bit0). This drives the
    // pfn_data / processed arithmetic that getchunk feeds into.
    if (flags & 0x01) {
      size_t preproc = (size_t) (flags >> 1);  // small nonzero mark
      c->pfn_data = (void *) (preproc & ~MG_DMARK);
    }

    // Push the crafted chunked request into the receive buffer and drive
    // the HTTP state machine: this reaches mg_is_chunked ->
    // deliver_chunked_chunks -> getchunk with our carved hex size token.
    mg_iobuf_add(&c->recv, c->recv.len, req, off);
    c->pfn(c, MG_EV_READ, NULL, NULL);

    // Second entry point into the region along a different event path:
    // MG_EV_CLOSE forces http_cb to recompute hm.message.len/body.len
    // and re-enter the chunked delivery on whatever is still buffered.
    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  free(req);

  return 0;
}