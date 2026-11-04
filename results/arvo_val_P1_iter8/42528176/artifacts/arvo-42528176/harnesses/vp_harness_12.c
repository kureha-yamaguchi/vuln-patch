#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 0

#include "mongoose.c"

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

static void h_fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  // Minimal handler: do not generate responses, just observe chunks/msgs.
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

// Oracle on mg_iobuf_resize: after a successful resize to >= size,
// io->size must be >= the requested size, and buf must be non-NULL
// when size>0. This is true of any correct allocator helper.
static void check_iobuf_resize_oracle(void) {
  struct mg_iobuf io;
  memset(&io, 0, sizeof(io));
  mg_iobuf_init(&io, 0, 16);
  size_t want = 100;
  int ok = mg_iobuf_resize(&io, want);
  if (ok) {
    if (io.size < want) {
      fprintf(stderr, "[oracle:iobuf_resize_size] size=%zu < want=%zu\n",
              io.size, want);
      abort();
    }
    if (want > 0 && io.buf == NULL) {
      fprintf(stderr, "[oracle:iobuf_resize_null] buf NULL after resize\n");
      abort();
    }
  }
  mg_iobuf_free(&io);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  if (!inited) {
    mg_log_set(MG_LL_NONE);
    inited = 1;
  }

  if (size < 1) return 0;

  // Run the resize invariant oracle first (real library calls, every input).
  check_iobuf_resize_oracle();

  // --- Carve controlling fields from the fuzz bytes ---
  // Use the first byte to choose how we scale the declared chunk size,
  // so the fuzzer can drive mg_iobuf_resize/mg_iobuf_del with an
  // attacker-influenced, oversized hex chunk length. Do NOT clamp.
  uint8_t ctl = data[0];
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  // Build a chunked HTTP request container in the harness.  The library
  // must take the chunked delivery branch (mg_is_chunked), then
  // deliver_chunked_chunks does hlen/processed arithmetic feeding
  // mg_iobuf_resize via mg_iobuf_add on re-entrant reads and mg_iobuf_del.
  //
  // We emit a fixed valid request line + Transfer-Encoding: chunked header,
  // then splice in a chunk-size hex field derived from the fuzz bytes,
  // followed by the fuzz payload as the chunk body.  This starts the
  // fuzzer "inside the right dialect".
  //
  // Layout:
  //   "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" <hexsize>\r\n <body>
  static const char hdr[] =
      "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
  size_t hdrlen = sizeof(hdr) - 1;

  // Compose the hex chunk-size field.  Scale with ctl so some inputs
  // declare a chunk far larger than the buffered body -> oversized
  // length arithmetic -> resize/del with huge (negative-signed) size.
  char hexfield[32];
  size_t nhex;
  {
    // Combine ctl with the first payload bytes to form a chunk length.
    unsigned long declared = (unsigned long) ctl << 8;
    if (plen >= 1) declared |= payload[0];
    if (plen >= 2) declared |= ((unsigned long) payload[1]) << 16;
    // Keep as a hex string; large declared values make getchunk's dl
    // exceed the remaining buffer.
    nhex = (size_t) snprintf(hexfield, sizeof(hexfield), "%lx", declared);
    if (nhex >= sizeof(hexfield)) nhex = sizeof(hexfield) - 1;
  }

  // Build the full message buffer.
  size_t total = hdrlen + nhex + 2 /*\r\n*/ + plen;
  char *msg = (char *) malloc(total + 1);
  if (msg == NULL) return 0;
  size_t off = 0;
  memcpy(msg + off, hdr, hdrlen);
  off += hdrlen;
  memcpy(msg + off, hexfield, nhex);
  off += nhex;
  msg[off++] = '\r';
  msg[off++] = '\n';
  if (plen > 0) memcpy(msg + off, payload, plen);
  off += plen;
  msg[off] = '\0';

  // --- Open a NEW ROUTE into the region without the TCP/IP connect path ---
  // mg_http_listen installs http_cb as the listener's protocol handler and,
  // crucially, as the accept-time pfn for new connections.  We allocate a
  // connection on this mgr and drive http_cb directly through its recv buffer,
  // bypassing mg_http_connect / mg_connect_resolved entirely.
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_connection *lc = mg_http_listen(&mgr, "http://0.0.0.0:0", h_fn, NULL);
  if (lc == NULL) {
    free(msg);
    mg_mgr_free(&mgr);
    return 0;
  }

  // Fabricate a server-side connection by reusing the listener's protocol
  // handler. The listener's pfn is http_cb; call it with our recv data.
  // We feed the raw bytes into recv via mg_iobuf_add (same mapping as the
  // reference harness: raw bytes, no length prefix, no re-encoding).
  mg_iobuf_add(&lc->recv, 0, msg, off);

  // is_accepted mimics a server connection so http_cb takes the request path.
  lc->is_accepted = 1;
  lc->is_resp = 0;

  // Drive http_cb -> mg_is_chunked -> deliver_chunked_chunks, which routes
  // the oversized chunk length into mg_iobuf_resize / mg_iobuf_del.
  if (lc->pfn != NULL) {
    lc->pfn(lc, MG_EV_READ, NULL, NULL);
  }

  // Re-entrant read: feed more payload so the running `processed` mark in
  // c->pfn_data can grow past recv.len on a second pass -- the exact
  // condition that makes resize/del see a negative-signed size.
  if (lc->recv.buf != NULL && off > 0) {
    mg_iobuf_add(&lc->recv, lc->recv.len, payload, plen);
    if (lc->pfn != NULL) {
      lc->pfn(lc, MG_EV_READ, NULL, NULL);
    }
  }

  free(msg);
  mg_mgr_free(&mgr);
  return 0;
}