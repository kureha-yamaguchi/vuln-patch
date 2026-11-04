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

static void ev_handler(struct mg_connection *c, int ev, void *ev_data,
                       void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  // Need at least a 1-byte control prefix.
  if (size < 2) return 0;

  // Carve a control byte that decides the split point of the payload into
  // two MG_EV_READ deliveries. This exercises the multi-read re-entry path
  // where c->pfn_data (the "processed" mark) accumulates across reads, and a
  // large declared chunk size forces mg_iobuf_add to grow the buffer.
  size_t ctrl = data[0];
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  // Split the payload into two fragments. The fuzzer owns `ctrl`, giving it
  // full control of the boundary (including boundaries inside the hex chunk
  // size, inside the chunk data, or at the \r\n suffix).
  size_t first = ctrl % (plen + 1);
  size_t second = plen - first;

  static int inited = 0;
  (void) inited;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  // Create a listening HTTP connection; then synthesise an accepted client
  // connection hanging off it. This is a different public entry point
  // (mg_http_listen) than the connect-based reference harness, and we drive
  // the recv buffer directly to reach http_cb -> deliver_chunked_chunks.
  struct mg_connection *lsn =
      mg_http_listen(&mgr, "http://localhost:0", ev_handler, NULL);
  if (lsn == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }

  // Allocate a connection representing an accepted client. mg_alloc_conn is a
  // project helper; it sets up recv/send iobufs and the protocol pfn linkage.
  struct mg_connection *c = mg_alloc_conn(&mgr);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }
  c->mgr = &mgr;
  c->is_accepted = 1;
  c->is_client = 0;
  // Inherit the HTTP protocol handler (pfn) and user handler from the
  // listener so http_cb runs on MG_EV_READ.
  c->pfn = lsn->pfn;
  c->pfn_data = lsn->pfn_data;
  c->fn = lsn->fn;
  c->fn_data = lsn->fn_data;
  // Link into the manager connection list so mg_mgr_free cleans it up.
  c->next = mgr.conns;
  mgr.conns = c;

  if (c->pfn != NULL) {
    // First fragment: typically headers + start of chunked body.
    mg_iobuf_add(&c->recv, c->recv.len, payload, first);

    size_t len_before = c->recv.len;
    c->pfn(c, MG_EV_READ, NULL, NULL);

    // ORACLE: after a delivery, the stored "processed" mark must never exceed
    // what the buffer could have contained. If it wrapped (underflow), it will
    // be a huge value well beyond any plausible buffer length. Any correct
    // implementation keeps processed <= total bytes ever buffered.
    if (c->recv.buf != NULL || c->recv.len == 0) {
      size_t processed = ((size_t) c->pfn_data) & ~MG_DMARK;
      // Upper bound: total payload we will ever feed plus headroom.
      if (processed > plen + 0x10000 && processed != 0) {
        fprintf(stderr,
                "[oracle:processed-overflow] processed=%zu exceeds fed bytes "
                "(before=%zu plen=%zu)\n",
                processed, len_before, plen);
        abort();
      }
    }

    // Second fragment: completes / mutates the chunked body, triggering the
    // re-entrant deliver_chunked_chunks with a non-zero accumulated mark and
    // potentially a large declared chunk size that forces mg_iobuf_resize to
    // grow the recv buffer.
    if (second > 0 && c->recv.buf != NULL) {
      mg_iobuf_add(&c->recv, c->recv.len, payload + first, second);
      c->pfn(c, MG_EV_READ, NULL, NULL);

      size_t processed2 = ((size_t) c->pfn_data) & ~MG_DMARK;
      if (processed2 > plen + 0x10000 && processed2 != 0) {
        fprintf(stderr,
                "[oracle:processed-overflow2] processed=%zu exceeds fed bytes "
                "(plen=%zu)\n",
                processed2, plen);
        abort();
      }
    }
  }

  // mgr owns all connections (listener and accepted); mg_mgr_free frees them
  // and their iobufs. We never free c or its recv buffer ourselves.
  mg_mgr_free(&mgr);
  return 0;
}