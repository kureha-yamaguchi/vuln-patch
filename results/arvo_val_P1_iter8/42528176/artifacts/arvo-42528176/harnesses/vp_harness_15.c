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

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* exercise header/chunk accessors on the parsed message, no I/O */
    mg_is_chunked(hm);
    mg_http_get_header(hm, "Transfer-Encoding");
    mg_http_get_header(hm, "Content-Length");
  }
  (void) fn_data;
}

/*
 * H6 route: drive the HTTP read path (http_cb -> mg_is_chunked ->
 * deliver_chunked_chunks / deliver_normal_chunks) by buffering fuzz bytes
 * into a connection's recv iobuf and invoking its protocol handler for a
 * MG_EV_READ event, exactly as the event loop would. We do NOT touch
 * c->pfn_data (the private "processed" mark); it starts NULL like a fresh
 * read, so the chunk arithmetic is driven solely by the malformed body.
 *
 * We avoid mg_http_connect/mg_http_listen (which need a socket/TCPIP stack)
 * by allocating a connection through the mgr and wiring its HTTP handler
 * directly, then feeding bytes with mg_iobuf_add.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  if (!inited) {
    mg_log_set(MG_LL_NONE);
    inited = 1;
  }

  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* Allocate a connection owned by the manager. mg_alloc_conn zeroes it and
   * sets c->mgr; linking it into the list lets mg_mgr_free() clean it up. */
  struct mg_connection *c = (struct mg_connection *) calloc(1, sizeof(*c));
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }
  c->mgr = &mgr;
  c->fn = fn;
  c->is_accepted = 1;   /* server-side connection receiving a request */
  c->is_resp = 0;
  c->pfn = http_cb;     /* HTTP protocol handler (from included mongoose.c) */
  c->pfn_data = NULL;   /* fresh read: processed mark is zero */

  /* Splice the raw fuzz bytes verbatim into the receive buffer, same
   * bytes-to-API mapping as the reference harness (no re-encoding). */
  mg_iobuf_add(&c->recv, 0, data, size);

  /* Drive the read path: this reaches http_cb -> mg_is_chunked ->
   * deliver_chunked_chunks (chunked) or deliver_normal_chunks (normal),
   * which in turn hit mg_iobuf_del / mg_iobuf_resize with the
   * attacker-scaled chunk arithmetic. */
  c->pfn(c, MG_EV_READ, NULL, NULL);

  /* Optionally drive the CLOSE path on whatever remains buffered, exercising
   * http_cb's hm.body.len = message.len - (body.ptr - message.ptr) branch
   * which feeds the same deliver_* arithmetic along a different entry path. */
  if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_resp) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  /* We own this connection (not linked into mgr->conns), so free its buffers
   * and the connection itself; the library never took ownership of it. */
  mg_iobuf_free(&c->recv);
  mg_iobuf_free(&c->send);
  free(c);

  mg_mgr_free(&mgr);
  return 0;
}