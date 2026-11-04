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

static void h4_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  /* Observe chunk/message events but do not drive networking. */
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* touch the chunk slice so any bad length surfaces */
    volatile size_t z = hm->chunk.len;
    (void) z;
  }
  (void) c, (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /*
   * ROUTE: drive the HTTP state machine via the MG_EV_CLOSE branch of
   * http_cb (H4) instead of MG_EV_READ. On close, http_cb recomputes
   * hm.message.len = recv.len and hm.body.len via a pointer subtraction,
   * then dispatches to deliver_chunked_chunks / deliver_normal_chunks.
   * This is the same region but a different event path than the accepted
   * set (which only uses MG_EV_READ). No mg_mgr_poll / mg_http_connect /
   * mg_send calls here, so nothing from the socket layer is pulled in.
   *
   * We build the connection by hand with mg_alloc_conn so we never touch
   * the networking / resolver code that failed to link.
   */

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_connection *c = mg_alloc_conn(&mgr);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }
  c->mgr = &mgr;
  c->is_accepted = 0;       /* client-side semantics for http_cb */
  c->is_resp = 0;
  c->pfn = http_cb;         /* install the HTTP protocol handler */
  c->pfn_data = NULL;

  /* Keep the reference harness's byte-to-API mapping for the PoC:
     feed (data, size) verbatim into the recv buffer, no length prefix,
     no re-encoding. This makes the recorded PoC a valid seed. */
  mg_iobuf_add(&c->recv, 0, data, size);

  /*
   * Feed the whole request on a CLOSE event. http_cb will:
   *   hm.message.len = c->recv.len;
   *   hm.body.len    = hm.message.len - (hm.body.ptr - hm.message.ptr);
   * then, if Transfer-Encoding: chunked is present, call
   * deliver_chunked_chunks with the recomputed message. A truncated or
   * malformed chunked body can drive processed/ofs past recv.len along
   * this close path, which the reported fix site (reached via READ) may
   * not have hardened for the CLOSE recomputation of body/message len.
   */
  c->pfn(c, MG_EV_CLOSE, NULL, NULL);

  /* Second pass: if the buffer survived, drive a READ event over the
     remaining (library-owned, slack-padded) recv iobuf. This re-enters
     deliver_chunked_chunks with a non-NULL pfn_data (processed mark)
     carried from the close pass, exercising the re-entrant processed
     arithmetic. We only do this if the connection wasn't torn down. */
  if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_closing) {
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  (void) h4_fn;
  return 0;
}