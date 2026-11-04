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

static void ev_handler(struct mg_connection *c, int ev, void *ev_data,
                       void *fn_data) {
  // Exercise mg_http_get_header (a region function not yet exercised) on the
  // delivered message, and trigger serving to drive the region deeper.
  if (ev == MG_EV_HTTP_MSG || ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    struct mg_str *h = mg_http_get_header(hm, "Transfer-Encoding");
    if (h != NULL) {
      (void) mg_crc32(0, h->ptr, h->len);
    }
    // Sanity oracle: a well-formed message must keep body within message.
    if (hm->body.ptr != NULL && hm->message.ptr != NULL) {
      // body.ptr should never precede message.ptr for a correct parse.
      if (hm->body.ptr < hm->message.ptr) {
        fprintf(stderr, "[oracle:body-before-message] body.ptr < message.ptr\n");
        abort();
      }
    }
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  // Carve a 1-byte control prefix from the fuzz input; the rest is the HTTP
  // request payload that flows verbatim into c->recv (keeping the PoC's
  // bytes-to-API mapping: raw request bytes, no length prefix, no re-encode).
  uint8_t ctrl = data[0];
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  // Create a real listener so we obtain a connection whose c->pfn is http_cb,
  // WITHOUT invoking mg_connect/mg_resolve (which needs an initialised TCP/IP
  // interface and caused the previous harness's own SEGV). mg_http_listen does
  // not resolve/connect in the TCPIP build; it registers a listening conn.
  struct mg_connection *lc =
      mg_http_listen(&mgr, "http://localhost:0", ev_handler, NULL);

  if (lc != NULL && plen > 0) {
    // Fabricate an "accepted" connection by allocating one via the same mgr
    // machinery the library uses internally for inbound conns. We reuse the
    // listener connection directly as the data sink: set it up so http_cb is
    // its protocol handler and feed bytes into its recv buffer.
    struct mg_connection *c = lc;

    // Ensure the HTTP protocol handler is installed (set by mg_http_listen).
    // Mark it as an inbound/accepted connection so http_cb takes the request
    // (not response) branch and can set is_resp.
    c->is_listening = 0;
    c->is_accepted = 1;
    c->is_client = 0;
    c->is_resp = 0;
    c->pfn = (mg_event_handler_t) http_cb;
    c->pfn_data = NULL;

    // Splice the fuzz bytes into the receive buffer as a raw HTTP request.
    mg_iobuf_add(&c->recv, 0, payload, plen);

    // ROUTE: deliver via MG_EV_CLOSE instead of MG_EV_READ. This takes the
    // http_cb branch that recomputes hm.body.len from the pointer difference,
    // then flows into deliver_chunked_chunks / deliver_normal_chunks with that
    // attacker-shaped body length.
    if (ctrl & 1) {
      // First prime parse state with a READ so pfn_data (processed mark) can be
      // set, then close: exercises multi-event re-entry into the region.
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    // The main anchored route for H4: the CLOSE path.
    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  return 0;
}