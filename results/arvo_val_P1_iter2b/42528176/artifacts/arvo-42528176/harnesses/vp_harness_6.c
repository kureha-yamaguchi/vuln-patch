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

static void srv_fn(struct mg_connection *c, int ev, void *ev_data,
                   void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_http_reply(c, 200, "", "ok %lu", (unsigned long) hm->body.len);
  } else if (ev == MG_EV_HTTP_CHUNK) {
    // Receive chunk events along the server-accepted route.
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  // ---- Metamorphic oracle on chunk-size parsing (getchunk / mg_unhexn) ----
  // The root cause is deliver_chunked_chunks trusting a parsed hex chunk length
  // (dl) that can exceed the available buffer, yielding a negative memmove size.
  // A correct chunk parser must never report a data length that extends beyond
  // the bytes it was given. Check getchunk's reported (pl + dl) fits in the
  // slice length it was handed.
  {
    struct mg_str s = mg_str_n((const char *) data, size);
    size_t pl = 0, dl = 0;
    if (getchunk(s, &pl, &dl)) {
      // pl is the prefix (hexnum + CRLF), dl is the chunk data length.
      // A sane parser cannot claim data beyond the slice it was given.
      if (pl > s.len) {
        fprintf(stderr, "[oracle:getchunk-prefix] pl=%zu > len=%zu\n", pl,
                s.len);
        abort();
      }
      // dl + pl must not overflow and must fit (the +2 CRLF suffix may be
      // absent in truncated input, so allow dl to reach exactly len - pl).
      if (dl > s.len || pl + dl < pl || pl + dl > s.len) {
        fprintf(stderr,
                "[oracle:getchunk-overrun] pl=%zu dl=%zu len=%zu\n", pl, dl,
                s.len);
        abort();
      }
    }
  }

  // ---- New route: drive the SAME bytes through a SERVER-ACCEPTED connection.
  // The reference harness uses mg_http_connect (client: is_accepted=0,
  // is_client=1). http_cb's chunked path behaves differently for an accepted
  // server connection (is_accepted=1 -> is_resp gets set, MG_EV_HTTP_MSG
  // handler runs, mg_http_reply generates a response), exercising
  // deliver_chunked_chunks along a path the client harness never walks.
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);

    struct mg_connection *lsn =
        mg_http_listen(&mgr, "http://localhost:0", srv_fn, NULL);
    if (lsn != NULL) {
      // Fabricate an accepted connection off the listener, the way the TCP/IP
      // accept path would, so http_cb sees a server-side connection.
      struct mg_connection *c = mg_alloc_conn(&mgr);
      if (c != NULL) {
        c->mgr = &mgr;
        c->is_accepted = 1;
        c->is_client = 0;
        c->pfn = lsn->pfn;              // http_cb
        c->pfn_data = lsn->pfn_data;    // chunked-progress marker (starts NULL)
        c->fn = lsn->fn;
        c->fn_data = lsn->fn_data;
        c->loopback = 1;
        LIST_ADD_HEAD(struct mg_connection, &mgr.conns, c);

        // Feed the PoC bytes verbatim into the accepted connection's recv
        // buffer, same bytes-to-API mapping as the reference harness.
        mg_iobuf_add(&c->recv, 0, data, size);

        // Drive http_cb -> deliver_chunked_chunks along the server route.
        c->pfn(c, MG_EV_READ, NULL, NULL);

        // Second entry: CLOSE path (http_cb handles MG_EV_CLOSE differently,
        // synthesising hm.message.len from recv.len) over the same state.
        if (c->recv.buf != NULL && c->recv.len > 0) {
          c->pfn(c, MG_EV_CLOSE, NULL, NULL);
        }

        // mg_mgr_free will unlink & free c via the conns list.
      }
    }

    mg_mgr_free(&mgr);
  }

  return 0;
}