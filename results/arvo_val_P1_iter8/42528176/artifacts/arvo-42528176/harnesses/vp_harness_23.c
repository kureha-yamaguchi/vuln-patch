#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Keep the TCP/IP stack OFF so we never touch mg_http_connect /
 * mg_connect_resolved (those SEGV'd as a harness artifact). We only need
 * the HTTP protocol layer and the iobuf helpers. */
#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 0

#include "mongoose.c"

#ifdef __cplusplus
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#else
int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#endif

/* User callback: deliberately does NOT serve files (no mg_http_serve_dir),
 * so we take a different HTTP-MSG path than the accepted set. We also leave
 * the recv buffer entirely to the library so ownership is never violated. */
static void ev_fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    /* Touch the delivered chunk range so the sanitizer sees any bad slice
     * the chunked arithmetic produced, without us re-implementing anything. */
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm->chunk.ptr != NULL && hm->chunk.len > 0) {
      (void) mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
    }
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

  /* Build a manager and a bare connection by hand (no network stack, no
   * connect/resolve). mg_mgr_free will own and release this connection. */
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_connection *c = (struct mg_connection *) calloc(1, sizeof(*c));
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }

  /* Minimal wiring so the HTTP protocol callback runs the way the real
   * read-pump would. We mark it as an accepted (server-side) connection so
   * is_resp bookkeeping takes the request branch. */
  c->mgr = &mgr;
  c->id = 1;
  c->is_accepted = 1;
  c->is_resp = 0;
  c->fn = ev_fn;
  c->fn_data = NULL;
  c->pfn = (mg_event_handler_t) http_cb; /* install HTTP protocol handler */
  c->pfn_data = NULL;

  /* Link into the manager so mg_mgr_free reclaims it (ownership to library). */
  c->next = mgr.conns;
  mgr.conns = c;

  /* ---- Carve a re-entrant feed schedule from the fuzz bytes. ----
   * The root cause lives in the running `processed` mark carried across
   * multiple reads via c->pfn_data. To stress that (and the MG_EV_CLOSE
   * body-length subtraction) we split the payload into up to 3 partial
   * reads, each delivered as MG_EV_READ, then finish with MG_EV_CLOSE.
   *
   * First byte selects a split point ratio; rest is the HTTP request bytes.
   * We DO NOT clamp the chunk-size / body fields: the whole range after the
   * one control byte is fed verbatim, preserving the PoC byte-to-API mapping
   * (append raw bytes to recv, invoke the protocol callback). */
  uint8_t ctrl = data[0];
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  if (plen == 0) {
    /* With nothing to feed, still exercise the close-on-empty path. */
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    mg_mgr_free(&mgr);
    return 0;
  }

  /* Compute two cut points so we deliver the request in fragments, forcing
   * the parser / chunked state machine to persist processed marks between
   * calls. cut1 <= cut2 <= plen. */
  size_t cut1 = (size_t) (ctrl & 0x0f) * plen / 16;
  size_t cut2 = cut1 + (size_t) ((ctrl >> 4) & 0x0f) * (plen - cut1) / 16;
  if (cut1 > plen) cut1 = plen;
  if (cut2 > plen) cut2 = plen;
  if (cut2 < cut1) cut2 = cut1;

  size_t off = 0;
  size_t cuts[3];
  cuts[0] = cut1;
  cuts[1] = cut2;
  cuts[2] = plen;

  for (int i = 0; i < 3; i++) {
    size_t upto = cuts[i];
    if (upto < off) upto = off;
    size_t frag = upto - off;
    if (frag > 0) {
      /* Append this fragment to the library-owned recv iobuf. mg_iobuf_add
       * keeps the slack padding that getchunk relies on, so getchunk is only
       * ever run over a properly padded buffer (never a tight one). */
      mg_iobuf_add(&c->recv, c->recv.len, payload + off, frag);
      off = upto;
    }
    /* Drive the HTTP protocol callback as a read event for every fragment,
     * including empty ones, to exercise re-entry with carried pfn_data. */
    c->pfn(c, MG_EV_READ, NULL, NULL);
    if (c->is_closing || c->is_draining) break;
  }

  /* New route: finish with MG_EV_CLOSE. In http_cb this recomputes
   *   hm.message.len = recv.len;
   *   hm.body.len = message.len - (body.ptr - message.ptr);
   * and then dispatches into deliver_chunked_chunks again with a different
   * (close-derived) body length and the running processed mark still live.
   * This drives the same chunked arithmetic along a path the accepted
   * harnesses never took. */
  if (!c->is_closing) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  /* Library owns c (linked in mgr.conns) and its recv buffer. Let mg_mgr_free
   * reclaim everything; we never free c or c->recv ourselves. */
  mg_mgr_free(&mgr);
  return 0;
}