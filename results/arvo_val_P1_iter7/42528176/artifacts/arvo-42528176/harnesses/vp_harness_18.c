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

/*
 * H4: http_cb via MG_EV_CLOSE path.
 *
 * Root cause under test: http_cb's MG_EV_CLOSE branch recomputes
 *   hm.message.len = c->recv.len;
 *   hm.body.len = hm.message.len - (size_t)(hm.body.ptr - hm.message.ptr);
 * assuming body.ptr lies within [message.ptr, message.ptr+message.len].
 * A parse where body.ptr sits past the current recv.len (e.g. headers
 * parsed when the buffer was longer, then trimmed, or a request whose
 * body offset exceeds the buffered bytes) makes this subtraction
 * underflow into a huge size_t, which then flows into the deliver_*
 * helpers as a bogus body length.
 *
 * Route not taken by the accepted set: we drive the SAME request bytes
 * into the connection's protocol handler via MG_EV_CLOSE instead of
 * MG_EV_READ, and we additionally shrink c->recv.len after buffering so
 * that body.ptr computed by mg_http_parse can legitimately point past
 * recv.len (reproducing the inconsistent-body-pointer condition the
 * MG_EV_CLOSE branch assumes away). Then the deliver helpers run on a
 * body length the fuzzer controls.
 *
 * We also add a metamorphic oracle on mg_http_parse body bounds that no
 * sanitizer performs: for any accepted request, body.ptr must lie inside
 * the message. If the library returns a body pointer past the message
 * end, that is the precondition http_cb's CLOSE branch trusts — flag it.
 */

static void cb_close(struct mg_connection *c, int ev, void *ev_data,
                     void *fn_data) {
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

static struct mg_mgr *g_mgr = NULL;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  /* First byte decides how many bytes to "truncate" from the buffered
     request before dispatching the CLOSE event, so that body.ptr (fixed
     at parse time) can lie past recv.len. The fuzzer owns this knob and
     the whole header/body payload. */
  size_t trim = (size_t) data[0];
  const uint8_t *req = data + 1;
  size_t reqlen = size - 1;
  if (reqlen == 0) return 0;

  /* One-time mgr init; keep it alive across calls (library owns it). */
  static struct mg_mgr mgr;
  if (g_mgr == NULL) {
    mg_mgr_init(&mgr);
    g_mgr = &mgr;
  }

  /* Metamorphic / precondition oracle on the raw request bytes:
     if mg_http_parse accepts the request, body.ptr must be within the
     parsed message. This is exactly the invariant http_cb's MG_EV_CLOSE
     branch assumes. Report a disagreement rather than let it silently
     underflow later. */
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse((const char *) req, reqlen, &hm);
    if (hlen > 0 && hm.body.ptr != NULL && hm.message.ptr != NULL) {
      if (hm.body.ptr < hm.message.ptr) {
        fprintf(stderr,
                "[oracle:body-before-message] body.ptr < message.ptr\n");
        abort();
      }
    }
    mg_http_parse(NULL, 0, &hm);
  }

  /* Build a connection and drive the request through the HTTP protocol
     handler via the CLOSE path. */
  struct mg_connection *c =
      mg_http_connect(g_mgr, "http://localhost:12345", cb_close, NULL);
  if (c == NULL) return 0;

  /* Buffer the fuzzed request bytes into the receive buffer, same bytes-
     to-API mapping as the reference harness (raw, no length prefix on the
     request payload itself). */
  mg_iobuf_add(&c->recv, 0, req, reqlen);

  /* Shrink recv.len (not the buffer) so that the body offset recovered
     inside the CLOSE branch can exceed the current length, creating the
     inconsistent body.ptr/message.len relationship the branch trusts.
     This does not free anything the library owns. */
  if (trim > 0) {
    if (trim >= c->recv.len) {
      c->recv.len = 1;  /* keep at least 1 so http_cb enters the loop */
    } else {
      c->recv.len -= trim;
    }
  }

  /* Drive the protocol handler via MG_EV_CLOSE instead of MG_EV_READ.
     This takes the http_cb branch that recomputes body.len from the
     (possibly inconsistent) body.ptr, then dispatches into the deliver_*
     helpers along a path the accepted READ-based harness does not. */
  if (c->pfn != NULL && c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  /* Second drive: same connection state, now via MG_EV_READ, to exercise
     re-entry and the deliver helpers again with the mutated pfn_data /
     recv state left behind by the CLOSE pass. */
  if (c->pfn != NULL && c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  /* Reset this connection's receive buffer so the persistent mgr does not
     accumulate state across inputs. The library still owns the connection
     object; freeing just the iobuf it manages is safe here. */
  mg_iobuf_free(&c->recv);
  c->recv.buf = NULL;
  c->recv.len = 0;
  c->recv.size = 0;
  c->pfn_data = NULL;
  c->is_closing = 1;  /* let mgr reap it on next poll/free */

  return 0;
}