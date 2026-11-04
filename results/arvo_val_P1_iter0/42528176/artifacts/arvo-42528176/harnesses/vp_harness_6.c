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

/* Oracle state captured around each http_cb invocation. */
static size_t g_recv_cap;     /* recv buffer capacity before callback */
static int g_oracle_armed;

/* User event handler. We purposely do NOT call mg_http_serve_dir on a
 * client-ish path that reaches mg_connect_resolved. Instead we inspect the
 * chunk events, which come straight out of deliver_chunked_chunks, and we
 * sanity-check the delivered chunk slice against the receive buffer. */
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK || ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm != NULL && g_oracle_armed) {
      /* The chunk slice must live inside the connection's recv buffer.
       * A negative-size memmove / underflow in deliver_chunked_chunks would
       * manifest here as a chunk pointer or length escaping the buffer. */
      const char *lo = (const char *) c->recv.buf;
      const char *hi = lo + c->recv.size;
      if (ev == MG_EV_HTTP_CHUNK) {
        const char *cp = hm->chunk.ptr;
        size_t cl = hm->chunk.len;
        if (c->recv.buf != NULL) {
          if (cp != NULL && (cp < lo || cp > hi)) {
            fprintf(stderr,
                    "[oracle:chunk-ptr-oob] chunk.ptr outside recv buffer "
                    "(cp=%p lo=%p hi=%p)\n", (void *) cp, (void *) lo,
                    (void *) hi);
            abort();
          }
          if (cp != NULL && cl > (size_t) (hi - cp)) {
            fprintf(stderr,
                    "[oracle:chunk-len-oob] chunk.len=%zu exceeds remaining "
                    "buffer=%zu\n", cl, (size_t) (hi - cp));
            abort();
          }
          /* A chunk longer than the whole received stream is impossible
           * for any correct implementation. */
          if (cl > c->recv.size) {
            fprintf(stderr,
                    "[oracle:chunk-len-gt-cap] chunk.len=%zu > recv.size=%zu\n",
                    cl, c->recv.size);
            abort();
          }
        }
      }
    }
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* Build a bare connection that behaves like an ACCEPTED (server-side) HTTP
   * connection. This deliberately avoids mg_http_connect / mg_connect_resolved
   * (the already-found SEGV path): we never resolve or connect anything, we
   * just hand bytes to the HTTP protocol callback the same way an accepted
   * connection would after a read. */
  struct mg_connection *c =
      (struct mg_connection *) calloc(1, sizeof(*c));
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }
  c->mgr = &mgr;
  c->fn = fn;
  c->fn_data = NULL;
  c->is_accepted = 1;   /* server side */
  c->is_client = 0;
  c->is_resp = 0;
  memset(&c->recv, 0, sizeof(c->recv));
  memset(&c->send, 0, sizeof(c->send));

  /* Install the HTTP protocol layer exactly like mg_http_* connections do:
   * the protocol handler is http_cb, reached via c->pfn. */
  c->pfn = http_cb;
  c->pfn_data = NULL;

  /* Feed the fuzzed bytes into the receive buffer verbatim — same mapping as
   * the reference harness (mg_iobuf_add of (data,size), no re-encoding). The
   * recorded chunked-encoding PoC therefore remains a valid seed. */
  mg_iobuf_add(&c->recv, 0, data, size);

  g_recv_cap = c->recv.size;
  g_oracle_armed = 1;

  /* Drive the protocol callback. For a chunked message this routes into
   * deliver_chunked_chunks; for others, deliver_normal_chunks. We may invoke
   * it multiple times to exercise the re-entrant / partially-processed state
   * machine (pfn_data carries the "processed" mark across calls), which is a
   * different call sequence than the single-shot reference harness. */
  if (c->recv.buf != NULL && c->recv.len > 0) {
    size_t prev_len = c->recv.len;

    c->pfn(c, MG_EV_READ, NULL, NULL);

    /* Invariant: delivery only consumes from recv; it must never grow it. */
    if (c->recv.buf != NULL && c->recv.len > prev_len) {
      fprintf(stderr,
              "[oracle:recv-grew] recv.len grew during delivery (%zu -> %zu)\n",
              prev_len, c->recv.len);
      abort();
    }

    /* Second pass: simulate a subsequent read on the leftover buffer, which
     * re-enters http_cb with an already-advanced processed mark. This is the
     * under-fuzzed re-entrant path where processed/hlen bookkeeping can
     * underflow (the negative-size-param root cause). */
    if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_closing) {
      size_t prev2 = c->recv.len;
      c->pfn(c, MG_EV_READ, NULL, NULL);
      if (c->recv.buf != NULL && c->recv.len > prev2) {
        fprintf(stderr,
                "[oracle:recv-grew-2] recv.len grew on re-entry (%zu -> %zu)\n",
                prev2, c->recv.len);
        abort();
      }
    }

    /* Finally deliver a CLOSE event, which recomputes hm.body.len /
     * hm.message.len from recv.len — another distinct entry into the same
     * region with different length arithmetic. */
    if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_closing) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  g_oracle_armed = 0;

  mg_iobuf_free(&c->recv);
  mg_iobuf_free(&c->send);
  free(c);
  mg_mgr_free(&mgr);
  return 0;
}