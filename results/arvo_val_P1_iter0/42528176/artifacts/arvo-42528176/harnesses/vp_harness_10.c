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

/* Track the largest message.len the user handler observes, for the oracle. */
static size_t g_last_recv_len;
static size_t g_max_msg_len;
static int g_oracle_hit;

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK || ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Oracle: for a MSG event the full message must fit inside what has
     * actually been received.  http_cb itself guards this with
     * "if (c->recv.len < hm.message.len) break;" before delivering MSG,
     * so a MSG event whose message.len exceeds recv.len means the
     * bookkeeping in deliver_chunked_chunks produced an inconsistent
     * length -- the same class of desync that feeds negative-size to
     * memmove/iobuf_del. */
    if (ev == MG_EV_HTTP_MSG) {
      if (hm->message.len > c->recv.len) {
        if (!g_oracle_hit) {
          g_oracle_hit = 1;
          fprintf(stderr,
                  "[oracle:chunk-msglen] message.len=%zu > recv.len=%zu\n",
                  (size_t) hm->message.len, (size_t) c->recv.len);
          abort();
        }
      }
    }
    /* Oracle: chunk body pointer+len must stay within the recv buffer. */
    if (ev == MG_EV_HTTP_CHUNK) {
      const char *lo = (const char *) c->recv.buf;
      const char *hi = lo + c->recv.len;
      const char *cp = hm->chunk.ptr;
      if (cp != NULL && c->recv.buf != NULL) {
        if (cp < lo || cp > hi || cp + hm->chunk.len > hi ||
            cp + hm->chunk.len < cp) {
          if (!g_oracle_hit) {
            g_oracle_hit = 1;
            fprintf(stderr,
                    "[oracle:chunk-bounds] chunk [%p+%zu] outside recv "
                    "[%p..%p]\n",
                    (void *) cp, (size_t) hm->chunk.len, (void *) lo,
                    (void *) hi);
            abort();
          }
        }
      }
    }
    (void) g_last_recv_len;
    (void) g_max_msg_len;
  }
  (void) fn_data;
}

static struct mg_connection *make_http_conn(struct mg_mgr *mgr) {
  /* mg_http_connect would try to resolve/connect (that path already crashes
   * via mg_connect_resolved and is a known finding).  Instead, allocate a
   * raw connection and wire the http protocol handler directly so we drive
   * http_cb without going through the connect machinery. */
  struct mg_connection *c = (struct mg_connection *) calloc(1, sizeof(*c));
  if (c == NULL) return NULL;
  c->mgr = mgr;
  c->fd = (void *) (size_t) -1;  /* no real socket */
  c->is_client = 1;
  c->fn = fn;
  c->pfn = http_cb;              /* protocol handler = http */
  c->pfn_data = NULL;
  return c;
}

static void free_http_conn(struct mg_connection *c) {
  if (c == NULL) return;
  mg_iobuf_free(&c->recv);
  mg_iobuf_free(&c->send);
  free(c);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* ---- Path A: feed the whole input then trigger CLOSE delivery ----
   * http_cb's MG_EV_CLOSE branch rewrites hm.message.len / hm.body.len from
   * recv.len *before* calling deliver_chunked_chunks when the stream is
   * chunked.  That is a different entry into the crash frame than the
   * MG_EV_READ path the original PoC took, and it exercises the same
   * desync-prone bookkeeping with a different starting message length. */
  {
    struct mg_connection *c = make_http_conn(&mgr);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, 0, data, size);
      g_last_recv_len = c->recv.len;
      /* Deliver via CLOSE: forces the Content-Length-less delivery path. */
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      free_http_conn(c);
    }
  }

  /* ---- Path B: incremental feed, re-entrant READ delivery ----
   * Split the input into two halves and deliver READ twice.  The second
   * delivery re-enters deliver_chunked_chunks with pfn_data already holding
   * a non-zero "processed" mark from the first pass, which is exactly the
   * state whose arithmetic (processed <= len, buf += processed) can underflow
   * when the second half shrinks or shifts the buffer.  Different call
   * ordering => different stack into the same region. */
  {
    struct mg_connection *c = make_http_conn(&mgr);
    if (c != NULL) {
      size_t half = size / 2;
      if (half == 0) half = size;
      mg_iobuf_add(&c->recv, 0, data, half);
      c->pfn(c, MG_EV_READ, NULL, NULL);
      /* Append the remainder and deliver again (re-entrant chunk parse). */
      if (c->recv.buf != NULL && half < size) {
        mg_iobuf_add(&c->recv, c->recv.len, data + half, size - half);
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }
      free_http_conn(c);
    }
  }

  /* ---- Path C: byte-at-a-time streaming ----
   * Deliver one byte per READ event.  This maximally stresses the
   * "request is not buffered yet" (hlen==0) early-out and the per-step
   * processed accumulation, surfacing off-by-one desyncs that only appear
   * when chunk boundaries straddle delivery boundaries. */
  if (size <= 512) {
    struct mg_connection *c = make_http_conn(&mgr);
    if (c != NULL) {
      for (size_t i = 0; i < size && c->recv.buf != NULL && !c->is_closing;
           i++) {
        mg_iobuf_add(&c->recv, c->recv.len, data + i, 1);
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }
      free_http_conn(c);
    }
  }

  mg_mgr_free(&mgr);
  return 0;
}