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
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Touch the chunk slice the vulnerable code hands us. If the length
       underflowed, the pointer/length relationship is inconsistent. */
    if (hm != NULL && hm->chunk.ptr != NULL) {
      mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    struct mg_http_serve_opts opts = {.root_dir = "."};
    mg_http_serve_dir(c, hm, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /* ---- Metamorphic oracle on the chunk-length parser ----
     deliver_chunked_chunks relies on getchunk()/mg_unhexn() to turn the
     hex prefix into a chunk data length. mg_unhexn must be a pure function
     of its input bytes: parsing the same hex twice must agree, and a prefix
     of hex digits must never yield a *larger* value than the full string
     (digits only add magnitude). A disagreement here is exactly the kind of
     parse inconsistency that feeds the negative-size memmove. */
  {
    size_t hn = size < 8 ? size : 8;
    unsigned long a = mg_unhexn((const char *) data, hn);
    unsigned long b = mg_unhexn((const char *) data, hn);
    if (a != b) {
      fprintf(stderr, "[oracle:unhexn-nondeterministic] %lu != %lu\n", a, b);
      abort();
    }
    if (hn >= 2) {
      /* only compare when the leading chars are genuine hex digits, so we
         don't flag early termination on non-hex (a legitimate behaviour). */
      int all_hex = 1;
      for (size_t i = 0; i < hn - 1; i++) {
        unsigned char c = data[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) {
          all_hex = 0;
          break;
        }
      }
      if (all_hex) {
        unsigned long shorter = mg_unhexn((const char *) data, hn - 1);
        if (shorter > a) {
          fprintf(stderr,
                  "[oracle:unhexn-monotonic] prefix %lu > full %lu\n",
                  shorter, a);
          abort();
        }
      }
    }
  }

  /* ---- New route: server-side (listening) connection, fed incrementally ----
     The reference harness uses mg_http_connect and delivers the whole buffer
     in one MG_EV_READ. Here we build a listener, synthesize an accepted
     connection, and deliver the bytes in TWO reads. The second read drives
     deliver_chunked_chunks through its resume path (pfn_data carries
     'processed', the `if (processed <= len)` branch), which the single-shot
     path never exercises -- a different way to reach the same chunk
     arithmetic that produced the negative-size memmove. */
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);

    struct mg_connection *lc =
        mg_http_listen(&mgr, "http://0.0.0.0:0", ev_handler, NULL);
    if (lc != NULL) {
      /* Allocate an accepted-style connection on the same manager. */
      struct mg_connection *c = mg_alloc_conn(&mgr);
      if (c != NULL) {
        c->mgr = &mgr;
        c->is_accepted = 1;
        c->pfn = http_cb;
        c->pfn_data = NULL;
        c->fn = ev_handler;
        c->fn_data = NULL;
        c->next = mgr.conns;
        mgr.conns = c;

        /* Split the payload: first half, then the remainder. This forces a
           partial-chunk state to be stored in pfn_data and resumed. */
        size_t first = size / 2;
        if (first == 0) first = size;

        mg_iobuf_add(&c->recv, c->recv.len, data, first);
        c->pfn(c, MG_EV_READ, NULL, NULL);

        /* Deliver the rest if the connection is still alive and not closed. */
        if (!c->is_closing && first < size) {
          mg_iobuf_add(&c->recv, c->recv.len, data + first, size - first);
          c->pfn(c, MG_EV_READ, NULL, NULL);
        }

        /* Also drive the close path: delivers a message when no
           Content-Length, taking yet another branch in http_cb. */
        if (!c->is_closing) {
          c->pfn(c, MG_EV_CLOSE, NULL, NULL);
        }
      }
    }

    mg_mgr_free(&mgr);
  }

  return 0;
}