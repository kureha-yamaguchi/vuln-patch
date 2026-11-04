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

/* Track state across the HTTP callback via a user handler, so we can assert
 * invariants that no sanitizer checks: the recv buffer length and the
 * message/body accounting must stay internally consistent for any correct
 * chunked-delivery implementation. */

static struct mg_connection *g_conn;

static void oracle_fn(struct mg_connection *c, int ev, void *ev_data,
                      void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* The chunk slice handed to us must lie entirely inside the recv buffer.
     * deliver_chunked_chunks builds hm->chunk = mg_str_n(p+processed, dl)
     * where p points into c->recv.buf. If processed/dl accounting underflows
     * (the root cause of the negative-size memmove), the chunk pointer/len
     * escapes the buffer even when the memmove itself didn't trip ASAN. */
    if (hm->chunk.len > 0 && c->recv.buf != NULL) {
      const char *lo = (const char *) c->recv.buf;
      const char *hi = lo + c->recv.len;
      const char *cp = hm->chunk.ptr;
      if (cp < lo || cp > hi || cp + hm->chunk.len > hi ||
          cp + hm->chunk.len < cp /* overflow */) {
        fprintf(stderr,
                "[oracle:chunk-oob] chunk slice [%p+%zu] escapes recv "
                "[%p..%p]\n",
                (void *) cp, hm->chunk.len, (void *) lo, (void *) hi);
        abort();
      }
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* For a fully delivered message, body must be a sub-range of message. */
    if (hm->body.ptr != NULL && hm->message.ptr != NULL) {
      size_t off = (size_t) (hm->body.ptr - hm->message.ptr);
      if (hm->body.ptr < hm->message.ptr ||
          off > hm->message.len ||
          off + hm->body.len < off /* overflow */ ||
          off + hm->body.len > hm->message.len) {
        fprintf(stderr,
                "[oracle:msg-accounting] body (off=%zu len=%zu) exceeds "
                "message len=%zu\n",
                off, hm->body.len, hm->message.len);
        abort();
      }
    }
  }
  (void) fn_data;
  (void) g_conn;
}

/* Cross-check getchunk's hex parsing against mg_unhexn on the leading chunk
 * size token of the chunk body. Both are in the touched region; a correct
 * implementation must agree on the chunk length it decodes. */
static void hex_oracle(const char *s, size_t len) {
  /* find end of hex run */
  size_t i = 0;
  while (i < len) {
    unsigned char ch = (unsigned char) s[i];
    int isx = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
              (ch >= 'A' && ch <= 'F');
    if (!isx) break;
    i++;
  }
  if (i == 0) return;
  /* mg_unhexn is the project's hex parser used inside the chunk machinery. */
  unsigned long ref = mg_unhexn(s, i);
  /* Re-derive via mg_unhex_nimble char-by-char; must match for any correct
   * implementation. */
  unsigned long acc = 0;
  for (size_t j = 0; j < i; j++) {
    acc = (acc << 4) | mg_unhex_nimble((unsigned char) s[j]);
  }
  if (acc != ref) {
    fprintf(stderr,
            "[oracle:unhex-mismatch] mg_unhexn=%lu nibble-acc=%lu for '%.*s'\n",
            ref, acc, (int) i, s);
    abort();
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  /* Parse once to find where the body begins, then exercise the chunk-size
   * hex oracle on the body bytes (same bytes-to-API mapping as reference). */
  struct mg_http_message hm;
  int hlen = mg_http_parse((const char *) data, size, &hm);
  if (hlen > 0 && (size_t) hlen < size) {
    hex_oracle((const char *) data + hlen, size - hlen);
  }

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, oracle_fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }
  g_conn = c;

  /* DIVERGE from the reference one-shot delivery: feed the SAME bytes in
   * several READ events. This exercises deliver_chunked_chunks' cross-call
   * `processed` state (c->pfn_data) accumulation — a path the one-shot
   * reference harness never drives. Each MG_EV_READ re-enters http_cb while
   * pfn_data holds the partial-processed mark. */
  size_t fed = 0;
  /* choose a split point from first byte to vary granularity */
  size_t step = (size_t) data[0];
  if (step == 0) step = 1;
  if (step > size) step = size;

  int guard = 0;
  while (fed < size && guard++ < 64) {
    size_t chunk = size - fed;
    if (chunk > step) chunk = step;
    mg_iobuf_add(&c->recv, c->recv.len, data + fed, chunk);
    fed += chunk;

    size_t before = c->recv.len;
    c->pfn(c, MG_EV_READ, NULL, NULL);

    /* Invariant: recv.len must never exceed its buffer capacity, and the
     * iobuf deletions inside the chunk machinery must not have produced an
     * inconsistent len > size (no sanitizer flags a logically-bogus len
     * that still points inside an over-allocated buffer). */
    if (c->recv.buf != NULL && c->recv.len > c->recv.size) {
      fprintf(stderr,
              "[oracle:recv-overrun] recv.len=%zu > recv.size=%zu (was %zu)\n",
              c->recv.len, c->recv.size, before);
      abort();
    }
    if (c->recv.len == 0) break;
  }

  /* Also drive a CLOSE event to exercise the Content-Length-less delivery
   * branch in http_cb through the same chunked state. */
  if (c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  g_conn = NULL;
  return 0;
}