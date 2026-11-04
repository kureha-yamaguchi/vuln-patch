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

/* Track the connection's recv buffer so the oracle can validate that any
   chunk handed to MG_EV_HTTP_CHUNK lies inside the live recv buffer. The
   root cause is pointer/length arithmetic in deliver_chunked_chunks that can
   underflow after the recv buffer is mutated by a chunk callback; a correct
   implementation must never deliver a chunk whose [ptr, ptr+len) escapes the
   current recv.buf..recv.buf+recv.len window. */

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    const char *base = (const char *) c->recv.buf;
    const char *end = base + c->recv.len;
    const char *cp = hm->chunk.ptr;

    /* Oracle: a delivered chunk must reference memory inside the current
       receive buffer. If arithmetic underflowed, the chunk pointer/len will
       point outside it, which no correct implementation would ever produce. */
    if (c->recv.buf != NULL && hm->chunk.len > 0) {
      if (cp < base || cp > end || cp + hm->chunk.len > end ||
          cp + hm->chunk.len < cp /* overflow */) {
        fprintf(stderr,
                "[oracle:chunk-oob] chunk [%p..+%zu] escapes recv [%p..%p]\n",
                (const void *) cp, hm->chunk.len, (const void *) base,
                (const void *) end);
        abort();
      }
    }

    /* Occasionally mutate the recv buffer from inside the callback, exactly
       the scenario deliver_chunked_chunks tries to compensate for with
       `if (c->recv.len != saved) processed -= dl, buf -= dl;`. Driving that
       compensation path is how the underflow/negative-size sibling appears. */
    if (hm->chunk.len > 0 && (hm->chunk.ptr[0] & 1)) {
      /* delete a byte near the front of the body region to perturb lengths */
      size_t del = 1;
      if (c->recv.len > del) mg_iobuf_del(&c->recv, 0, del);
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_serve_opts opts = {.root_dir = "."};
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size < 1) return 0;

  /* Carve: first byte selects how many pieces we split the stream into
     (1..8). The rest is the HTTP payload, fed incrementally across several
     MG_EV_READ events so that partial chunk-parse state persists in
     c->pfn_data between calls -- re-entrant / repeated use of the same parsed
     state, which the reference harness never exercises. */
  unsigned nparts = (data[0] & 7) + 1;
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;
  if (plen == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }

  size_t off = 0;
  size_t base_chunk = plen / nparts;
  if (base_chunk == 0) base_chunk = 1;

  for (unsigned i = 0; i < nparts && off < plen; i++) {
    size_t take = base_chunk;
    if (i == nparts - 1) take = plen - off;  /* last part: remainder */
    if (take > plen - off) take = plen - off;

    /* Append this slice to the connection recv buffer, then drive the HTTP
       state machine. This exercises deliver_chunked_chunks across multiple
       partial feeds -- the exact path where processed/len bookkeeping in
       c->pfn_data can underflow. */
    mg_iobuf_add(&c->recv, c->recv.len, payload + off, take);
    off += take;

    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    if (c->is_closing || c->is_draining) break;
  }

  /* Finally drive a CLOSE event, which deliver_* also feeds; this reaches the
     MG_EV_CLOSE branch of http_cb with whatever residual chunked state is
     left, another distinct entry path into the touched region. */
  if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_closing) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  return 0;
}