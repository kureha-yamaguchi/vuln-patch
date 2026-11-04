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

/*
 * Root cause under test:
 *   deliver_chunked_chunks() computes `len = c->recv.len - hlen` and later
 *   `len - ofs`, and drives memmove(p + processed, buf + ofs + pl, dl) with
 *   chunk lengths parsed by getchunk() from attacker-controlled hex. When the
 *   accumulated chunk lengths / offsets run past the actually-buffered data,
 *   or when the MG_EV_HTTP_CHUNK handler mutates c->recv, the unsigned
 *   subtractions underflow and feed a huge/negative size to memmove /
 *   mg_iobuf_del -> negative-size-param. The reference harness drives a single
 *   MG_EV_READ in one shot. We additionally:
 *     - feed the buffer incrementally (re-entrant deliver_chunked_chunks with
 *       persistent pfn_data "processed" state), which is the under-fuzzed
 *       path, and
 *     - install a chunk handler that itself mutates c->recv to exercise the
 *       `if (c->recv.len != saved)` back-tracking branch.
 *   Oracle: processed count reported via pfn_data must never exceed the bytes
 *   that were ever delivered to this connection.
 */

static size_t g_total_fed;       /* bytes we have ever pushed into c->recv */
static size_t g_max_chunk_sum;   /* sum of chunk data lengths observed */
static int    g_mutate;          /* whether the chunk handler mutates recv */

static void chunk_fn(struct mg_connection *c, int ev, void *ev_data,
                     void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* A correct chunked decoder never hands us a chunk slice that lies
     * outside the connection receive buffer. */
    if (hm->chunk.ptr != NULL && hm->chunk.len > 0) {
      const char *lo = (const char *) c->recv.buf;
      const char *hi = lo + c->recv.len;
      const char *cs = hm->chunk.ptr;
      const char *ce = cs + hm->chunk.len;
      if (cs < lo || ce > hi || ce < cs) {
        fprintf(stderr,
                "[oracle:chunk-oob] chunk slice [%p,%p) outside recv [%p,%p)\n",
                (void *) cs, (void *) ce, (void *) lo, (void *) hi);
        abort();
      }
      g_max_chunk_sum += hm->chunk.len;
      if (g_max_chunk_sum > g_total_fed) {
        fprintf(stderr,
                "[oracle:chunk-overrun] cumulative chunk data %zu > fed %zu\n",
                g_max_chunk_sum, g_total_fed);
        abort();
      }
    }
    /* Optionally perturb the receive buffer from inside the handler to drive
     * the `c->recv.len != saved` back-tracking branch in the crash frame. */
    if (g_mutate && c->recv.len > 0) {
      /* delete one byte from the front of the buffer region we are not
       * currently decoding would corrupt indexing; instead append, which is
       * the realistic "more data arrived during callback" case. */
      unsigned char extra = 0x0a;
      mg_iobuf_add(&c->recv, c->recv.len, &extra, 1);
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  /* First byte selects exploration mode; rest is the HTTP stream payload.
   * Keeping the remainder as the raw stream preserves the PoC mapping:
   * the recorded PoC parses as a chunked request and we push its bytes
   * straight into c->recv, exactly like the reference harness's
   * mg_iobuf_add(&c->recv, 0, data, size). */
  unsigned char mode = data[0];
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  g_total_fed = 0;
  g_max_chunk_sum = 0;
  g_mutate = (mode & 1);

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, chunk_fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  /* Exploration axis: how we feed the stream.
   *   mode low bits 1,2,3 -> incremental chunk size.
   * Incremental feeding keeps the chunked-decoder "processed" state across
   * repeated http_cb invocations, which is the re-entrant path that the
   * one-shot reference harness never exercises. */
  size_t step;
  switch ((mode >> 1) & 3) {
    case 0: step = plen; break;      /* one shot (anchors the PoC) */
    case 1: step = 1; break;         /* byte at a time */
    case 2: step = 3; break;
    default: step = 7; break;
  }
  if (step == 0) step = 1;

  size_t off = 0;
  int guard = 0;
  while (off < plen && guard++ < 100000) {
    size_t chunk = plen - off;
    if (chunk > step) chunk = step;
    mg_iobuf_add(&c->recv, c->recv.len, payload + off, chunk);
    g_total_fed += chunk;
    off += chunk;

    /* Drive http_cb -> mg_http_parse -> mg_is_chunked ->
     * deliver_chunked_chunks with the current buffer state. */
    if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);

    /* Oracle: the decoder stores the number of processed body bytes in
     * pfn_data (masked). It must never claim to have processed more than we
     * have fed into the connection. */
    size_t processed = ((size_t) c->pfn_data) & ~MG_DMARK;
    if (processed > g_total_fed) {
      fprintf(stderr,
              "[oracle:processed-overrun] processed=%zu > fed=%zu\n",
              processed, g_total_fed);
      abort();
    }

    /* If the connection got errored/closed, stop pushing. */
    if (c->is_closing || c->is_draining) break;
  }

  /* Also exercise the MG_EV_CLOSE delivery path (deliver without
   * Content-Length), which recomputes hm.body.len via a subtraction that can
   * underflow for crafted bodies. */
  if ((mode & 0x80) && c->pfn != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}