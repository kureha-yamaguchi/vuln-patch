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

/* User handler: exercise the MSG delivery path too, but keep it light. */
static void ev_handler(struct mg_connection *c, int ev, void *ev_data,
                       void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* touch the chunk so the delivered slice is observed */
    if (hm->chunk.ptr != NULL && hm->chunk.len > 0)
      (void) mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    (void) mg_crc32(0, hm->body.ptr, hm->body.len);
  }
  (void) c;
  (void) fn_data;
}

/*
 * H5: mg_iobuf_del via chunked multi-read re-entry.
 *
 * We build a chunked HTTP request container in the harness and deliver its
 * bytes to http_cb across MULTIPLE MG_EV_READ iterations. Splitting the
 * delivery leaves c->pfn_data carrying a stale `processed` mark between
 * reads. On the next read, deliver_chunked_chunks recovers that `processed`
 * from pfn_data and computes mg_iobuf_del(&c->recv, hlen + processed, del).
 * If `processed` (from a prior read) is inconsistent with the now-buffered
 * len, or `del` underflows, mg_iobuf_del receives offset/length past the
 * buffer -- the same unchecked-size assumption as the crash.
 *
 * The fuzzer owns:
 *   - the split points (how many bytes each read delivers)
 *   - the entire chunk-size / chunk-data payload (carved from the input)
 * We only pin the header prefix that steers flow into the chunked path.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 4) return 0;

  /* Carve control bytes. */
  uint8_t nreads = (uint8_t) (data[0] % 6u) + 1u;  /* 1..6 delivery chunks */
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  /* Fixed container: a chunked HTTP request header. We keep the header
   * well-formed enough that mg_http_parse yields hlen>0 and mg_is_chunked
   * returns true, then splice the fuzz bytes as the chunk body region. */
  static const char hdr[] =
      "POST /x HTTP/1.1\r\n"
      "Transfer-Encoding: chunked\r\n"
      "\r\n";
  size_t hdrlen = sizeof(hdr) - 1;

  /* Build the full request buffer in memory: header + fuzzed chunk body. */
  size_t total = hdrlen + plen;
  char *msg = (char *) malloc(total);
  if (msg == NULL) return 0;
  memcpy(msg, hdr, hdrlen);
  memcpy(msg + hdrlen, payload, plen);

  /* Bare mgr; no TCP/IP interface, no socket -- we drive http_cb directly. */
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* Allocate a connection owned by the mgr. Avoid mg_http_connect (needs a
   * configured interface). mg_mkpipe needs sockets; instead synthesise a
   * connection via the allocator the stack uses. */
  struct mg_connection *c =
      (struct mg_connection *) calloc(1, sizeof(*c) + mgr.extraconnsize);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    free(msg);
    return 0;
  }
  c->mgr = &mgr;
  c->id = ++mgr.nextid;
  c->is_client = 1;
  c->fd = (void *) (size_t) -1;  /* no real fd */
  c->fn = ev_handler;
  c->pfn = (mg_event_handler_t) http_cb;  /* install HTTP protocol layer */
  c->pfn_data = NULL;
  /* link into mgr list so mg_call/handlers find a sane connection */
  c->next = mgr.conns;
  mgr.conns = c;

  /* Deliver the buffer across `nreads` MG_EV_READ iterations.
   * Each iteration appends a slice to c->recv (as the real reader would via
   * mg_iobuf_add), then invokes the protocol handler, so pfn_data (the
   * `processed` mark) accumulates across reads exactly like fragmented
   * network delivery. */
  size_t pos = 0;
  for (uint8_t i = 0; i < nreads; i++) {
    /* Compute this slice's size. Spread remaining bytes across remaining
     * reads; last read flushes the rest. */
    size_t remaining = total - pos;
    size_t reads_left = (size_t) (nreads - i);
    size_t slice;
    if (reads_left <= 1) {
      slice = remaining;
    } else {
      /* derive split size from payload bytes so the fuzzer controls it */
      uint8_t sb = (pos < plen) ? payload[pos % plen] : (uint8_t) (i + 1);
      slice = (size_t) sb + 1;
      if (slice > remaining) slice = remaining;
    }
    if (slice == 0 && remaining > 0) slice = remaining;

    if (slice > 0) {
      /* append this slice to the receive buffer */
      mg_iobuf_add(&c->recv, c->recv.len, msg + pos, slice);
      pos += slice;
    }

    /* Drive the HTTP protocol handler: this reaches http_cb ->
     * mg_is_chunked -> deliver_chunked_chunks -> getchunk / mg_iobuf_del
     * with the accumulated pfn_data mark. */
    if (c->recv.buf != NULL) {
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    /* If the handler errored and torn down recv, stop. */
    if (pos >= total) break;
  }

  /* Final MG_EV_CLOSE delivery: exercises the close branch (body.len
   * recomputation) against whatever residual buffer / pfn_data state
   * remains, re-entering deliver_chunked_chunks one more time. */
  if (c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  /* Teardown: free the recv buffer we drove, unlink and free the
   * connection ourselves (we allocated it, the mgr never owned an fd for
   * it). Do NOT call mg_mgr_free's poll path against a fake connection. */
  mgr.conns = c->next;  /* unlink */
  mg_iobuf_free(&c->recv);
  mg_iobuf_free(&c->send);
  free(c);

  mg_mgr_free(&mgr);
  free(msg);
  return 0;
}