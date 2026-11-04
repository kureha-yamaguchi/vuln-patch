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
 * ROOT CAUSE under study:
 *   deliver_chunked_chunks() computes
 *       len = c->recv.len - hlen;
 *       processed = ((size_t) c->pfn_data) & ~MG_DMARK;
 *       if (processed <= len) len -= processed, buf += processed;
 *   and then feeds mg_str_n(buf + ofs, len - ofs) into getchunk(), and later
 *   calls mg_iobuf_del(&c->recv, hlen + processed, del).
 *
 *   The whole thing assumes the chunked parser's accounting (processed / del /
 *   ofs) stays consistent with the actual buffer length across RE-ENTRANT
 *   invocations. The crash is a negative-size (huge unsigned) length passed
 *   down to mg_iobuf_resize via mg_iobuf_add — i.e. some size arithmetic
 *   underflowed, producing a gigantic size_t.
 *
 *   The state driving that underflow is accumulated in c->pfn_data across
 *   repeated MG_EV_READ deliveries: the first call parses partial chunk data,
 *   stashes `processed` in pfn_data, and a later call with more data (or a
 *   mid-chunk re-parse) recomputes len against a buffer that no longer matches
 *   the stashed count.
 *
 * SIBLING SEARCH STRATEGY:
 *   The reference harness delivers the whole input in ONE mg_iobuf_add +
 *   single MG_EV_READ. That exercises the single-shot path. The underflow is a
 *   multi-delivery / re-entrant phenomenon. So here we:
 *     - keep the PoC byte->API mapping (raw bytes appended to c->recv),
 *     - but split the input into several fragments and deliver each as a
 *       separate MG_EV_READ, so http_cb / deliver_chunked_chunks runs multiple
 *       times over a growing, partially-consumed iobuf, driving pfn_data state.
 *   We also re-run the whole exchange a second time on the same connection to
 *   stress the "mark" / is_resp latch and repeated chunk accounting.
 */

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  if (ev == MG_EV_HTTP_CHUNK) {
    // Touch the chunk slice the way a real handler would, so ASAN sees any
    // bogus chunk.ptr/len produced by the accounting underflow.
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm->chunk.ptr != NULL && hm->chunk.len > 0 &&
        hm->chunk.len < (size_t) 0x7fffffff) {
      mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
    }
  }
  (void) fn_data;
}

static void run_fragmented(const uint8_t *data, size_t size, int nfrags) {
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return;
  }

  if (nfrags < 1) nfrags = 1;
  if (nfrags > 16) nfrags = 16;

  size_t off = 0;
  size_t base = size / (size_t) nfrags;
  if (base == 0) base = 1;

  for (int i = 0; i < nfrags && off < size; i++) {
    size_t chunk = base;
    if (i == nfrags - 1 || off + chunk > size) chunk = size - off;
    if (chunk == 0) chunk = size - off;

    // Append this fragment the SAME way the reference harness appends the full
    // input: raw bytes, no re-encoding, straight into c->recv.
    mg_iobuf_add(&c->recv, c->recv.len, data + off, chunk);
    off += chunk;

    // Drive http_cb -> deliver_chunked_chunks over the current buffer state.
    c->pfn(c, MG_EV_READ, NULL, NULL);

    if (c->is_closing || c->recv.buf == NULL) break;
  }

  // If anything is left, deliver a final READ then a CLOSE to exercise the
  // MG_EV_CLOSE branch of http_cb (sets message.len = recv.len and recomputes
  // body.len from the parsed pointers -- another path into the same accounting).
  if (!c->is_closing && c->recv.buf != NULL) {
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }
  if (!c->is_closing && c->recv.buf != NULL) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  // Carve a fragment count from the first byte, but keep the whole input
  // (including that byte) as the HTTP stream so the recorded PoC still parses
  // as a valid chunked request when delivered.
  //
  // NOTE: the PoC's first byte is 0x71 ('q'), giving nfrags = (0x71 % 15) + 1.
  // The full byte stream is still fed verbatim, so the seed stays valid.
  int nfrags = (int) (data[0] % 15) + 1;

  // Primary path: fragmented, re-entrant delivery of the full input.
  run_fragmented(data, size, nfrags);

  // Secondary path: single-shot delivery (mirrors the reference harness) so
  // mutations that only matter in the one-call accounting are still reachable.
  run_fragmented(data, size, 1);

  // Tertiary path: deliver in fixed tiny fragments to maximise the number of
  // partial-chunk re-parses, which is where the pfn_data underflow lives.
  run_fragmented(data, size, 16);

  return 0;
}