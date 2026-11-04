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

static void chunk_fn(struct mg_connection *c, int ev, void *ev_data,
                     void *fn_data) {
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  /* ---- Route A: exercise getchunk directly on the raw hex-token/data ----
   * getchunk() is the helper named in H3: it reads the hex chunk-size field
   * and reports prefix length (pl) and data length (dl). The faulting
   * caller trusts that pl/dl stay within the remaining buffer. Feed it the
   * fuzzer bytes directly so mutations explore malformed/oversized hex sizes
   * and short data, and sanity-check the invariant that getchunk never
   * reports a prefix+data span longer than the string it was given. */
  {
    struct mg_str s = mg_str_n((const char *) data, size);
    size_t pl = 0, dl = 0;
    bool ok = getchunk(s, &pl, &dl);
    if (ok) {
      /* Oracle: any correct getchunk must keep the declared chunk fully
       * inside the input string it parsed. pl is the hex-size prefix
       * (including the CRLF), dl is the declared data length. If the sum
       * exceeds the buffer, the caller's size arithmetic underflows. */
      if (pl > s.len) {
        fprintf(stderr, "[oracle:getchunk-pl] prefix %zu > len %zu\n", pl,
                s.len);
        abort();
      }
      /* dl is attacker-declared and may legitimately exceed what is
       * currently buffered (more data expected later), so we do not assert
       * on dl alone; but pl+dl overflowing size_t is never correct. */
      if (pl + dl < pl) {
        fprintf(stderr, "[oracle:getchunk-ovf] pl %zu + dl %zu overflow\n", pl,
                dl);
        abort();
      }
    }
  }

  /* ---- Route B: drive the full chunked path into deliver_chunked_chunks ----
   * Build a well-formed request header that selects the chunked branch via
   * mg_is_chunked, then splice the fuzzer bytes in as the chunk body. This
   * puts the fuzzer "inside the chunked dialect" from the first byte so it
   * only has to mutate the hex size token / short data to reach the H3 site.
   */
  {
    static const char hdr[] =
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    const size_t hlen = sizeof(hdr) - 1;

    struct mg_mgr mgr;
    mg_mgr_init(&mgr);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, chunk_fn, NULL);
    if (c != NULL) {
      /* header first */
      mg_iobuf_add(&c->recv, c->recv.len, hdr, hlen);
      /* then the fuzzer-controlled chunk body (hex size token + data) */
      mg_iobuf_add(&c->recv, c->recv.len, data, size);
      /* fire the read event: http_cb -> mg_is_chunked ->
       * deliver_chunked_chunks -> getchunk */
      if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    mg_mgr_free(&mgr);
  }

  return 0;
}