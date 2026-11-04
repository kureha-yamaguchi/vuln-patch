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

/* Oracle state: validate the chunk invariant the parser is supposed to keep.
 * For any correct chunked-transfer delivery, every MG_EV_HTTP_CHUNK event must
 * expose a hm->chunk slice that lies fully inside the connection's recv buffer.
 * A negative-size memmove in deliver_chunked_chunks corresponds to chunk
 * pointers/lengths escaping that buffer: detect it before the sanitizer does. */
static struct mg_connection *g_watch;

static void chunk_fn(struct mg_connection *c, int ev, void *ev_data,
                     void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK && c == g_watch) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    const char *base = (const char *) c->recv.buf;
    const char *end = base + c->recv.len;
    const char *cp = hm->chunk.ptr;
    size_t cl = hm->chunk.len;
    if (c->recv.buf != NULL) {
      if (cp < base || cp > end) {
        fprintf(stderr,
                "[oracle:chunk-ptr-oob] chunk.ptr outside recv buffer "
                "(base=%p ptr=%p end=%p)\n",
                (void *) base, (void *) cp, (void *) end);
        abort();
      }
      if (cl > (size_t) (end - cp)) {
        fprintf(stderr,
                "[oracle:chunk-len-oob] chunk.len=%zu exceeds remaining "
                "buffer=%zu\n",
                cl, (size_t) (end - cp));
        abort();
      }
    }
  }
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_serve_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.root_dir = ".";
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  /* First byte: how many chunks to split the payload into when feeding it
   * incrementally (drives re-entry of deliver_chunked_chunks with non-zero
   * accumulated pfn_data state). Rest is the HTTP payload, byte-for-byte as in
   * the reference harness (no re-encoding, no length prefix). */
  unsigned nsplits = (data[0] % 7u) + 1u;
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;
  if (plen == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, chunk_fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }
  g_watch = c;

  /* Not accepted -> avoid is_resp short-circuit, keep delivering chunks. */
  c->is_accepted = 0;
  c->is_resp = 0;

  /* Feed the SAME payload bytes, but in pieces, so each MG_EV_READ re-enters
   * deliver_chunked_chunks while c->pfn_data still carries 'processed'. */
  size_t step = plen / nsplits;
  if (step == 0) step = plen;

  size_t off = 0;
  while (off < plen) {
    if (c->recv.buf == NULL && c->pfn == NULL) break;
    size_t chunk = plen - off;
    if (chunk > step) chunk = step;

    /* Append this slice to the connection's receive buffer. */
    mg_iobuf_add(&c->recv, c->recv.len, payload + off, chunk);
    off += chunk;

    if (c->pfn != NULL) {
      c->pfn(c, MG_EV_READ, NULL, NULL);
    } else {
      break;
    }

    /* If the connection got errored/closed, stop feeding. */
    if (c->is_closing) break;
  }

  /* Also drive a CLOSE event: exercises the hm.body.len computation in
   * http_cb for a client that never set Content-Length, another path into
   * the same delivery machinery. */
  if (!c->is_closing && c->pfn != NULL && c->recv.buf != NULL &&
      c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  g_watch = NULL;
  mg_mgr_free(&mgr);
  return 0;
}