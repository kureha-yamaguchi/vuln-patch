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

static void ev_fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size < 2) return 0;

  // Carve a "split point" byte: how to fragment the stream into incremental
  // mg_iobuf_add() feeds, so that c->pfn_data accumulates `processed` across
  // reads and the recv iobuf is grown through mg_iobuf_resize repeatedly with
  // attacker-driven byte counts. Give the fuzzer the full range of split sizes.
  size_t split = (size_t) data[0];     // first chunk size to deliver
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;
  if (split == 0) split = 1;
  if (split > plen) split = plen;

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, ev_fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  // ---- Route: incremental receive through mg_iobuf_add / mg_iobuf_resize ----
  // Feed the first fragment, drive MG_EV_READ so http_cb/deliver_chunked_chunks
  // parse it and stash a partial `processed` into c->pfn_data. Then feed the
  // remaining bytes in further mg_iobuf_add() calls (each exercises the
  // allocation site named in the crash report) and re-drive the read path, so
  // the invariant processed<=len is tested across multiple grows of recv.

  size_t pos = 0;
  while (pos < plen) {
    size_t take = plen - pos;
    if (take > split) take = split;

    // Oracle for the allocation site: adding `take` bytes must grow recv.len
    // by exactly `take`. A resize that underflowed a length would violate this.
    size_t before = c->recv.len;
    mg_iobuf_add(&c->recv, c->recv.len, payload + pos, take);
    size_t after = c->recv.len;
    if (after - before != take || after < before) {
      fprintf(stderr,
              "[oracle:iobuf_add_grow] recv.len %zu -> %zu adding %zu bytes\n",
              before, after, take);
      abort();
    }

    pos += take;

    // Drive the parse/deliver path over the now-larger buffer. This re-enters
    // http_cb -> deliver_chunked_chunks with the accumulated pfn_data mark,
    // the exact condition under which resize/iobuf operations get fed
    // underflowed lengths.
    if (c->pfn != NULL && c->recv.buf != NULL) {
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
    if (c->is_closing || c->is_draining) break;

    // Vary the fragment size for subsequent feeds so framing is fuzzer-owned.
    split = split * 2 + 1;
    if (split == 0) split = 1;
  }

  // ---- Diverging route: close mid-stream (H1-adjacent CLOSE entry) ----
  // If anything is still buffered, drive MG_EV_CLOSE so http_cb recomputes
  // message.len/body.len from c->recv.len and re-delivers, pushing the same
  // untrusted lengths through the chunk delivery / iobuf del path again.
  if (c->pfn != NULL && c->recv.buf != NULL && c->recv.len > 0 &&
      !c->is_closing) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}