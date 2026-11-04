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
 * Root cause under study:
 *   deliver_chunked_chunks() computes
 *       size_t len = c->recv.len - hlen;
 *   and later
 *       memmove(p + processed, buf + ofs + pl, dl);
 *   with getchunk() returning dl / pl parsed from attacker-controlled
 *   hex chunk sizes.  When the declared chunk length exceeds what is
 *   actually buffered, or when 'processed' bookkeeping drifts, one of
 *   the size_t subtractions underflows and mg_iobuf_resize/memmove get a
 *   "negative" (huge) size => negative-size-param.
 *
 * The reference harness feeds the whole PoC once via one MG_EV_READ.
 * To probe SIBLING paths through the same code we:
 *   (a) keep the exact bytes-to-API mapping for the main input
 *       (mg_iobuf_add of the raw bytes + drive the connection pfn),
 *   (b) EXPLORE by re-entering http_cb multiple times, by splitting the
 *       input across several MG_EV_READ deliveries (so the chunked state
 *       machine is driven incrementally -- re-entrant / partial feed,
 *       a path the single-shot reference harness never takes),
 *   (c) also drive the MG_EV_CLOSE branch of http_cb, which recomputes
 *       hm.body.len differently and re-enters deliver_chunked_chunks.
 *
 * Oracle: after each delivery, recv.len must never exceed recv.size
 * (a buffer invariant any correct iobuf keeps).  A violation here means
 * the chunk bookkeeping corrupted the iobuf without a sanitizer trap.
 */

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

static void check_iobuf(struct mg_connection *c) {
  if (c == NULL) return;
  if (c->recv.len > c->recv.size) {
    fprintf(stderr,
            "[oracle:iobuf_invariant] recv.len=%lu > recv.size=%lu\n",
            (unsigned long) c->recv.len, (unsigned long) c->recv.size);
    abort();
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  /* First byte selects how we split the payload across READ events. */
  unsigned nsplit = (data[0] & 3) + 1;  /* 1..4 chunks of delivery */
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  /* Deliver the payload in nsplit incremental pieces, re-entering the
   * HTTP state machine (http_cb -> deliver_chunked_chunks) after each
   * append.  This exercises the partial / re-entrant chunk-parsing path
   * where 'processed' (c->pfn_data) is carried across invocations -- the
   * exact bookkeeping whose underflow produced the negative-size-param. */
  size_t off = 0;
  for (unsigned i = 0; i < nsplit && off < plen; i++) {
    size_t remain = plen - off;
    size_t take;
    if (i + 1 == nsplit) {
      take = remain;
    } else {
      take = remain / (nsplit - i);
      if (take == 0) take = 1;
    }
    mg_iobuf_add(&c->recv, c->recv.len, payload + off, take);
    off += take;

    /* Drive the read callback -> http_cb -> deliver_chunked_chunks */
    if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);
    check_iobuf(c);
    if (c->recv.buf == NULL) break;  /* connection may have errored/closed */
  }

  /* If anything is left buffered (no Content-Length / incomplete chunk),
   * drive the MG_EV_CLOSE branch: it recomputes hm.body.len and re-enters
   * deliver_chunked_chunks along a different arithmetic path. */
  if (c->pfn != NULL && c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    check_iobuf(c);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}