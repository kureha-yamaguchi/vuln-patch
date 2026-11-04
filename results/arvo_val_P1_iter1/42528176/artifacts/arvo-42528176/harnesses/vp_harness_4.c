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

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_serve_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.root_dir = ".";
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  } else if (ev == MG_EV_HTTP_CHUNK) {
    /* Touch the chunk so a UAF/OOB in the delivered slice surfaces here. */
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm->chunk.ptr != NULL && hm->chunk.len > 0) {
      volatile uint32_t sink = mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
      (void) sink;
    }
  }
  (void) fn_data;
}

/* Oracle: the iobuf length must never exceed its allocated size, and the
 * chunk-processing accumulator stored in pfn_data (masked by ~MG_DMARK)
 * must never claim more processed bytes than the buffer ever held.
 * No sanitizer checks these relations when the derived sizes stay nominally
 * in-bounds; a fix that merely clamps the memmove size can still leave the
 * bookkeeping inconsistent. */
static void check_iobuf_invariant(struct mg_connection *c) {
  struct mg_iobuf *io = &c->recv;
  if (io->len > io->size) {
    fprintf(stderr,
            "[oracle:iobuf-len-gt-size] recv.len=%zu > recv.size=%zu\n",
            io->len, io->size);
    abort();
  }
  size_t processed = ((size_t) c->pfn_data) & ~MG_DMARK;
  /* processed is a running count of delivered body bytes; it can never
   * legitimately exceed the total bytes the buffer has ever contained,
   * which is bounded by size. A value beyond that signals the underflow
   * at the root of the negative-size-param crash. */
  if (processed > io->size && io->size > 0) {
    fprintf(stderr,
            "[oracle:processed-overflow] processed=%zu exceeds recv.size=%zu\n",
            processed, io->size);
    abort();
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /* --- Pre-anchor exploration: exercise sibling parsers/queries on the
   *     same bytes so function coverage accrues before any crash. --- */
  {
    struct mg_http_message hm;
    if (mg_http_parse((const char *) data, size, &hm) > 0) {
      /* mg_http_get_header + mg_is_chunked path (via header scan) */
      struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");
      if (te != NULL) {
        mg_crc32(0, te->ptr, te->len);
        mg_vcasecmp(te, "chunked");
      }
      struct mg_str *cl = mg_http_get_header(&hm, "Content-Length");
      if (cl != NULL) mg_crc32(0, cl->ptr, cl->len);
      /* Drive mg_unhexn on the first hex-looking bytes of the body. */
      if (hm.body.ptr != NULL && hm.body.len > 0) {
        size_t n = hm.body.len < 8 ? hm.body.len : 8;
        mg_unhexn(hm.body.ptr, n);
      }
    }
    mg_http_parse(NULL, 0, &hm);
  }

  /* --- Set up a real connection and its HTTP protocol handler. --- */
  struct mg_tcpip_if mif;
  memset(&mif, 0, sizeof(mif));
  mif.ip = 0x01020304;
  mif.mask = 255;
  mif.gw = 0x01010101;
  mif.driver = &mg_tcpip_driver_mock;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  /* DISTINCT PATH: drip-feed the SAME input across multiple MG_EV_READ
   * callbacks rather than one shot. This drives the stateful re-entrant
   * bookkeeping in deliver_chunked_chunks (processed accumulator, the
   * "processed <= len" branch, and the "c->recv.len != saved" rewind)
   * along a call sequence the single-shot reference harness never walks.
   *
   * Carve a chunk/split size from the first byte so the fuzzer can steer
   * where the header/body boundary lands relative to the parser. */
  size_t step = (size_t) data[0] % 7 + 1;  /* 1..7 bytes per feed */
  size_t pos = 0;

  while (pos < size && c->recv.buf != NULL) {
    size_t n = size - pos;
    if (n > step) n = step;

    mg_iobuf_add(&c->recv, c->recv.len, data + pos, n);
    pos += n;

    /* Invoke the protocol handler (http_cb) on the partial buffer. */
    if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);

    check_iobuf_invariant(c);

    /* If the handler errored the connection, stop feeding. */
    if (c->is_closing) break;
  }

  /* Finally deliver a CLOSE event: exercises the http_cb branch that
   * synthesizes message/body length on connection close with a
   * still-chunked, partially-buffered message. Different entry state
   * into deliver_chunked_chunks than any MG_EV_READ path. */
  if (c->pfn != NULL && c->recv.buf != NULL && c->recv.len > 0 &&
      !c->is_closing) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    check_iobuf_invariant(c);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}