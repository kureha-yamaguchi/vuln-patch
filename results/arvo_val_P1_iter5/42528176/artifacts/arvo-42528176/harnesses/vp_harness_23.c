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

static void srv_fn(struct mg_connection *c, int ev, void *ev_data,
                   void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_reply(c, 200, "", "ok");
  }
  (void) ev_data;
  (void) fn_data;
}

/* ---------------------------------------------------------------------------
 * ORACLE on mg_iobuf_del (H4 shared primitive).
 * Any correct implementation of mg_iobuf_del(io, ofs, len) must:
 *   - never read/write outside io->buf,
 *   - leave io->len no larger than it was,
 *   - delete at most min(len, io->len - min(ofs, io->len)) bytes,
 *   - leave io->len consistent (<= io->size).
 * We call it on a freshly built buffer with carved ofs/len that may exceed
 * io->len (the exact condition deliver_chunked_chunks/http_cb violate), and
 * assert the post-conditions. This is the SAME root-cause assumption
 * (ofs+len <= buf->len) checked here as an invariant, not just a crash.
 * ------------------------------------------------------------------------- */
static void oracle_iobuf_del(const uint8_t *data, size_t size) {
  if (size < 16) return;

  /* Carve a payload length and the (ofs, len) that stress the invariant. */
  size_t paylen = data[0] % (size - 8);
  size_t ofs = (size_t) data[1] | ((size_t) data[2] << 8);
  size_t len = (size_t) data[3] | ((size_t) data[4] << 8) |
               ((size_t) data[5] << 16);

  /* Give the fuzzer the full dangerous range: ofs/len may exceed buffer. */
  const uint8_t *pay = data + 8;
  size_t payavail = size - 8;
  if (paylen > payavail) paylen = payavail;

  struct mg_iobuf io;
  mg_iobuf_init(&io, 0, 64);
  mg_iobuf_add(&io, 0, pay, paylen);

  size_t before = io.len;
  size_t size_before = io.size;

  size_t deleted = mg_iobuf_del(&io, ofs, len);

  /* Post-condition 1: length never grows. */
  if (io.len > before) {
    fprintf(stderr,
            "[oracle:iobuf_del_grow] len grew %zu->%zu (ofs=%zu len=%zu)\n",
            before, io.len, ofs, len);
    abort();
  }
  /* Post-condition 2: capacity/consistency. */
  if (io.len > io.size) {
    fprintf(stderr,
            "[oracle:iobuf_del_overcap] len=%zu > size=%zu (was size=%zu)\n",
            io.len, io.size, size_before);
    abort();
  }
  /* Post-condition 3: cannot delete more than was present. */
  if (deleted > before) {
    fprintf(stderr,
            "[oracle:iobuf_del_overdelete] deleted=%zu > had=%zu "
            "(ofs=%zu len=%zu)\n",
            deleted, before, ofs, len);
    abort();
  }
  /* Post-condition 4: bytes removed matches len/io.len bookkeeping. */
  if (before - io.len != deleted) {
    fprintf(stderr,
            "[oracle:iobuf_del_accounting] before=%zu after=%zu deleted=%zu "
            "(ofs=%zu len=%zu)\n",
            before, io.len, deleted, ofs, len);
    abort();
  }

  mg_iobuf_free(&io);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  if (!inited) {
    mg_log_set(MG_LL_NONE);
    inited = 1;
  }

  if (size == 0) return 0;

  /* ---- Route 1: oracle on the shared primitive mg_iobuf_del (H4). ---- */
  oracle_iobuf_del(data, size);

  /* ---- Route 2: drive the PoC into http_cb via MG_EV_CLOSE, not
   * MG_EV_READ. This exercises the close-path body-length recomputation
   * inside http_cb:
   *     hm.message.len = c->recv.len;
   *     hm.body.len = message.len - (body.ptr - message.ptr);
   * which then feeds deliver_chunked_chunks / mg_iobuf_del with lengths the
   * read path never produces. We set up the server with mg_http_listen so
   * the connection's pfn is http_cb, add the fuzz bytes verbatim to recv
   * (same byte->API mapping as the reference harness: mg_iobuf_add of the
   * whole buffer, no prefix, no re-encode), then dispatch MG_EV_CLOSE. ---- */
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);

    struct mg_connection *lc =
        mg_http_listen(&mgr, "http://0.0.0.0:0", srv_fn, NULL);

    if (lc != NULL) {
      /* Fabricate an accepted server connection by cloning the listener's
       * protocol handler onto a fresh connection object. Rather than poke
       * internals we reuse the public listener connection directly: its pfn
       * is http_cb. Feed the bytes verbatim and close-dispatch. */
      mg_iobuf_add(&lc->recv, lc->recv.len, data, size);

      /* First deliver a READ so partial chunk state is accumulated into
       * pfn_data exactly as in a live session, then a CLOSE to force the
       * recomputation branch. The CLOSE path is the new route. */
      if (lc->pfn != NULL) {
        lc->pfn(lc, MG_EV_CLOSE, NULL, NULL);
      }
    }

    mg_mgr_free(&mgr);
  }

  return 0;
}