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

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  /* -------------------------------------------------------------------
   * ROUTE 1 (ANCHOR): identical byte-to-API mapping as the reference
   * harness, but we drive the request in via the MG_EV_CLOSE path first.
   * http_cb on MG_EV_CLOSE recomputes hm.message.len = c->recv.len and
   * hm.body.len from the parsed body pointer, THEN calls the delivery
   * helper (chunked or normal) and ultimately mg_iobuf_del with an
   * offset/len derived from those untrusted lengths. This is the H4
   * site: mg_iobuf_del(&io, ofs, len) with ofs+len possibly > io.len.
   * No accepted harness exercises MG_EV_CLOSE, so this is a new route.
   * ------------------------------------------------------------------- */
  {
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      /* Same splice as the reference harness: raw bytes straight into recv. */
      mg_iobuf_add(&c->recv, 0, data, size);

      /* Pre-check the parse so we can arm a metamorphic oracle on the
       * iobuf length invariant without re-implementing the API. */
      struct mg_http_message hm;
      int hlen = mg_http_parse((char *) c->recv.buf, c->recv.len, &hm);

      /* New call path: deliver at connection close. This forces
       * http_cb's CLOSE branch which recomputes message.len / body.len
       * from c->recv.len and feeds them into deliver_*_chunks and
       * mg_iobuf_del along a route MG_EV_READ harnesses never take. */
      if (c->pfn != NULL) {
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }

      /* Oracle: after the close-path delivery completed (if it did not
       * crash), the recv buffer must still satisfy len <= size (iobuf
       * invariant). A negative-size underflow in mg_iobuf_del would have
       * produced an absurdly large len. Guard on a sane parse so we do
       * not report false positives on inputs the library rejected. */
      if (hlen > 0 && c->recv.buf != NULL) {
        if (c->recv.len > c->recv.size) {
          fprintf(stderr,
                  "[oracle:iobuf_len_gt_size] recv.len=%lu recv.size=%lu\n",
                  (unsigned long) c->recv.len, (unsigned long) c->recv.size);
          abort();
        }
      }
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  /* -------------------------------------------------------------------
   * ROUTE 2: drive the SAME bytes through MG_EV_READ (the PoC's own
   * delivery path) on a fresh connection, so the recorded PoC still
   * reaches deliver_chunked_chunks -> mg_iobuf_del exactly as it does
   * in the reference harness. This keeps the anchor intact: on the
   * vulnerable build the PoC crashes here; on the fixed build this
   * runs and the fuzzer explores both routes.
   * ------------------------------------------------------------------- */
  {
    struct mg_tcpip_if mif2 = {.ip = 0x01020304,
                               .mask = 255,
                               .gw = 0x01010101,
                               .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr2;
    mg_mgr_init(&mgr2);
    mg_tcpip_init(&mgr2, &mif2);

    const char *url = "http://localhost:12345";
    struct mg_connection *c2 = mg_http_connect(&mgr2, url, fn, NULL);
    if (c2 != NULL) {
      mg_iobuf_add(&c2->recv, 0, data, size);
      if (c2->pfn != NULL) {
        c2->pfn(c2, MG_EV_READ, NULL, NULL);
      }
    }

    mg_mgr_free(&mgr2);
    mg_tcpip_free(&mif2);
  }

  /* -------------------------------------------------------------------
   * ROUTE 3: exercise mg_iobuf_del directly as a standalone primitive
   * (the shared H4 site), with an offset/len carved from the fuzz bytes
   * so the whole range is given to libFuzzer. No accepted harness drives
   * mg_iobuf_del with attacker-chosen ofs/len on an independently built
   * buffer. The function must never grow io.len; verify that invariant.
   * ------------------------------------------------------------------- */
  if (size >= 4) {
    struct mg_iobuf io;
    mg_iobuf_init(&io, 0, 64);
    /* Fill with the payload tail so there is real content to delete. */
    mg_iobuf_add(&io, 0, data + 4, size - 4);

    size_t before = io.len;
    /* Carve ofs/len from the first bytes; give libFuzzer the full range
     * (no clamping) so it can drive ofs+len past io.len. */
    size_t ofs = (size_t) data[0] | ((size_t) data[1] << 8);
    size_t len = (size_t) data[2] | ((size_t) data[3] << 8);

    mg_iobuf_del(&io, ofs, len);

    /* Oracle: a correct mg_iobuf_del can only shrink (or keep) the
     * buffer; it must never report or leave a length larger than before. */
    if (io.len > before) {
      fprintf(stderr,
              "[oracle:iobuf_del_grew] before=%lu after=%lu ofs=%lu len=%lu\n",
              (unsigned long) before, (unsigned long) io.len,
              (unsigned long) ofs, (unsigned long) len);
      abort();
    }
    if (io.len > io.size) {
      fprintf(stderr,
              "[oracle:iobuf_del_len_gt_size] len=%lu size=%lu\n",
              (unsigned long) io.len, (unsigned long) io.size);
      abort();
    }

    mg_iobuf_free(&io);
  }

  return 0;
}