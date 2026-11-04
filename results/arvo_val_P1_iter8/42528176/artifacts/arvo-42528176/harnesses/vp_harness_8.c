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

// Oracle: mg_iobuf_del must never leave io->len > io->size, and must never
// return a value that would correspond to a wrapped/negative move size.
// This is the same unchecked-offset assumption H5 is about: mg_iobuf_del is
// called by http_cb/deliver_chunked_chunks with hlen+processed that can
// exceed io->len. Any correct implementation must clamp ofs to len so that
// the internal memmove size (len - ofs - del) stays non-negative.
static void iobuf_del_oracle(size_t len, size_t size, size_t ofs,
                             size_t dellen) {
  struct mg_iobuf io;
  memset(&io, 0, sizeof(io));
  if (!mg_iobuf_resize(&io, size)) return;
  if (size > 0) io.len = (len <= size) ? len : size;

  size_t before_len = io.len;

  // Call the real helper directly with attacker-controlled offset/len.
  (void) mg_iobuf_del(&io, ofs, dellen);

  // Invariant 1: len must not grow and must never exceed allocated size.
  if (io.len > io.size) {
    fprintf(stderr,
            "[oracle:iobuf_del_len_gt_size] len=%zu size=%zu ofs=%zu "
            "del=%zu before=%zu\n",
            io.len, io.size, ofs, dellen, before_len);
    abort();
  }
  // Invariant 2: deletion can only shrink or keep len, never increase it.
  if (io.len > before_len) {
    fprintf(stderr,
            "[oracle:iobuf_del_grew] before=%zu after=%zu ofs=%zu del=%zu\n",
            before_len, io.len, ofs, dellen);
    abort();
  }

  mg_iobuf_free(&io);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  // --- NEW ROUTE: exercise mg_iobuf_del directly with carved offsets ---
  // Carve controlling fields from the first bytes, hand the full range to
  // the fuzzer (no clamping to "safe" values) so out-of-range offsets reach
  // the helper the same way deliver_chunked_chunks would.
  {
    // Use up to 4 bytes to synthesize len/size, and 4 bytes for ofs/del.
    size_t base = 0;
    for (size_t i = 0; i < 4 && i < size; i++) base = (base << 8) | data[i];
    size_t a = (size > 4) ? data[4] : 0;
    size_t b = (size > 5) ? data[5] : 0;
    size_t c = (size > 6) ? data[6] : 0;
    size_t d = (size > 7) ? data[7] : 0;

    // Buffer capacity kept small/bounded; offsets/lengths deliberately
    // allowed to exceed it so the unchecked-offset assumption is probed.
    size_t cap = (base % 64);
    size_t initlen = a;
    size_t ofs = (b << 8) | c;   // can far exceed cap/initlen
    size_t dellen = (d << 8) | c; // can far exceed cap/initlen

    iobuf_del_oracle(initlen, cap, ofs, dellen);

    // A few more mutated offset/len combinations from the same bytes.
    iobuf_del_oracle(cap, cap, ofs + 1, dellen);
    iobuf_del_oracle(cap ? cap : 1, cap ? cap : 1, cap, dellen);
    iobuf_del_oracle(initlen, cap, (size_t) -1, dellen);
    iobuf_del_oracle(initlen, cap, ofs, (size_t) -1);
  }

  // --- ANCHOR: feed PoC bytes to the HTTP path exactly like the reference
  // harness, so the recorded chunked PoC still drives deliver_chunked_chunks
  // (and through it, mg_iobuf_del) with the attacker-controlled processed
  // offset. Byte-to-API mapping is preserved verbatim. ---
  {
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *conn = mg_http_connect(&mgr, url, fn, NULL);
    if (conn != NULL) {
      mg_iobuf_add(&conn->recv, 0, data, size);
      conn->pfn(conn, MG_EV_READ, NULL, NULL);
      // Also drive the CLOSE path: forces http_cb's body.len subtraction and
      // another deliver_* + mg_iobuf_del pass on whatever remains buffered.
      if (conn->recv.buf != NULL && conn->recv.len > 0) {
        conn->pfn(conn, MG_EV_CLOSE, NULL, NULL);
      }
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}