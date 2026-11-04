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

  /* ---------------------------------------------------------------
   * NEW ROUTE 1: exercise mg_str_n + mg_unhexn (uncovered functions)
   * on the carved chunk-size field, the same primitives getchunk uses.
   * This drives the fuzz bytes through the hex-length parser directly
   * and lets the fuzzer discover mis-parse/overflow in mg_unhexn.
   * ------------------------------------------------------------- */
  {
    /* interpret leading bytes (up to the first \r or \n) as a chunk
       hex-length field, exactly how getchunk reads HEXNUM before CRLF */
    size_t hn = 0;
    while (hn < size && data[hn] != '\r' && data[hn] != '\n' &&
           hn < 32) hn++;
    struct mg_str hs = mg_str_n((const char *) data, hn);
    unsigned long parsed = mg_unhexn(hs.ptr, hs.len);

    /* ORACLE: mg_unhexn over N hex digits must never exceed the value
       implied by N*4 bits.  For any valid implementation, a parse of
       <= 15 hex digits fits in 60 bits.  If it ever returns something
       larger than 16^len - 1 (when len<=16), the parser overran. */
    if (hs.len > 0 && hs.len <= 15) {
      unsigned long cap = 1UL;
      size_t i;
      int overflow = 0;
      for (i = 0; i < hs.len; i++) {
        if (cap > (~0UL >> 4)) { overflow = 1; break; }
        cap <<= 4;
      }
      if (!overflow && parsed >= cap) {
        /* only flag if all consumed chars were real hex digits */
        int allhex = 1;
        for (i = 0; i < hs.len; i++) {
          char ch = hs.ptr[i];
          if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                (ch >= 'A' && ch <= 'F'))) { allhex = 0; break; }
        }
        if (allhex) {
          fprintf(stderr,
                  "[oracle:unhexn-overflow] parsed=%lu exceeds cap for %u hex digits\n",
                  parsed, (unsigned) hs.len);
          abort();
        }
      }
    }
  }

  /* ---------------------------------------------------------------
   * NEW ROUTE 2: exercise mg_iobuf_del through its REAL contract
   * (ofs <= len, del <= len - ofs) on a properly-constructed iobuf,
   * and assert the post-condition every correct caller relies on:
   * after del, io->len == old_len - del, and io->len never grows.
   * We derive ofs/del from the fuzz bytes but CLAMP to the valid
   * contract range so this is legitimate use, not misuse.
   * ------------------------------------------------------------- */
  {
    struct mg_iobuf io;
    memset(&io, 0, sizeof(io));
    /* build a real buffer owned by the library's allocator */
    mg_iobuf_add(&io, 0, data, size);
    if (io.buf != NULL && io.len == size) {
      size_t oldlen = io.len;
      /* carve ofs and del from the input, clamp into the valid domain */
      size_t ofs = (size_t) data[0] % (oldlen + 1);
      size_t maxdel = oldlen - ofs;
      size_t del = maxdel == 0 ? 0 : ((size_t) data[size - 1] % (maxdel + 1));
      size_t ret = mg_iobuf_del(&io, ofs, del);
      /* ORACLE: within-contract deletion must shrink len by exactly del */
      if (io.len != oldlen - del) {
        fprintf(stderr,
                "[oracle:iobuf-del-len] len=%zu expected=%zu (old=%zu del=%zu)\n",
                io.len, oldlen - del, oldlen, del);
        abort();
      }
      /* len must never grow */
      if (io.len > oldlen) {
        fprintf(stderr, "[oracle:iobuf-del-grow] len grew %zu->%zu\n",
                oldlen, io.len);
        abort();
      }
      (void) ret;
    }
    /* free the buffer we own here */
    mg_iobuf_free(&io);
  }

  /* ---------------------------------------------------------------
   * ANCHOR: drive the PoC bytes through the real http_cb path,
   * keeping the reference harness's byte-to-API mapping EXACTLY.
   * This reaches deliver_chunked_chunks / mg_iobuf_del as the
   * recorded PoC does.  Kept last so that on the FIXED build the
   * new routes above still get fully explored.
   * ------------------------------------------------------------- */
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
      mg_iobuf_add(&c->recv, 0, data, size);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}