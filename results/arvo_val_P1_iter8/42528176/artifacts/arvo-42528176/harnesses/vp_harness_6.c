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

  if (size < 8) return 0;

  // ---- Carve controlling fields for the DIRECT mg_iobuf_del route (H5) ----
  // First 4 bytes: ofs (offset into buffer, attacker-controlled, unclamped)
  // Next 4 bytes:  del length (attacker-controlled, unclamped)
  // Remainder:     payload we stuff into a real iobuf via mg_iobuf_add.
  size_t ofs = (size_t) data[0] | ((size_t) data[1] << 8) |
               ((size_t) data[2] << 16) | ((size_t) data[3] << 24);
  size_t del = (size_t) data[4] | ((size_t) data[5] << 8) |
               ((size_t) data[6] << 16) | ((size_t) data[7] << 24);

  const uint8_t *payload = data + 8;
  size_t plen = size - 8;

  // Build a real iobuf the same way the library owns one.
  struct mg_iobuf io;
  memset(&io, 0, sizeof(io));
  mg_iobuf_init(&io, 0, 256);
  mg_iobuf_add(&io, 0, payload, plen);

  size_t old_len = io.len;

  // ---- ROUTE 1: drive mg_iobuf_del directly with out-of-range offsets ----
  // This is the helper named in H5. We hand it the raw carved ofs/del so the
  // fuzzer can push ofs past io.len and del past the remaining bytes, exactly
  // the arithmetic that underflows when called from deliver_chunked_chunks.
  size_t new_len = mg_iobuf_del(&io, ofs, del);

  // ---- ORACLE: mg_iobuf_del must never grow the buffer, and when the
  // offset is in range it must remove exactly min(del, old_len-ofs) bytes.
  // Any correct implementation satisfies this; a version that computes a
  // wrapped/negative size (the root cause) will violate it instead of or in
  // addition to tripping the sanitizer.
  if (new_len > old_len) {
    fprintf(stderr,
            "[oracle:iobuf_del_grow] del grew buffer: old=%zu new=%zu "
            "ofs=%zu del=%zu\n",
            old_len, new_len, ofs, del);
    abort();
  }
  if (ofs <= old_len) {
    size_t avail = old_len - ofs;
    size_t expect_removed = del < avail ? del : avail;
    size_t expect_len = old_len - expect_removed;
    if (new_len != expect_len) {
      fprintf(stderr,
              "[oracle:iobuf_del_len] wrong length after del: got=%zu "
              "expect=%zu old=%zu ofs=%zu del=%zu\n",
              new_len, expect_len, old_len, ofs, del);
      abort();
    }
  }

  mg_iobuf_free(&io);

  // ---- ROUTE 2 (anchor): drive the chunked HTTP path so the same input also
  // reaches deliver_chunked_chunks -> mg_iobuf_del through the real callback.
  // We splice the fuzz payload into a minimal chunked request container so the
  // fuzzer starts inside the right dialect; its mutations vary the chunk body.
  if (plen > 0) {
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
      // Fixed header bytes that force the chunked delivery branch, then the
      // fuzzed payload as the chunk area. mg_iobuf_add copies, so payload is
      // not aliased.
      static const char hdr[] =
          "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
      mg_iobuf_add(&c->recv, c->recv.len, hdr, sizeof(hdr) - 1);
      mg_iobuf_add(&c->recv, c->recv.len, payload, plen);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}