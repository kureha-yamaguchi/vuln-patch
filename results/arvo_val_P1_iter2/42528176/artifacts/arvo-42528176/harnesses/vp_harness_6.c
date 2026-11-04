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
  if (ev == MG_EV_HTTP_CHUNK) {
    // Exercise the chunk event path: touch the delivered chunk and look up
    // the Transfer-Encoding header, driving mg_http_get_header / mg_vcasecmp.
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
    struct mg_str *te = mg_http_get_header(hm, "Transfer-Encoding");
    if (te != NULL) mg_crc32(0, te->ptr, te->len);
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    struct mg_http_serve_opts opts = {.root_dir = "."};
    mg_http_serve_dir(c, hm, &opts);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";

  // ---- ROUTE 1: anchor. Same byte-to-API mapping as the reference harness:
  // feed (data, size) verbatim into the connection recv buffer, then drive
  // MG_EV_READ into http_cb -> deliver_chunked_chunks.
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c != NULL) {
    mg_iobuf_add(&c->recv, 0, data, size);
    c->pfn(c, MG_EV_READ, NULL, NULL);

    // ---- NEW ROUTE: drive MG_EV_CLOSE through the SAME connection, which
    // the reference harness never does. In http_cb, MG_EV_CLOSE takes the
    // branch that rewrites hm.message.len / hm.body.len from c->recv.len,
    // then re-enters deliver_chunked_chunks with different hlen/processed
    // relationships -- a distinct path into the negative-size region.
    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  // ---- NEW ROUTE 2: fresh connection, chunked re-entrancy. Feed the bytes
  // in two installments so that deliver_chunked_chunks runs against a
  // partially-processed recv buffer (processed != 0 path, buf/ofs arithmetic
  // exercised with pfn_data carrying a processed mark).
  struct mg_connection *c2 = mg_http_connect(&mgr, url, fn, NULL);
  if (c2 != NULL && size >= 2) {
    size_t half = size / 2;
    mg_iobuf_add(&c2->recv, 0, data, half);
    c2->pfn(c2, MG_EV_READ, NULL, NULL);
    // Append the remainder and drive READ again -> re-entrant chunk delivery.
    if (c2->recv.buf != NULL) {
      mg_iobuf_add(&c2->recv, c2->recv.len, data + half, size - half);
      c2->pfn(c2, MG_EV_READ, NULL, NULL);
    }
  }

  // ---- NEW ROUTE 3: independent exercise of mg_iobuf_del on a buffer
  // seeded with the fuzzed bytes, to probe the same iobuf resize/del
  // arithmetic (offset+len vs len) that deliver_chunked_chunks relies on,
  // without the http_cb wrapper. Oracle: deleting more than present must
  // never leave len underflowed (huge) -- a correct impl clamps.
  {
    struct mg_iobuf io;
    memset(&io, 0, sizeof(io));
    mg_iobuf_add(&io, 0, data, size);
    size_t before = io.len;
    // Derive an offset/len pair from the first bytes of the payload.
    size_t ofs = (size >= 1) ? (data[0] % (before + 1)) : 0;
    size_t del = (size >= 2) ? ((size_t) data[1] * 7u) : 1u;
    mg_iobuf_del(&io, ofs, del);
    if (io.len > before) {
      fprintf(stderr,
              "[oracle:iobuf_del_underflow] len grew after delete: "
              "before=%zu after=%zu ofs=%zu del=%zu\n",
              before, io.len, ofs, del);
      abort();
    }
    mg_iobuf_free(&io);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}