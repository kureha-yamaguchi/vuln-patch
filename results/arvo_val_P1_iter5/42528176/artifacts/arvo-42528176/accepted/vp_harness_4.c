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

/* MG_EV_HTTP_MSG handler: exercise header lookup inside the delivered message,
   touching mg_http_get_header (a region function not yet exercised). */
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Drive untrusted length fields through header-based inspection. */
    struct mg_str *cl = mg_http_get_header(hm, "Content-Length");
    if (cl != NULL) mg_crc32(0, cl->ptr, cl->len);
    mg_crc32(0, hm->body.ptr, hm->body.len);
    mg_crc32(0, hm->message.ptr, hm->message.len);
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

  /* ---- Route A (anchor): same byte-to-API mapping as reference harness,
     but driven into http_cb's NON-chunked / inconsistent-length tail and the
     MG_EV_CLOSE recompute path (H3). We feed the WHOLE PoC via recv, then
     fire MG_EV_READ to let the parse + deliver happen just like the reference
     harness, so the recorded PoC still reaches the anchored call. ---- */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      /* Exact same splice as reference: raw bytes into recv at offset 0. */
      mg_iobuf_add(&c->recv, 0, data, size);
      /* Primary drive: MG_EV_READ -> http_cb -> deliver_* -> mg_iobuf_del. */
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  }

  /* ---- Route B (new route for H3): same PoC bytes, but delivered to the
     MG_EV_CLOSE branch of http_cb. That branch recomputes
         hm.message.len = c->recv.len;
         hm.body.len = hm.message.len - (hm.body.ptr - hm.message.ptr);
     from the parse result and then runs deliver_normal_chunks /
     mg_iobuf_del(&c->recv, 0, hm.message.len) with these untrusted,
     recomputed lengths. No accepted harness drives MG_EV_CLOSE, so this opens
     a distinct entry path into the touched code. We carve a small flag from
     the first byte to also exercise a request whose header boundary / body
     length is attacker-shaped before close. ---- */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      /* Build a container that is a complete parseable request header block
         so mg_http_parse returns hlen>0, then splice the fuzz bytes as the
         body region whose length is inconsistent with recv.len.  We emit the
         fixed header magic and let the fuzzer own the body/trailer. */
      static const char hdr[] =
          "GET / HTTP/1.1\r\nContent-Length:4294967295\r\n\r\n";
      size_t hl = sizeof(hdr) - 1;
      mg_iobuf_add(&c->recv, 0, hdr, hl);
      mg_iobuf_add(&c->recv, c->recv.len, data, size);
      /* Deliver via the close path so message.len/body.len are recomputed
         from recv.len, then feed into deliver_normal_chunks + mg_iobuf_del. */
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  /* ---- Route C (new route): drive the raw fuzz bytes themselves straight
     into the MG_EV_CLOSE recompute with no synthetic header, so body.ptr can
     land anywhere relative to message.ptr and the pointer-difference in
     hm.body.len underflows into a huge size_t feeding mg_iobuf_del. ---- */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, 0, data, size);
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);

  return 0;
}