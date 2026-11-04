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

// User handler that exercises the parsed chunked state on the way through.
// Importantly, during MG_EV_HTTP_CHUNK we can inspect hm->chunk, which is the
// slice deliver_chunked_chunks computes from (processed, dl). If the chunk
// slice length underflows (negative-size root cause), chunk.len will be
// absurdly large relative to the recv buffer — an oracle catches that.
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    // ORACLE: the delivered chunk slice must lie entirely within the current
    // receive buffer. A negative-size / underflow in deliver_chunked_chunks
    // produces a chunk.ptr or chunk.len outside the buffer bounds. No
    // sanitizer flags a merely-inconsistent (but not-yet-dereferenced) slice;
    // this check does.
    if (hm->chunk.ptr != NULL && c->recv.buf != NULL) {
      const char *bstart = (const char *) c->recv.buf;
      const char *bend = bstart + c->recv.len;
      const char *cstart = hm->chunk.ptr;
      const char *cend = cstart + hm->chunk.len;
      if (cstart < bstart || cend > bend || cend < cstart) {
        fprintf(stderr,
                "[oracle:chunk-oob] chunk slice [%p..%p) escapes recv buffer "
                "[%p..%p) len=%lu recvlen=%lu\n",
                (void *) cstart, (void *) cend, (void *) bstart, (void *) bend,
                (unsigned long) hm->chunk.len, (unsigned long) c->recv.len);
        abort();
      }
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    // ORACLE: body length may never exceed message length, which may never
    // exceed the receive buffer. Any of these implies an integer underflow
    // in the chunk accounting (the same root cause as the reported
    // negative-size memmove).
    if (hm->message.ptr != NULL) {
      if (hm->body.len > hm->message.len) {
        fprintf(stderr,
                "[oracle:body>msg] body.len=%lu > message.len=%lu\n",
                (unsigned long) hm->body.len,
                (unsigned long) hm->message.len);
        abort();
      }
      if (c->recv.buf != NULL && hm->message.len > c->recv.len + 64) {
        fprintf(stderr,
                "[oracle:msg>recv] message.len=%lu >> recv.len=%lu\n",
                (unsigned long) hm->message.len,
                (unsigned long) c->recv.len);
        abort();
      }
    }
    mg_http_serve_dir(c, hm, &opts);
  }
  (void) fn_data;
}

// Feed the connection one byte-slice at a time, re-entering the state machine.
// This drives deliver_chunked_chunks across multiple MG_EV_READ deliveries,
// which is precisely the "processed <= len" partial-chunk accumulation path
// the reported underflow lives in.
static void feed_slices(struct mg_mgr *mgr, const uint8_t *data, size_t size,
                        size_t chunksz) {
  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(mgr, url, fn, NULL);
  if (c == NULL) return;
  if (chunksz == 0) chunksz = size ? size : 1;
  size_t off = 0;
  while (off < size) {
    size_t n = size - off;
    if (n > chunksz) n = chunksz;
    mg_iobuf_add(&c->recv, c->recv.len, data + off, n);
    c->pfn(c, MG_EV_READ, NULL, NULL);
    off += n;
  }
  // Also exercise the MG_EV_CLOSE delivery path (content-length-less close).
  c->pfn(c, MG_EV_CLOSE, NULL, NULL);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  // ---- EXPLORE BEFORE ANCHOR ----
  // Drive the parse / header / chunk helpers on the same bytes first, so
  // function coverage of the chunked-parsing region is reached even on a
  // build where the anchored crash still fires immediately.
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse((const char *) data, size, &hm);
    if (hlen > 0) {
      // Touch header lookup / case comparisons (mg_http_get_header,
      // mg_vcasecmp, mg_ncasecmp) that mg_is_chunked uses internally.
      struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");
      if (te != NULL) {
        struct mg_str chunked = mg_str_n("chunked", 7);
        (void) mg_vcasecmp(te, "chunked");
        (void) mg_strcmp(*te, chunked);
      }
      (void) mg_http_get_header(&hm, "Content-Length");
      // Exercise hex parsing (getchunk uses mg_unhexn) directly on the body.
      if (hm.body.ptr != NULL && hm.body.len > 0) {
        size_t n = hm.body.len > 16 ? 16 : hm.body.len;
        (void) mg_unhexn(hm.body.ptr, n);
      }
      for (size_t i = 0; i < sizeof(hm.headers) / sizeof(hm.headers[0]); i++) {
        struct mg_str *k = &hm.headers[i].name, *v = &hm.headers[i].value;
        mg_crc32(0, k->ptr, k->len);
        mg_crc32(0, v->ptr, v->len);
      }
    }
    mg_http_parse(NULL, 0, &hm);
  }

  // ---- ANCHOR: drive bytes into http_cb -> deliver_chunked_chunks ----
  // Mode A: single-shot delivery (matches the reference harness mapping:
  // whole (data,size) appended to recv, then MG_EV_READ).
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

  // Mode B: SIBLING path — deliver the same bytes split across multiple
  // MG_EV_READ events. This re-enters deliver_chunked_chunks with
  // partially-processed chunk state (the processed/buf -= dl re-entrancy
  // arithmetic), a path the single-shot delivery never reaches, and where
  // the negative-size underflow is most likely to generalise.
  if (size >= 2) {
    size_t chunksz = (size_t) data[0] + 1;  // 1..256, carved from input
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    feed_slices(&mgr, data, size, chunksz);

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}