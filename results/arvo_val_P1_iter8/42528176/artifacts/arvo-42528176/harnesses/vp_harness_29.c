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
  (void) c;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  // ---- Route 1 (ANCHOR): feed the raw PoC bytes exactly as the reference
  // harness does, so the recorded chunked PoC still reaches http_cb /
  // deliver_chunked_chunks. We allocate a connection via mg_alloc_conn and
  // seed c->recv ourselves, then invoke the HTTP processing callback directly,
  // avoiding mg_http_connect's mg_connect_resolved (the harness-induced SEGV).
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    struct mg_connection *c = mg_alloc_conn(&mgr);
    if (c != NULL) {
      c->mgr = &mgr;
      c->is_client = 0;
      c->is_accepted = 1;
      c->pfn = http_cb;
      c->pfn_data = NULL;
      mg_iobuf_add(&c->recv, c->recv.len, data, size);
      // Drive HTTP processing: enters http_cb -> mg_is_chunked ->
      // deliver_chunked_chunks (for the chunked PoC) or deliver_normal_chunks.
      c->pfn(c, MG_EV_READ, NULL, NULL);
      // Also exercise the MG_EV_CLOSE branch (H4-adjacent body.len math) that
      // leads into the same delivery helpers.
      if (c->recv.buf != NULL && c->recv.len > 0) {
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }
    }
    mg_mgr_free(&mgr);
  }

  // ---- Route 2 (H2): build a NON-chunked request container in the harness.
  // Request line + Content-Length: N (fuzzer-controlled, NOT clamped) + a
  // partial body spliced from the fuzz bytes. This forces http_cb to take the
  // else branch into deliver_normal_chunks where hlen/body-length arithmetic on
  // recv.len can underflow when Content-Length exceeds the buffered body.
  {
    // Carve a Content-Length value from the first bytes, give the full range.
    unsigned long clen = 0;
    size_t body_off = 0;
    if (size >= 4) {
      clen = ((unsigned long) data[0] << 24) | ((unsigned long) data[1] << 16) |
             ((unsigned long) data[2] << 8) | (unsigned long) data[3];
      body_off = 4;
    } else {
      clen = (unsigned long) size;
    }

    const uint8_t *body = data + body_off;
    size_t body_len = size - body_off;

    // Assemble: "GET / HTTP/1.0\r\nContent-Length: <clen>\r\n\r\n<body>"
    char header[128];
    int hn = mg_snprintf(header, sizeof(header),
                         "GET / HTTP/1.0\r\nContent-Length: %lu\r\n\r\n", clen);
    if (hn > 0 && (size_t) hn < sizeof(header)) {
      struct mg_mgr mgr;
      mg_mgr_init(&mgr);
      struct mg_connection *c = mg_alloc_conn(&mgr);
      if (c != NULL) {
        c->mgr = &mgr;
        c->is_client = 0;
        c->is_accepted = 1;
        c->pfn = http_cb;
        c->pfn_data = NULL;
        mg_iobuf_add(&c->recv, c->recv.len, header, (size_t) hn);
        mg_iobuf_add(&c->recv, c->recv.len, body, body_len);

        // Enter http_cb: parses headers, Content-Length > buffered body,
        // routes into deliver_normal_chunks.
        c->pfn(c, MG_EV_READ, NULL, NULL);

        // CLOSE branch: http_cb sets hm.message.len = recv.len and computes
        // hm.body.len via a subtraction that can underflow on a truncated
        // request; this re-enters deliver_normal_chunks with that length.
        if (c->recv.buf != NULL && c->recv.len > 0) {
          c->pfn(c, MG_EV_CLOSE, NULL, NULL);
        }
      }
      mg_mgr_free(&mgr);
    }
  }

  // ---- Oracle: cross-check the body-length arithmetic http_cb performs on
  // CLOSE against a correct relation. For any valid parse, body.ptr must lie
  // within [message.ptr, message.ptr + recv.len]; otherwise the subtraction
  // hm.message.len - (body.ptr - message.ptr) underflows to a huge size_t that
  // feeds deliver_* and mg_iobuf_del. A correct implementation never produces
  // body.ptr before message.ptr for a successfully parsed request.
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse((const char *) data, size, &hm);
    if (hlen > 0 && hm.body.ptr != NULL && hm.message.ptr != NULL) {
      if (hm.body.ptr < hm.message.ptr) {
        fprintf(stderr,
                "[oracle:body-before-message] body.ptr < message.ptr "
                "(diff=%ld) -> length subtraction underflows\n",
                (long) (hm.body.ptr - hm.message.ptr));
        abort();
      }
      // body.ptr must also not run past the end of the buffer we parsed.
      if (hm.body.ptr > (const char *) data + size) {
        fprintf(stderr,
                "[oracle:body-past-end] body.ptr beyond input buffer end\n");
        abort();
      }
    }
    mg_http_parse(NULL, 0, &hm);
  }

  return 0;
}