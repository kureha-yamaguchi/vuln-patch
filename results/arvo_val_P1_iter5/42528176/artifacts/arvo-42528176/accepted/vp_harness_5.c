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

/* Minimal HTTP server callback: this exercises deliver_normal_chunks ->
 * mg_iobuf_del on the Content-Length (non-chunked) path, a different route
 * into the touched region than the chunked PoC. */
static void srv_fn(struct mg_connection *c, int ev, void *ev_data,
                   void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    struct mg_http_serve_opts opts = {.root_dir = "."};
    mg_http_serve_dir(c, hm, &opts);
  }
  (void) fn_data;
}

/*
 * ORACLE: mg_iobuf_del is the shared primitive named in H4. Any correct
 * implementation must guarantee that after a delete, the buffer length only
 * shrinks (never grows via underflow) and never exceeds its allocated size.
 * We run an independent probe of this invariant on a controlled iobuf whose
 * ofs/len fields are carved directly from the fuzz bytes (unclamped), so if a
 * fix suppressed the HTTP-path symptom but left the primitive able to underflow
 * for some ofs/len, this catches it without needing a sanitizer trap.
 */
static void oracle_iobuf_del(const uint8_t *data, size_t size) {
  if (size < 8) return;
  /* carve two length-ish fields */
  size_t ofs = (size_t) data[0] | ((size_t) data[1] << 8);
  size_t len = (size_t) data[2] | ((size_t) data[3] << 8);
  size_t payload = size - 4;

  struct mg_iobuf io;
  memset(&io, 0, sizeof(io));
  if (mg_iobuf_init(&io, 0, 64) == 0) return;
  if (mg_iobuf_add(&io, 0, data + 4, payload) == 0) {
    mg_iobuf_free(&io);
    return;
  }

  size_t before_len = io.len;
  size_t before_size = io.size;

  /* Feed the carved (possibly-oversized) ofs/len straight into the primitive. */
  mg_iobuf_del(&io, ofs, len);

  /* Invariant: delete must never make the buffer longer than it was, and
   * must never report a length larger than its allocation. A negative-size
   * underflow would manifest as len growing wildly. */
  if (io.len > before_len) {
    fprintf(stderr,
            "[oracle:iobuf_del_grow] del(ofs=%zu,len=%zu) grew len %zu -> %zu\n",
            ofs, len, before_len, io.len);
    abort();
  }
  if (io.len > io.size) {
    fprintf(stderr,
            "[oracle:iobuf_del_over] len %zu exceeds size %zu after del\n",
            io.len, io.size);
    abort();
  }
  (void) before_size;

  mg_iobuf_free(&io);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /* --- Route 1: oracle probe of the shared mg_iobuf_del primitive (H4) --- */
  oracle_iobuf_del(data, size);

  /* --- Route 2: drive the non-chunked (Content-Length) HTTP server path ---
   * Build a request scaffold that forces mg_is_chunked() false, so http_cb
   * dispatches to deliver_normal_chunks and then mg_iobuf_del(&c->recv, 0,
   * hm.message.len). We splice the fuzz bytes into the Content-Length value
   * and the body so the fuzzer can make message.len exceed recv.len.
   */
  {
    /* Carve a declared content-length token from the first fuzz bytes. */
    size_t clen = ((size_t) data[0]) | (size > 1 ? ((size_t) data[1] << 8) : 0);

    /* Body = remainder of fuzz input. */
    const uint8_t *body = data;
    size_t body_len = size;

    /* Assemble: request line + Content-Length header + CRLFCRLF + body. */
    char hdr[128];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "POST / HTTP/1.1\r\nContent-Length: %zu\r\n\r\n", clen);
    if (hlen < 0) hlen = 0;

    size_t total = (size_t) hlen + body_len;
    uint8_t *req = (uint8_t *) malloc(total ? total : 1);
    if (req != NULL) {
      memcpy(req, hdr, (size_t) hlen);
      if (body_len) memcpy(req + hlen, body, body_len);

      struct mg_mgr mgr;
      mg_mgr_init(&mgr);

      struct mg_connection *c =
          mg_http_connect(&mgr, "http://localhost:12345", srv_fn, NULL);
      if (c != NULL) {
        c->is_accepted = 1;  /* act like a server-accepted connection */
        c->is_client = 0;
        mg_iobuf_add(&c->recv, c->recv.len, req, total);
        /* Drive the HTTP state machine: READ path -> http_cb ->
         * deliver_normal_chunks -> mg_iobuf_del on the Content-Length body. */
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }

      mg_mgr_free(&mgr);
      free(req);
    }
  }

  /* --- Route 3: anchor on the chunked path so the recorded PoC is a valid
   * seed. Feed the raw fuzz bytes (same bytes-to-API mapping as the reference
   * harness) through a fresh connection; a "Transfer-Encoding: chunked"
   * request reaches deliver_chunked_chunks -> mg_iobuf_del. Kept last so the
   * new routes above run first on a fixed build. --- */
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);

    struct mg_connection *c =
        mg_http_connect(&mgr, "http://localhost:12345", srv_fn, NULL);
    if (c != NULL) {
      c->is_accepted = 1;
      c->is_client = 0;
      mg_iobuf_add(&c->recv, c->recv.len, data, size);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    mg_mgr_free(&mgr);
  }

  return 0;
}