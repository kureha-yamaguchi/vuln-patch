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
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_http_reply(c, 200, "", "%.*s", (int) hm->uri.len, hm->uri.ptr);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  /* -------------------------------------------------------------------
   * ROUTE 1 (new): direct metamorphic interrogation of mg_iobuf_del,
   * the shared primitive named in H4. Any correct implementation MUST
   * satisfy: deleting ofs..ofs+len shrinks len by exactly the clamped
   * amount, and never grows the buffer, and never yields len > old len.
   * We carve an offset and a delete-length from the first bytes and
   * hand mg_iobuf_del the WHOLE range (no clamping) so the fuzzer can
   * drive ofs+len past buf->len — the underflow condition for H4.
   * ----------------------------------------------------------------- */
  {
    struct mg_iobuf io;
    mg_iobuf_init(&io, 0, 0);
    /* seed buffer content from the payload */
    size_t seedlen = size > 4 ? size - 4 : 0;
    mg_iobuf_add(&io, 0, data + (size - seedlen), seedlen);

    /* carve controlling fields from the first 4 bytes */
    size_t ofs = (size_t) data[0] | ((size_t) data[1] << 8);
    size_t del = (size_t) data[2] | ((size_t) data[3 % size] << 8);
    /* occasionally scale into the underflow-prone range relative to len */
    if (data[0] & 1) ofs = io.len + ofs;      /* ofs beyond buffer */
    if (data[1] & 1) del = io.len + del;      /* del larger than remaining */

    size_t before = io.len;
    size_t ret = mg_iobuf_del(&io, ofs, del);
    size_t after = io.len;

    /* Oracle: a correct delete never makes the buffer longer, and the
     * number of bytes removed (before-after) must equal the clamped
     * delete count (min(del, before-min(ofs,before))). */
    if (after > before) {
      fprintf(stderr, "[oracle:iobuf_del_grow] buffer grew %zu->%zu "
                      "(ofs=%zu del=%zu)\n", before, after, ofs, del);
      abort();
    }
    {
      size_t eff_ofs = ofs < before ? ofs : before;
      size_t avail = before - eff_ofs;
      size_t expect_removed = del < avail ? del : avail;
      size_t actual_removed = before - after;
      if (actual_removed != expect_removed) {
        fprintf(stderr, "[oracle:iobuf_del_count] removed=%zu expected=%zu "
                        "(before=%zu ofs=%zu del=%zu)\n",
                actual_removed, expect_removed, before, ofs, del);
        abort();
      }
    }
    (void) ret;
    mg_iobuf_free(&io);
  }

  /* -------------------------------------------------------------------
   * ROUTE 2 (new entry point): mg_http_listen server path. The accepted
   * harnesses reach http_cb via mg_http_connect (client side). Here we
   * stand up a LISTENING http server and then synthesize an accepted
   * connection whose recv iobuf is loaded with the PoC bytes, so the
   * server-side read handler runs. This drives the SAME bytes into the
   * region through a different public API and a different pfn wiring.
   *
   * CRITICAL: keep the reference harness's byte-to-API mapping for the
   * PoC: the full (data,size) buffer is loaded verbatim into c->recv and
   * the read callback fired, exactly as the reference does.
   * ----------------------------------------------------------------- */
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);

    struct mg_connection *lc =
        mg_http_listen(&mgr, "http://0.0.0.0:0", srv_fn, NULL);
    if (lc != NULL) {
      /* Allocate a child connection the way mongoose does for an accept,
       * then mark it accepted and attach the listener's http pfn so the
       * server-side delivery path (http_cb) is taken. */
      struct mg_connection *c =
          (struct mg_connection *) calloc(1, sizeof(*c));
      if (c != NULL) {
        c->mgr = &mgr;
        c->is_accepted = 1;
        c->is_client = 0;
        c->pfn = lc->pfn;          /* http_cb, as set by mg_http_listen */
        c->pfn_data = lc->pfn_data;
        c->fn = lc->fn;
        c->fn_data = lc->fn_data;
        mg_iobuf_init(&c->recv, 0, 0);
        mg_iobuf_init(&c->send, 0, 0);

        /* Load the PoC bytes verbatim — same mapping as reference. */
        mg_iobuf_add(&c->recv, 0, data, size);

        /* Fire the server-side read handler: runs mg_http_parse,
         * mg_is_chunked, deliver_chunked_chunks / deliver_normal_chunks,
         * and the mg_iobuf_del(&c->recv, 0, hm.message.len) in http_cb. */
        if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);

        /* Second feed exercises the re-entrant / accumulated pfn_data
         * path (processed carried across reads) for the same bytes. */
        if (c->recv.buf != NULL && c->recv.len > 0 && c->pfn != NULL) {
          c->pfn(c, MG_EV_CLOSE, NULL, NULL);
        }

        mg_iobuf_free(&c->recv);
        mg_iobuf_free(&c->send);
        free(c);
      }
    }

    mg_mgr_free(&mgr);
  }

  /* -------------------------------------------------------------------
   * ROUTE 3: non-chunked delivery sibling. Build a container that forces
   * the deliver_normal_chunks branch (Content-Length based) and splice
   * the fuzz bytes into the body so the length-trust flaw manifests in
   * the symmetric helper that shares mg_iobuf_del.
   * ----------------------------------------------------------------- */
  {
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    struct mg_connection *c =
        mg_http_connect(&mgr, "http://localhost:12345", srv_fn, NULL);
    if (c != NULL) {
      /* Emit a fixed header shell that parses, then splice fuzz bytes. */
      static const char hdr[] =
          "GET / HTTP/1.0\r\nContent-Length: 65535\r\n\r\n";
      mg_iobuf_add(&c->recv, 0, hdr, sizeof(hdr) - 1);
      mg_iobuf_add(&c->recv, c->recv.len, data, size);
      c->is_client = 0;  /* treat as inbound so MSG path proceeds */
      if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);
    }
    mg_mgr_free(&mgr);
  }

  return 0;
}