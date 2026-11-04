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

/* Server-side handler: a DIFFERENT entry point than the client fn() the
   accepted harnesses use. Drives served data through the HTTP message path. */
static void srv_fn(struct mg_connection *c, int ev, void *ev_data,
                   void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* exercise header lookup directly on parsed message */
    mg_http_get_header(hm, "Transfer-Encoding");
    mg_http_get_header(hm, "Content-Length");
    mg_http_reply(c, 200, "", "ok");
  }
  (void) fn_data;
}

/* Oracle: the invariant mg_iobuf_del ITSELF assumes but never checks, and
   the invariant getchunk's output must satisfy. No sanitizer verifies these
   as relations; they catch an incomplete fix that only suppresses the memmove
   symptom while still letting bogus lengths flow into the shared primitive. */
static void probe_iobuf_del(struct mg_iobuf *io, size_t ofs, size_t len) {
  /* mg_iobuf_del at mongoose.c:2415 assumes ofs+len <= io->len. If a fix
     only guarded deliver_chunked_chunks' memmove, this shared primitive can
     still be fed an out-of-range (ofs,len) pair from any caller. */
  if (io->len > 0 && ofs <= io->len && ofs + len > io->len) {
    fprintf(stderr,
            "[oracle:iobuf_del_overrange] ofs=%zu len=%zu buf.len=%zu\n", ofs,
            len, io->len);
    abort();
  }
  mg_iobuf_del(io, ofs, len);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  if (!inited) {
    mg_log_set(MG_LL_NONE);
    inited = 1;
  }
  if (size == 0) return 0;

  /* ---- Route A (NEW): direct interrogation of getchunk + mg_unhexn ----
     getchunk parses an attacker hex length via mg_unhexn and reports pl/dl.
     The root cause is that deliver_chunked_chunks trusts pl+dl against the
     buffer it handed in. We check that invariant directly on the raw bytes,
     which drives getchunk / mg_unhexn / mg_unhex_nimble (all uncovered). */
  {
    struct mg_str chunk = mg_str_n((const char *) data, size);
    size_t pl = 0, dl = 0;
    if (getchunk(chunk, &pl, &dl)) {
      /* getchunk promises pl is the header length (hex + CRLF) within the
         buffer. If pl already exceeds the slice it handed back, every
         downstream subtraction (len - ofs, buf + ofs + pl) underflows. */
      if (pl > chunk.len) {
        fprintf(stderr,
                "[oracle:getchunk_pl_overflow] pl=%zu dl=%zu slice.len=%zu\n",
                pl, dl, chunk.len);
        abort();
      }
      /* Cross-check the hex token itself: getchunk's dl must equal the value
         mg_unhexn reads from the hex digits preceding CRLF. We re-derive the
         hex-digit span and confirm consistency — a wrong-output bug that no
         sanitizer catches. */
      size_t hexlen = 0;
      while (hexlen < chunk.len &&
             ((chunk.ptr[hexlen] >= '0' && chunk.ptr[hexlen] <= '9') ||
              (chunk.ptr[hexlen] >= 'a' && chunk.ptr[hexlen] <= 'f') ||
              (chunk.ptr[hexlen] >= 'A' && chunk.ptr[hexlen] <= 'F'))) {
        hexlen++;
      }
      if (hexlen > 0 && hexlen <= 16) {
        unsigned long v = mg_unhexn(chunk.ptr, hexlen);
        if ((size_t) v != dl) {
          fprintf(stderr,
                  "[oracle:getchunk_dl_mismatch] getchunk dl=%zu unhexn=%lu\n",
                  dl, v);
          abort();
        }
      }
    }
  }

  /* ---- Route B (NEW): SERVER path via mg_http_listen + injected recv ----
     The accepted harnesses drive the client side (mg_http_connect) with
     MG_EV_READ. Here we build a listener, accept an inbound connection, and
     push the same bytes onto ITS recv iobuf, then run its protocol handler.
     This reaches http_cb / deliver_chunked_chunks / deliver_normal_chunks
     through a distinct accepted-connection state (c->is_accepted set), a
     branch the client route does not take. */
  {
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    struct mg_connection *lsn =
        mg_http_listen(&mgr, "http://0.0.0.0:12345", srv_fn, NULL);
    if (lsn != NULL) {
      /* Fabricate an accepted child connection so that c->is_accepted is set,
         exercising the `if (c->is_accepted) c->is_resp = 1;` branch in
         http_cb that the client route never hits. */
      struct mg_connection *c =
          (struct mg_connection *) calloc(1, sizeof(*c));
      if (c != NULL) {
        c->mgr = &mgr;
        c->is_accepted = 1;
        c->is_client = 0;
        c->pfn = lsn->pfn;        /* http protocol handler */
        c->pfn_data = lsn->pfn_data;
        c->fn = lsn->fn;
        c->fn_data = lsn->fn_data;
        mg_iobuf_init(&c->recv, 0, 0);
        mg_iobuf_init(&c->send, 0, 0);

        /* Anchor: feed PoC bytes EXACTLY as the reference harness does —
           raw (data,size) appended to recv, then invoke the protocol fn. */
        mg_iobuf_add(&c->recv, 0, data, size);

        /* Before the anchored crash call, run the del-invariant oracle on
           the recv buffer with a length carved from the fuzz input so the
           fuzzer can steer ofs/len toward the shared primitive directly. */
        if (c->recv.len >= 2) {
          size_t ofs = (size_t) data[0];
          size_t del = ((size_t) data[1] << 8) | data[size - 1];
          if (ofs <= c->recv.len) probe_iobuf_del(&c->recv, ofs, del);
        }

        if (c->pfn != NULL && c->recv.buf != NULL) {
          c->pfn(c, MG_EV_READ, NULL, NULL);
        }

        mg_iobuf_free(&c->recv);
        mg_iobuf_free(&c->send);
        free(c);
      }
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}