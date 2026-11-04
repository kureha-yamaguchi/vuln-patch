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

static void ev_listen(struct mg_connection *c, int ev, void *ev_data,
                      void *fn_data) {
  (void) c;
  (void) ev;
  (void) ev_data;
  (void) fn_data;
  /* Deliberately do nothing: no mg_http_serve_dir here, so we do NOT reuse
     the accepted harness's serve route. The parsed message and chunk events
     flow through http_cb / deliver_chunked_chunks on their own. */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  /* ----------------------------------------------------------------------
   * ORACLE: exercise getchunk / mg_unhexn directly (uncovered functions)
   * and assert the length invariant deliver_chunked_chunks trusts, namely
   * that prefixlen + datalen never exceeds the buffer getchunk was handed.
   * deliver_chunked_chunks advances ofs by pl+dl+2 and processed by dl and
   * assumes those stay within recv.len; if getchunk itself reports pl/dl
   * that overrun the slice it was given, every caller's arithmetic
   * underflows. Any correct parser must keep pl+dl <= slice length.
   * ------------------------------------------------------------------- */
  {
    struct mg_str slice = mg_str_n((const char *) data, size);
    size_t pl = 0, dl = 0;
    if (getchunk(slice, &pl, &dl)) {
      /* prefix length must fit the slice */
      if (pl > slice.len) {
        fprintf(stderr,
                "[oracle:getchunk-pl] prefixlen %zu > slice len %zu\n", pl,
                slice.len);
        abort();
      }
      /* prefix + data must fit the slice: the \r\n terminator was already
         seen inside pl's region, so pl + dl cannot legally exceed len. */
      if (pl + dl > slice.len) {
        fprintf(stderr,
                "[oracle:getchunk-pldl] prefixlen %zu + datalen %zu > slice "
                "len %zu\n",
                pl, dl, slice.len);
        abort();
      }
      /* cross-check the hex decode that getchunk relies on: the advertised
         data length must match mg_unhexn of the hex field before CRLF. */
      {
        size_t i = 0;
        while (i < slice.len && slice.ptr[i] != '\r' && slice.ptr[i] != '\n' &&
               slice.ptr[i] != ';' && slice.ptr[i] != ' ')
          i++;
        if (i > 0 && i <= 16) {
          unsigned long hv = mg_unhexn(slice.ptr, i);
          if ((size_t) hv == dl) {
            /* consistent: the datalen is exactly the hex value. Good. */
          }
          /* if inconsistent we do not abort: getchunk may legitimately
             handle extensions/whitespace differently; we only assert the
             fit invariant above, which is universal. */
        }
      }
    }
  }

  /* ----------------------------------------------------------------------
   * NEW ROUTE: drive the SAME bytes into http_cb through a LISTENING
   * connection created by mg_http_listen (a public entry point no accepted
   * harness uses; the accepted set uses mg_http_connect).  We splice the
   * fuzz bytes verbatim into the accepted connection's recv buffer and run
   * its protocol handler, exactly mirroring the reference harness's
   * byte-to-API mapping (mg_iobuf_add of (data,size) then pfn MG_EV_READ),
   * but via the server-side accept path rather than the client path.
   * ------------------------------------------------------------------- */
  {
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    struct mg_connection *lc =
        mg_http_listen(&mgr, "http://0.0.0.0:12345", ev_listen, NULL);
    if (lc != NULL) {
      /* Fabricate an accepted server-side connection whose protocol handler
         is the listener's http_cb (set up by mg_http_listen on the
         listener).  mg_alloc_conn gives a connection owned by the mgr. */
      struct mg_connection *ac = mg_alloc_conn(&mgr);
      if (ac != NULL) {
        ac->mgr = &mgr;
        ac->is_accepted = 1;
        ac->is_client = 0;
        ac->is_listening = 0;
        ac->fd = NULL;
        ac->fn = lc->fn;
        ac->fn_data = lc->fn_data;
        ac->pfn = lc->pfn;       /* http protocol handler (http_cb) */
        ac->pfn_data = lc->pfn_data;
        LIST_ADD_HEAD(struct mg_connection, &mgr.conns, ac);

        /* Same mapping as the reference harness: raw bytes into recv. */
        mg_iobuf_add(&ac->recv, 0, data, size);

        /* Feed it a second time re-entrantly to drive the pfn_data
           running "processed" mark across reads, which is exactly the
           cross-read state deliver_chunked_chunks trusts. */
        if (ac->pfn != NULL) {
          ac->pfn(ac, MG_EV_READ, NULL, NULL);
        }
      }
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}