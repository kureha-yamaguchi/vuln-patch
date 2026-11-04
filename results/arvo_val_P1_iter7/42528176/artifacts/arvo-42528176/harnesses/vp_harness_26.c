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

/*
 * H6: mg_iobuf_resize.
 *
 * Route: drive a chunked HTTP body whose declared chunk size is large and
 * whose data is delivered in fragments across multiple MG_EV_READ events.
 * deliver_chunked_chunks accumulates `processed` into c->pfn_data between
 * reads; subsequent mg_iobuf_add (and the memmove inside the delivery loop)
 * grows the recv buffer, calling mg_iobuf_resize with sizes derived from the
 * attacker-controlled chunk framing. If `hlen + processed` / `del` / the
 * declared size underflow, mg_iobuf_resize is asked for a near-SIZE_MAX
 * allocation -- the same unbounded-length assumption as the crash.
 *
 * Unlike the earlier chunked harness, this one delivers the body in SEVERAL
 * reads (re-entrant / fragmented delivery), so the pfn_data accumulation and
 * the resize-on-growth path are exercised, not a single one-shot read.
 *
 * We keep the PoC bytes-to-API mapping: the fuzz bytes are the raw HTTP
 * request bytes added to c->recv and fed to c->pfn(MG_EV_READ). We also build
 * a guaranteed-chunked container so the fuzzer starts inside the right
 * dialect, splicing fuzz bytes into the chunk-size field and chunk data.
 */

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
  (void) fn_data;
}

/* Make a connection whose pfn is http_cb, without touching the socket /
 * polling machinery that pulls in mg_send / mg_mgr_poll / mg_open_listener. */
static struct mg_connection *make_http_conn(struct mg_mgr *mgr) {
  struct mg_connection *c = mg_alloc_conn(mgr);
  if (c == NULL) return NULL;
  c->mgr = mgr;
  c->is_client = 1;
  c->fd = (void *) (size_t) -1;  /* no real socket */
  /* http_cb is installed by mg_http_connect/listen normally; attach the
   * HTTP protocol handler directly so MG_EV_READ drives deliver_* helpers. */
  mg_http_connect(mgr, "http://localhost:1", fn, NULL);  /* sets up proto */
  /* Fall back: directly set the pfn used for HTTP processing. */
  c->pfn = http_cb;
  c->pfn_data = NULL;
  /* link into mgr->conns so mg_mgr_free can clean up */
  c->next = mgr->conns;
  mgr->conns = c;
  return c;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  /* --- Build a chunked request container and splice fuzz bytes in. --- */
  /* Carve a hex chunk-size field explicitly from the first bytes so the
   * fuzzer owns it fully (no clamping to a "safe" value). */
  size_t off = 0;
  /* Up to 8 bytes become the hex size field verbatim (filtered to printable
   * so getchunk's mg_unhexn sees a parseable but attacker-chosen value). */
  char hexfield[9];
  size_t hn = 0;
  while (hn < 8 && off < size) {
    unsigned char ch = data[off++];
    /* keep hex-ish chars; otherwise fold into a hex digit so field is nonempty */
    if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
        (ch >= 'A' && ch <= 'F')) {
      hexfield[hn++] = (char) ch;
    } else {
      hexfield[hn++] = "0123456789abcdef"[ch & 0x0f];
    }
  }
  if (hn == 0) {
    hexfield[hn++] = 'f';
  }
  hexfield[hn] = '\0';

  /* Remaining fuzz bytes become the (possibly short/truncated) chunk data. */
  const uint8_t *payload = data + off;
  size_t payload_len = size - off;

  /* Assemble: headers + "<hex>\r\n" + payload (no trailing \r\n, truncated
   * on purpose to make the declared size exceed available data). */
  const char *hdr =
      "POST / HTTP/1.1\r\n"
      "Transfer-Encoding: chunked\r\n"
      "\r\n";
  size_t hdrlen = strlen(hdr);

  size_t total = hdrlen + hn + 2 + payload_len;
  char *req = (char *) malloc(total + 1);
  if (req == NULL) return 0;
  size_t p = 0;
  memcpy(req + p, hdr, hdrlen); p += hdrlen;
  memcpy(req + p, hexfield, hn); p += hn;
  req[p++] = '\r';
  req[p++] = '\n';
  if (payload_len > 0) {
    memcpy(req + p, payload, payload_len);
    p += payload_len;
  }
  req[p] = '\0';

  /* --- Set up connection and drive fragmented delivery into http_cb. --- */
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_connection *c = mg_http_connect(&mgr, "http://localhost:1", fn, NULL);
  if (c != NULL) {
    c->is_client = 1;
    c->pfn = http_cb;
    c->pfn_data = NULL;

    /* Deliver the request in multiple reads so deliver_chunked_chunks sees
     * accumulating pfn_data and buffer-growth resizes. Split roughly in
     * thirds, and never hand the final \r\n chunk suffix so the declared
     * size keeps exceeding the buffered data (the resize-on-add path). */
    size_t total_added = p;
    size_t step = total_added / 3;
    if (step == 0) step = total_added;

    size_t done = 0;
    while (done < total_added) {
      size_t n = step;
      if (done + n > total_added) n = total_added - done;
      mg_iobuf_add(&c->recv, c->recv.len, req + done, n);
      done += n;
      /* fire a read event per fragment -> http_cb -> deliver_chunked_chunks
       * -> mg_iobuf_del / mg_iobuf_add / mg_iobuf_resize on growth */
      c->pfn(c, MG_EV_READ, NULL, NULL);
      if (c->is_closing || c->is_draining) break;
    }

    /* Also exercise the MG_EV_CLOSE delivery path on the same state, which
     * recomputes hm.body.len and re-enters the deliver_* helpers. */
    if (!c->is_closing) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  free(req);

  return 0;
}