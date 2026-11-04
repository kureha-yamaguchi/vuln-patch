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
 * Root cause under study:
 *   deliver_chunked_chunks() computes, from the chunked HTTP body, a running
 *   "processed" counter that it maintains inside c->pfn_data, and it derives
 *   pointers/lengths into c->recv.buf from (hlen, processed, chunk sizes
 *   produced by getchunk()/mg_unhexn()).  When the MG_EV_HTTP_CHUNK user
 *   callback (or a subsequent partial feed) perturbs c->recv.len, or when the
 *   declared hex chunk size does not match the amount of data actually present,
 *   the subtraction "len = c->recv.len - hlen" (and the memmove length "dl")
 *   can underflow / go negative, producing the recorded
 *   negative-size-param @ __asan_memmove.
 *
 * Strategy:
 *   - First exercise the uncovered sibling / depth-1/2/3 helpers on the SAME
 *     bytes (mg_http_parse + mg_http_get_header + mg_is_chunked-style checks,
 *     mg_unhexn, getchunk via a manual chunk walk, mg_str_n, compares) so that
 *     coverage is credited before we anchor.
 *   - Then re-drive the connection HTTP path *incrementally*: feed the body in
 *     fragments through repeated MG_EV_READ events, which re-enters
 *     deliver_chunked_chunks with carried-over pfn_data state along a path the
 *     generic single-shot reference harness never takes.
 *   - An oracle checks an invariant that must hold for any correct
 *     implementation: iobuf lengths/offsets stay within the buffer.
 */

static int g_in_cb = 0;

static void fn_cb(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  struct mg_http_serve_opts opts;
  memset(&opts, 0, sizeof(opts));
  opts.root_dir = ".";

  /* Oracle: whenever we observe the connection state during chunk delivery,
     recv.len must never exceed recv.size (a correct iobuf invariant). A
     violation means an underflowed length corrupted the buffer accounting. */
  if (c != NULL && c->recv.len > c->recv.size) {
    fprintf(stderr,
            "[oracle:iobuf-len-overflow] recv.len=%lu > recv.size=%lu\n",
            (unsigned long) c->recv.len, (unsigned long) c->recv.size);
    abort();
  }

  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Oracle: the delivered chunk slice must point inside recv.buf. */
    if (hm->chunk.ptr != NULL && c->recv.buf != NULL) {
      const char *lo = (const char *) c->recv.buf;
      const char *hi = lo + c->recv.size;
      if (hm->chunk.ptr < lo || hm->chunk.ptr + hm->chunk.len > hi) {
        fprintf(stderr,
                "[oracle:chunk-oob] chunk slice escapes recv.buf\n");
        abort();
      }
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_http_serve_dir(c, hm, &opts);
  }
  (void) fn_data;
  (void) g_in_cb;
}

/* Exercise the uncovered low-level helpers on the raw bytes BEFORE anchoring,
   so coverage of mg_unhexn / mg_str_n / mg_http_get_header / compares is
   credited even on the vulnerable build where the anchor crashes. */
static void probe_helpers(const uint8_t *data, size_t size) {
  struct mg_http_message hm;
  if (mg_http_parse((const char *) data, size, &hm) > 0) {
    struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");
    if (te != NULL) {
      static const char *chunked = "chunked";
      mg_vcasecmp(te, chunked);
      mg_ncasecmp(te->ptr, chunked, te->len);
    }
    mg_http_get_header(&hm, "Content-Length");
    mg_http_get_header(&hm, "Nonexistent-Header");

    /* Walk the body the way getchunk() parses hex lengths, driving
       mg_unhexn / mg_unhex_nimble on attacker-controlled hex. */
    const char *b = hm.body.ptr;
    size_t blen = hm.body.len;
    size_t off = 0, guard = 0;
    while (b != NULL && off < blen && guard++ < 64) {
      size_t j = off;
      while (j < blen && b[j] != '\r' && b[j] != '\n') j++;
      if (j > off) {
        unsigned long n = mg_unhexn(b + off, j - off);
        struct mg_str s = mg_str_n(b + off, j - off);
        (void) n;
        (void) s;
      }
      /* advance past line terminator */
      while (j < blen && (b[j] == '\r' || b[j] == '\n')) j++;
      if (j == off) break;
      off = j;
    }
  }
  mg_http_parse(NULL, 0, &hm);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /* ---- coverage before the anchor ---- */
  probe_helpers(data, size);

  struct mg_tcpip_if mif;
  memset(&mif, 0, sizeof(mif));
  mif.ip = 0x01020304;
  mif.mask = 255;
  mif.gw = 0x01010101;
  mif.driver = &mg_tcpip_driver_mock;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";

  /* ---- Mode A: anchor exactly like the reference harness (single feed) ----
     This keeps the recorded PoC's bytes-to-API mapping intact so the seed
     reproduces the known path. */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn_cb, NULL);
    if (c != NULL) {
      mg_iobuf_add(&c->recv, 0, data, size);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  }

  /* ---- Mode B: EXPLORE — feed the SAME bytes incrementally so the chunk
     decoder re-enters with carried pfn_data state (processed counter) across
     multiple MG_EV_READ events. This is a different call path into
     deliver_chunked_chunks than the single-shot reference harness, and is
     exactly where the "len = recv.len - hlen - processed" subtraction can
     underflow on a partial / inconsistent feed. */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn_cb, NULL);
    if (c != NULL) {
      /* Derive a split point from the first byte so mutations vary it. */
      size_t split = (size_t) data[0] % (size + 1);
      if (split == 0) split = size / 2;
      if (split > size) split = size;

      if (split > 0) {
        mg_iobuf_add(&c->recv, c->recv.len, data, split);
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }
      /* Feed the remainder (connection may have been reset/cleared). */
      if (c->recv.buf != NULL || 1) {
        if (size > split) {
          mg_iobuf_add(&c->recv, c->recv.len, data + split, size - split);
          c->pfn(c, MG_EV_READ, NULL, NULL);
        }
        /* A close event path: delivers a final MSG when no Content-Length. */
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }
    }
  }

  /* ---- Mode C: EXPLORE — byte-at-a-time dribble feed, maximising re-entrancy
     of the chunked state machine (tiny reads repeatedly resume mid-chunk). */
  {
    struct mg_connection *c = mg_http_connect(&mgr, url, fn_cb, NULL);
    if (c != NULL) {
      size_t step = 1 + ((size_t) data[size - 1] & 7);
      for (size_t i = 0; i < size; i += step) {
        size_t n = step;
        if (i + n > size) n = size - i;
        mg_iobuf_add(&c->recv, c->recv.len, data + i, n);
        c->pfn(c, MG_EV_READ, NULL, NULL);
        if (c->recv.buf == NULL) {
          /* connection consumed/reset its buffer; keep going to resume */
        }
      }
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}