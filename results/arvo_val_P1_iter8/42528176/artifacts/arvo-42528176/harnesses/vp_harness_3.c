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

static void h3_fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  (void) c; (void) ev; (void) ev_data; (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  // Carve: first byte selects how many data bytes we actually emit
  // (fewer than the declared hex size => getchunk sees short data).
  // Second byte selects the hex chunk-size token length from the payload.
  uint8_t data_cut = data[0];
  uint8_t hexlen = (uint8_t) (data[1] & 0x0f);  // 0..15 hex digits
  const uint8_t *payload = data + 2;
  size_t plen = size - 2;

  if (hexlen == 0) hexlen = 1;
  if ((size_t) hexlen > plen) hexlen = (uint8_t) plen;

  // Build a chunked HTTP request IN THE HARNESS.
  // Fixed container forces mg_is_chunked() true and routes into
  // deliver_chunked_chunks -> getchunk.
  static const char hdr[] =
      "POST / HTTP/1.1\r\n"
      "Transfer-Encoding: chunked\r\n\r\n";
  size_t hdrlen = sizeof(hdr) - 1;

  // The chunk-size hex token is taken directly from fuzz bytes: this is
  // the field getchunk parses via mg_unhexn. Give it the full range so a
  // huge/garbage hex value can declare dl larger than buffered data.
  // Then emit CRLF, then fewer actual data bytes than declared.
  size_t avail = (plen > (size_t) hexlen) ? (plen - hexlen) : 0;
  size_t dbytes = avail;
  if ((size_t) data_cut < dbytes) dbytes = data_cut;  // truncate the data

  // Assemble the full request buffer.
  size_t reqcap = hdrlen + hexlen + 2 + dbytes + 4 + 16;
  char *req = (char *) malloc(reqcap);
  if (req == NULL) return 0;
  size_t off = 0;
  memcpy(req + off, hdr, hdrlen); off += hdrlen;
  memcpy(req + off, payload, hexlen); off += hexlen;          // hex size token
  req[off++] = '\r'; req[off++] = '\n';
  memcpy(req + off, payload + hexlen, dbytes); off += dbytes;  // (short) data
  // Intentionally do NOT always append the trailing \r\n for the chunk, so
  // getchunk may see a premature/short chunk.

  // --- Metamorphic / oracle probe directly on getchunk ---
  // getchunk must never report a prefix+data length that exceeds the
  // string it was handed. If it does, the caller's memmove/mg_iobuf_del
  // arithmetic underflows. This is the H3 assumption, checked explicitly.
  {
    struct mg_str chunkpart = mg_str_n(req + hdrlen, off - hdrlen);
    size_t gpl = 0, gdl = 0;
    if (getchunk(chunkpart, &gpl, &gdl)) {
      // getchunk claims a chunk of prefix gpl + data gdl (+2 for CRLF).
      // It should fit within what we gave it.
      if (gpl + gdl > chunkpart.len) {
        fprintf(stderr,
                "[oracle:getchunk-overrun] pl=%zu dl=%zu but len=%zu\n",
                gpl, gdl, chunkpart.len);
        abort();
      }
    }
  }

  // --- Drive the real public path into deliver_chunked_chunks ---
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  struct mg_connection *c =
      mg_http_connect(&mgr, "http://localhost:12345", h3_fn, NULL);
  if (c != NULL) {
    // Feed the crafted chunked request and let http_cb -> deliver_chunked
    // -> getchunk run. Feed it in two installments to exercise the
    // re-entrant c->pfn_data "processed" mark across reads (the same
    // offset-trust assumption lives in getchunk's caller).
    size_t half = off / 2;
    mg_iobuf_add(&c->recv, c->recv.len, req, half);
    c->pfn(c, MG_EV_READ, NULL, NULL);
    if (c->recv.buf != NULL) {
      mg_iobuf_add(&c->recv, c->recv.len, req + half, off - half);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
    // Also exercise the close path, which recomputes body.len via a
    // subtraction that can underflow on a truncated chunked request.
    if (c->recv.buf != NULL) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  free(req);
  return 0;
}