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
}

/* Fixed chunked-request container header: makes mg_is_chunked() take the
   chunked branch and deliver_chunked_chunks() run. The fuzzer splices its
   bytes into the chunk body region after this prefix. */
static const char kHdr[] =
    "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  /* Need at least a split byte + some payload to make two-stage delivery
     meaningful. */
  if (size < 2) return 0;

  /* Carve the split point from the first byte: the fraction of the fuzzed
     payload delivered in the FIRST read. The rest arrives in the SECOND read.
     Give the fuzzer the whole range (no clamping to "safe" splits) so it can
     make processed (accumulated across reads) inconsistent with the next len. */
  size_t ctrl = data[0];
  const uint8_t *body = data + 1;
  size_t body_len = size - 1;

  size_t hdr_len = sizeof(kHdr) - 1;

  /* Build the full chunked request: fixed header + fuzzed chunk body. */
  size_t total = hdr_len + body_len;
  uint8_t *req = (uint8_t *) malloc(total);
  if (req == NULL) return 0;
  memcpy(req, kHdr, hdr_len);
  memcpy(req + hdr_len, body, body_len);

  /* Choose where to cut the full request for the first read. The header must
     be fully present in the first read so mg_http_parse() returns hlen>0 and
     the chunked branch is taken on the first MG_EV_READ; the body is then
     split so that a stale `processed` mark is carried into the second read. */
  size_t first = hdr_len + (body_len == 0 ? 0 : (ctrl % (body_len + 1)));
  if (first > total) first = total;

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
    /* ---- First read: deliver the header + initial slice of the body ---- */
    mg_iobuf_add(&c->recv, c->recv.len, req, first);
    c->pfn(c, MG_EV_READ, NULL, NULL);

    /* ---- Second read: deliver the remaining body bytes ----
       deliver_chunked_chunks() now recovers `processed` from c->pfn_data left
       by the first read. If that stale mark exceeds the new `len`, or if the
       chunk framing yields del/processed that overflow against the current
       buffer, mg_iobuf_del(&c->recv, hlen + processed, del) gets inconsistent
       offset/length. This re-entry path is not exercised by the single-read
       reference harness. */
    if (first < total) {
      mg_iobuf_add(&c->recv, c->recv.len, req + first, total - first);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    /* ---- Third read: empty/zero-length re-entry to drive one more pass of
       deliver_chunked_chunks with the accumulated processed mark but no new
       bytes, stressing the `processed <= len` branch and the del arithmetic. */
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  free(req);

  return 0;
}