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
  // On a full HTTP message, exercise the chunked-detection helper directly.
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    (void) mg_is_chunked(hm);
  }
  (void) c;
  (void) fn_data;
}

// Fixed scaffold that routes the parser into the chunked path via getchunk.
static const char kScaffold[] =
    "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  // Carve a split point so we can feed the chunked body in two separate
  // MG_EV_READ events. This drives getchunk / deliver_chunked_chunks with a
  // persistent processed-mark (c->pfn_data) across re-entrant reads -- a path
  // the reference harness never takes.
  size_t split = (size_t) data[0];
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;
  if (split > plen) split = plen;

  // Build the HTTP request container in the harness: fixed chunked scaffold
  // followed by the fuzzer-controlled chunk size token + (short) data bytes.
  size_t slen = sizeof(kScaffold) - 1;
  size_t total = slen + plen;
  char *req = (char *) malloc(total);
  if (req == NULL) return 0;
  memcpy(req, kScaffold, slen);
  if (plen) memcpy(req + slen, payload, plen);

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, h3_fn, NULL);
  if (c == NULL) {
    free(req);
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  // ---- Deliver #1: scaffold + first slice of the chunked body ----
  size_t first = slen + split;
  mg_iobuf_add(&c->recv, c->recv.len, req, first);

  // Oracle (pre): offset arithmetic used inside deliver_chunked_chunks must
  // stay within the buffer. Capture state so we can verify the invariant that
  // any correct chunked delivery maintains: recv.len is never advanced past
  // what was buffered, and the processed mark never exceeds body bytes.
  {
    int hlen = mg_http_parse((char *) c->recv.buf, c->recv.len,
                             &(struct mg_http_message){0});
    (void) hlen;  // informational; real processing happens in the callback
  }

  c->pfn(c, MG_EV_READ, NULL, NULL);

  // ---- Deliver #2: remainder of the chunked body (re-entrant read) ----
  if (c->recv.buf != NULL) {
    size_t rest = plen - split;
    if (rest > 0) {
      mg_iobuf_add(&c->recv, c->recv.len, req + first, rest);
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  }

  // ---- Metamorphic oracle: the chunked parser must keep the processed mark
  // consistent with the buffer. The processed offset (pfn_data & ~MG_DMARK)
  // plus the header length must never exceed recv.len; if it does, the next
  // mg_iobuf_del/memmove would be handed a wrapped (negative) size. Any
  // correct implementation preserves processed <= body bytes available.
  if (c->recv.buf != NULL && c->recv.len > 0) {
    struct mg_http_message hm;
    int hlen = mg_http_parse((char *) c->recv.buf, c->recv.len, &hm);
    if (hlen > 0) {
      size_t processed = ((size_t) c->pfn_data) & ~MG_DMARK;
      if (processed > c->recv.len - (size_t) hlen) {
        fprintf(stderr,
                "[oracle:chunk-processed-overflow] processed=%zu exceeds "
                "available body=%zu (recv.len=%zu hlen=%d)\n",
                processed, c->recv.len - (size_t) hlen, c->recv.len, hlen);
        abort();
      }
    }
  }

  // ---- Deliver #3: a CLOSE event, forcing the http_cb close branch to
  // recompute hm.body.len via subtraction on a possibly-partial buffer. This
  // routes the same crafted buffer through deliver_chunked_chunks again under
  // the CLOSE path, exercising getchunk once more with the carried mark.
  if (c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  free(req);
  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}