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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  // Carve a split point from the first byte, then the payload is the rest.
  // This lets the fuzzer control where the chunked body is fragmented across
  // two MG_EV_READ deliveries, so that c->pfn_data carries a stale `processed`
  // mark into the second (shorter) buffer -- the H5 inconsistency that flows
  // into mg_iobuf_del(&c->recv, hlen + processed, del).
  size_t ctrl = (size_t) data[0];
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;
  if (plen == 0) return 0;

  // split point within [1, plen-1] inclusive when possible
  size_t split = (plen > 1) ? (1 + (ctrl % (plen - 1))) : plen;
  if (split > plen) split = plen;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }

  // First delivery: the head of the chunked request (headers + partial body).
  // http_cb() will parse, detect chunked, run deliver_chunked_chunks(), and
  // store a `processed` mark in c->pfn_data.
  mg_iobuf_add(&c->recv, c->recv.len, payload, split);
  c->pfn(c, MG_EV_READ, NULL, NULL);

  // Connection may have been errored/closed; guard against that but still try
  // to re-enter with the remainder if the recv buffer is still alive.
  if (c->recv.buf != NULL) {
    // Second delivery: the tail. Now a stale processed mark (from the first
    // call) is applied against a buffer whose len may be smaller / inconsistent
    // with the previously recorded `processed`, exercising the del/offset
    // arithmetic passed to mg_iobuf_del.
    if (split < plen) {
      mg_iobuf_add(&c->recv, c->recv.len, payload + split, plen - split);
    }
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  // A final re-entry via CLOSE exercises the hm.body.len computation path and
  // any remaining accumulated processed mark through deliver_chunked_chunks.
  if (c->recv.buf != NULL) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  return 0;
}