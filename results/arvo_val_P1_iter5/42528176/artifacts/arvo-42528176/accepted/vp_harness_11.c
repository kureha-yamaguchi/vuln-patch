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

/* Handler that also exercises mg_http_get_header against the parsed message,
   so on the fixed build the new (close) route does real work before the
   anchored delivery runs. */
static void close_fn(struct mg_connection *c, int ev, void *ev_data,
                     void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    struct mg_str *te = mg_http_get_header(hm, "Transfer-Encoding");
    if (te != NULL) mg_crc32(0, te->ptr, te->len);
  } else if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  }
  (void) c;
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /* Build the variant container in the harness: a request line plus the
     chunked Transfer-Encoding header are fixed magic so mg_is_chunked() takes
     the chunked branch, then splice the fuzz bytes into the chunk body region
     (hex size token + chunk data) which getchunk() parses untrusted. The
     fuzzer owns the hex size and the data, so the processed-vs-len invariant
     is fully attacker-controlled. */
  static const char prefix[] =
      "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
  size_t plen = sizeof(prefix) - 1;

  /* Keep per-input work small: cap the spliced payload. */
  size_t body = size;
  if (body > 4096) body = 4096;

  size_t total = plen + body;
  uint8_t *req = (uint8_t *) malloc(total);
  if (req == NULL) return 0;
  memcpy(req, prefix, plen);
  memcpy(req + plen, data, body);

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, close_fn, NULL);
  if (c != NULL) {
    /* Stage the crafted chunked request into the recv buffer, just like the
       reference harness stages bytes, but DO NOT drive MG_EV_READ. */
    mg_iobuf_add(&c->recv, 0, req, total);

    /* NEW ROUTE: deliver at connection close. http_cb() on MG_EV_CLOSE
       recomputes hm.message.len = c->recv.len and hm.body.len from the
       body pointer offset, THEN (since the header says chunked) calls
       deliver_chunked_chunks(). This reaches the crash frame along the
       close path the MG_EV_READ harness never exercises; the same unchecked
       subtraction of `processed`/`hlen` from recomputed lengths applies. */
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);

    /* If the fixed build survives, drive it a second time to exercise the
       re-entrant / repeated-close behaviour of the same parsed state with
       the processed count possibly carried in c->pfn_data. */
    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  free(req);
  return 0;
}