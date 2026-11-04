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
    mg_http_reply(c, 200, "", "ok\n");
    (void) hm;
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  // New route: a LISTENING http server, reached through mg_http_listen,
  // which no accepted harness uses. Accepted connections run http_cb via
  // their pfn exactly like the reference harness drives the client side,
  // but the accept-side state (is_accepted/is_resp) differs, so the same
  // chunked arithmetic in deliver_chunked_chunks is exercised along a
  // path the client-side harness never walks.
  const char *url = "http://0.0.0.0:8000";
  struct mg_connection *lsn = mg_http_listen(&mgr, url, srv_fn, NULL);
  if (lsn == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }

  // Fabricate an accepted connection off the listener. mg_alloc_conn +
  // the listener's pfn machinery would be internal; instead we create a
  // second http connection and mark it accepted so http_cb takes the
  // server branch (c->is_accepted => is_resp handling).
  struct mg_connection *c = mg_http_connect(&mgr, url, srv_fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }
  c->is_accepted = 1;
  c->is_client = 0;
  c->is_listening = 0;

  // ---- Container built in the harness ----
  // Emit a fixed chunked request envelope that routes mg_is_chunked ->
  // deliver_chunked_chunks, and splice the fuzzer-owned bytes in as the
  // chunk body region. This keeps the PoC valid (the PoC itself is a full
  // request with Transfer-Encoding: chunked), because we also feed the raw
  // (data,size) as-is in a second pass below, preserving the reference
  // harness's byte-to-API mapping.

  // Pass 1: fixed envelope + fuzzer chunk bytes.
  {
    static const char hdr[] =
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    size_t hlen = sizeof(hdr) - 1;
    // Inject header into the library-owned recv iobuf (slack-padded).
    mg_iobuf_add(&c->recv, c->recv.len, (const void *) hdr, hlen);
    // Append fuzzer bytes as chunk data (hex size / CRLF / data owned by
    // the fuzzer's mutations).
    mg_iobuf_add(&c->recv, c->recv.len, data, size);
    // Dispatch through the public pfn, which invokes http_cb and hence
    // deliver_chunked_chunks on a properly sized recv buffer.
    if (c->pfn != NULL) c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  // Pass 2: feed the raw PoC bytes exactly as the reference harness does,
  // preserving the anchor's byte-to-API mapping. Use a fresh accepted
  // connection so the pfn_data running-mark state starts clean.
  {
    struct mg_connection *c2 = mg_http_connect(&mgr, url, srv_fn, NULL);
    if (c2 != NULL) {
      c2->is_accepted = 1;
      c2->is_client = 0;
      mg_iobuf_add(&c2->recv, 0, data, size);
      if (c2->pfn != NULL) c2->pfn(c2, MG_EV_READ, NULL, NULL);

      // H4 route: drive the MG_EV_CLOSE branch of http_cb, which computes
      // hm.body.len = message.len - (body.ptr - message.ptr) and feeds the
      // deliver_* helpers on a possibly-truncated request. No accepted
      // harness exercises the close path. Re-prime with raw bytes so the
      // parser has a request to close on.
      if (c2->recv.buf != NULL && c2->recv.len == 0) {
        mg_iobuf_add(&c2->recv, 0, data, size);
      }
      if (c2->pfn != NULL && !c2->is_closing) {
        c2->pfn(c2, MG_EV_CLOSE, NULL, NULL);
      }
    }
  }

  // ---- Oracle (no direct static-helper calls on tight buffers) ----
  // Relation that must hold for any correct http parse: when a request
  // parses (hlen > 0), the body pointer must lie within the message span,
  // so the close-branch subtraction cannot underflow. We compute this on a
  // separate, explicitly NUL-terminated copy so no over-read can occur.
  {
    char *buf = (char *) malloc(size + 1);
    if (buf != NULL) {
      memcpy(buf, data, size);
      buf[size] = '\0';
      struct mg_http_message hm;
      int hlen = mg_http_parse(buf, size, &hm);
      if (hlen > 0) {
        // message.ptr points at buf start; body.ptr must be >= message.ptr
        // and <= message.ptr + message.len. If not, the close-branch
        // arithmetic in http_cb underflows into a huge length.
        if (hm.body.ptr != NULL && hm.message.ptr != NULL) {
          if (hm.body.ptr < hm.message.ptr) {
            fprintf(stderr,
                    "[oracle:body-before-message] body.ptr < message.ptr\n");
            abort();
          }
          size_t off = (size_t) (hm.body.ptr - hm.message.ptr);
          if (off > hm.message.len && hm.message.len > 0) {
            fprintf(stderr,
                    "[oracle:body-past-message] body offset %zu > "
                    "message.len %zu -> close-branch underflow\n",
                    off, (size_t) hm.message.len);
            abort();
          }
        }
      }
      free(buf);
    }
  }

  mg_mgr_free(&mgr);
  return 0;
}