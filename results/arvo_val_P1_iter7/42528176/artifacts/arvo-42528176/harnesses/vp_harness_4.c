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

// H4: drive http_cb's MG_EV_CLOSE branch, where it computes
//   hm.body.len = hm.message.len - (hm.body.ptr - hm.message.ptr)
// assuming body.ptr is within [message.ptr, message.ptr+message.len].
// A parse whose body.ptr lands outside the (post-close truncated) message
// underflows this size_t, which then flows into deliver_*_chunks as a huge
// length. We feed the fuzz bytes as the request buffer (same bytes-to-API
// mapping as the reference harness: mg_iobuf_add(&c->recv, 0, data, size)),
// but drive delivery via MG_EV_CLOSE rather than MG_EV_READ.

static void h4_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  struct mg_http_serve_opts opts = {.root_dir = "."};
  if (ev == MG_EV_HTTP_MSG) {
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  } else if (ev == MG_EV_HTTP_CHUNK) {
    // Just touch the chunk to ensure delivery path is exercised.
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  // Oracle pre-check: inspect what mg_http_parse yields for these bytes and,
  // when the MG_EV_CLOSE recomputation would run, verify the invariant the
  // branch assumes (body.ptr within the truncated message). If the library
  // produces a body pointer outside the message after close-time truncation,
  // the subtraction underflows -- flag it as a sibling of the root cause.
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse((const char *) data, size, &hm);
    if (hlen > 0) {
      // Simulate what http_cb's MG_EV_CLOSE branch does:
      // message.len gets set to recv.len (== size here).
      const char *msg_ptr = hm.message.ptr;
      const char *body_ptr = hm.body.ptr;
      if (msg_ptr != NULL && body_ptr != NULL) {
        size_t new_msg_len = size;  // recv.len at close
        // body offset relative to message start
        if (body_ptr < msg_ptr) {
          fprintf(stderr,
                  "[oracle:h4-bodyptr-before-msg] body.ptr precedes "
                  "message.ptr: off=-%ld\n",
                  (long) (msg_ptr - body_ptr));
          abort();
        }
        size_t body_off = (size_t) (body_ptr - msg_ptr);
        if (body_off > new_msg_len) {
          fprintf(stderr,
                  "[oracle:h4-bodyptr-after-msg] body offset %zu exceeds "
                  "close-time message len %zu -> underflow\n",
                  body_off, new_msg_len);
          abort();
        }
      }
    }
    mg_http_parse(NULL, 0, &hm);
  }

  // Drive the real public API: feed bytes into recv, then deliver via
  // MG_EV_CLOSE (the under-exercised path in http_cb).
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, h4_fn, NULL);
  if (c != NULL) {
    mg_iobuf_add(&c->recv, 0, data, size);
    // The variant: deliver through CLOSE rather than READ, so http_cb
    // recomputes hm.body.len via the subtraction that H4 targets.
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  return 0;
}