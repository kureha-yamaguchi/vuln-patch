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

static void chunk_cb(struct mg_connection *c, int ev, void *ev_data,
                     void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Touch the chunk bytes so sanitizer validates body/chunk ranges */
    if (hm != NULL && hm->chunk.ptr != NULL)
      mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm != NULL) {
      /* Oracle: body must be contained within message */
      const char *mbeg = hm->message.ptr;
      const char *mend = hm->message.ptr + hm->message.len;
      const char *bbeg = hm->body.ptr;
      const char *bend = hm->body.ptr + hm->body.len;
      if (bbeg != NULL && mbeg != NULL) {
        if (bbeg < mbeg || bend > mend) {
          fprintf(stderr,
                  "[oracle:body-bounds] body [%p..%p) outside message "
                  "[%p..%p)\n",
                  (const void *) bbeg, (const void *) bend,
                  (const void *) mbeg, (const void *) mend);
          abort();
        }
      }
      mg_crc32(0, hm->body.ptr, hm->body.len);
    }
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* Create a real, mgr-owned connection whose pfn is http_cb, without
   * touching the TCP/IP stack (which would SEGV without a configured iface).
   * mg_http_listen builds a listener wired to the HTTP protocol handler. */
  struct mg_connection *c =
      mg_http_listen(&mgr, "tcp://127.0.0.1:0", chunk_cb, NULL);

  if (c != NULL) {
    /* Feed the fuzz bytes exactly as the reference harness does: whole
     * input appended to the receive buffer, no length prefix, no re-encode. */
    mg_iobuf_add(&c->recv, 0, data, size);

    /* H4 route: deliver via MG_EV_CLOSE rather than MG_EV_READ.  In this
     * path http_cb recomputes hm.body.len = message.len - (body.ptr -
     * message.ptr), which can underflow when body.ptr is inconsistent with
     * the parsed message, before entering deliver_chunked_chunks /
     * deliver_normal_chunks with that size. */
    if (c->pfn != NULL) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  return 0;
}