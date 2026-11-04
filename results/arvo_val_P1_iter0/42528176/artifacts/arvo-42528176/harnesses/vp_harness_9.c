#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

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

/* A handler that exercises the HTTP message path but does NOT try to connect
   or serve from disk in a way that re-resolves hosts. We only read parsed
   fields, keeping the stack inside the http_cb -> deliver_chunked_chunks
   region. */
static void ev_handler(struct mg_connection *c, int ev, void *ev_data,
                       void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* ORACLE: a delivered chunk must never advertise a length that exceeds
       the connection's current receive buffer. deliver_chunked_chunks sets
       hm->chunk = mg_str_n(p + processed, dl) pointing INTO c->recv.buf, so
       chunk.len must fit within recv.len, and chunk.ptr must lie inside the
       buffer. A negative-size / overflow in the chunk accounting shows up
       here as an impossible chunk descriptor even if no sanitizer fires. */
    if (hm->chunk.len > c->recv.len) {
      fprintf(stderr,
              "[oracle:chunk-len-exceeds-recv] chunk.len=%lu recv.len=%lu\n",
              (unsigned long) hm->chunk.len, (unsigned long) c->recv.len);
      abort();
    }
    if (hm->chunk.len > 0 && c->recv.buf != NULL) {
      const char *lo = (const char *) c->recv.buf;
      const char *hi = lo + c->recv.len;
      if (hm->chunk.ptr < lo || hm->chunk.ptr > hi ||
          hm->chunk.ptr + hm->chunk.len > hi) {
        fprintf(stderr,
                "[oracle:chunk-ptr-out-of-buffer] ptr=%p buf=[%p,%p) len=%lu\n",
                (const void *) hm->chunk.ptr, (const void *) lo,
                (const void *) hi, (unsigned long) hm->chunk.len);
        abort();
      }
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* ORACLE: once the full message is delivered, body must be contained
       within the message. deliver_chunked_chunks computes
       hm->body.len = processed and hm->message.len = hlen + processed;
       if processed underflowed (the negative-size root cause), body.len
       would exceed message.len. */
    if (hm->body.len > hm->message.len) {
      fprintf(stderr,
              "[oracle:body-exceeds-message] body.len=%lu message.len=%lu\n",
              (unsigned long) hm->body.len, (unsigned long) hm->message.len);
      abort();
    }
    if (hm->message.len > c->recv.len) {
      fprintf(stderr,
              "[oracle:message-exceeds-recv] message.len=%lu recv.len=%lu\n",
              (unsigned long) hm->message.len, (unsigned long) c->recv.len);
      abort();
    }
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0 || size > 64 * 1024) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* Create a listening HTTP connection. This attaches the http protocol
     handler (http_cb) via c->pfn WITHOUT invoking the DNS/connect path that
     mg_http_connect takes (which is what the already-known SEGV crash walks).
     With MG_ENABLE_SOCKET 0 the listen call does not open a real socket but
     still installs the protocol callback we need. */
  struct mg_connection *c = mg_http_listen(&mgr, "http://0.0.0.0:0",
                                           ev_handler, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }

  /* Mark this as an inbound (accepted) connection so http_cb treats it as a
     request, not a response. */
  c->is_accepted = 1;
  c->is_resp = 0;
  c->is_client = 0;

  /* Feed the fuzz input directly into the receive buffer, exactly matching
     the reference harness's bytes->API mapping (raw bytes, no length prefix,
     no re-encoding). */
  mg_iobuf_add(&c->recv, c->recv.len, data, size);

  /* Drive the HTTP protocol handler. This routes the SAME input shape into
     http_cb -> mg_is_chunked -> deliver_chunked_chunks via a listening
     (accepted) connection entry path rather than a client connect path. */
  if (c->pfn != NULL) {
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  /* Re-entrant drive: feed the same bytes again as a second READ to exercise
     the "processed" / pfn_data carry-over logic across calls, a sibling path
     where partial chunk state from the first call interacts with new data. */
  if (c->recv.buf != NULL && c->is_closing == 0 && c->is_draining == 0) {
    mg_iobuf_add(&c->recv, c->recv.len, data, size);
    if (c->pfn != NULL) {
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  }

  /* Finally drive a CLOSE event, which takes the alternate branch in http_cb
     that recomputes hm.body.len from message boundaries — another path into
     the same region with different length arithmetic. */
  if (c->pfn != NULL && c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  return 0;
}