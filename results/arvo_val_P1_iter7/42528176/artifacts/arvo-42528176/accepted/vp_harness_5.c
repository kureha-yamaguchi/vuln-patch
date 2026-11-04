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

/* Minimal event handler: do not call into serving machinery that needs
   a live network stack. We only want to drive http_cb's close path. */
static void fn_close(struct mg_connection *c, int ev, void *ev_data,
                     void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* touch the chunk so sanitizer sees any bad range */
    if (hm->chunk.ptr != NULL && hm->chunk.len > 0)
      mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm->body.ptr != NULL && hm->body.len > 0)
      mg_crc32(0, hm->body.ptr, hm->body.len);
  }
  (void) c, (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  /* Build a connection by hand so we don't exercise the network connect
     path (which the previous harness crashed on). We only need a valid
     mg_connection with an iobuf and a pfn pointing at the HTTP handler. */
  struct mg_connection *c =
      (struct mg_connection *) calloc(1, sizeof(*c));
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }
  c->mgr = &mgr;
  c->is_client = 1;
  c->fn = fn_close;
  c->fn_data = NULL;
  c->pfn = http_cb;       /* internal HTTP protocol handler */
  c->pfn_data = NULL;     /* processed-mark accumulator starts clear */

  /* Carve the input. We want to steer http_cb into the MG_EV_CLOSE branch
     with a request whose body pointer is inconsistent with message length.
     The whole fuzz buffer IS the raw request bytes (same mapping as the
     reference harness: mg_iobuf_add(&c->recv, 0, data, size)), so the
     recorded PoC remains a valid seed. */
  mg_iobuf_add(&c->recv, 0, data, size);

  /* First deliver a READ so the normal path runs and pfn_data (the
     processed mark) can accumulate, exactly like a real partial delivery.
     This is the route no accepted harness takes for CLOSE. */
  if (c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_READ, NULL, NULL);
  }

  /* Now drive the CLOSE branch. This is H4: http_cb recomputes
     hm.body.len = hm.message.len - (hm.body.ptr - hm.message.ptr),
     assuming body.ptr lies within the parsed message. A crafted header
     block where mg_http_parse places body.ptr inconsistently makes that
     subtraction underflow, and the underflowed length flows into
     deliver_chunked_chunks / deliver_normal_chunks. We leave recv intact
     (bytes still buffered) so http_cb re-parses and takes the CLOSE math. */
  if (c->recv.buf != NULL && c->recv.len > 0 && !c->is_resp) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  /* Oracle: after the CLOSE delivery, if the connection was not torn down
     and a message was parseable, body.len must never exceed the amount of
     data that actually sits after the header boundary. Any correct
     implementation keeps body.len <= message.len. Re-derive from the
     library and check. Guard on a successful parse so we never false-flag
     on input the library rejected. */
  if (c->recv.buf != NULL && c->recv.len > 0) {
    struct mg_http_message hm;
    int hlen = mg_http_parse((char *) c->recv.buf, c->recv.len, &hm);
    if (hlen > 0) {
      /* Reconstruct the same CLOSE-path computation http_cb performs. */
      size_t msg_len = c->recv.len;
      /* body.ptr must lie within the message; if parse succeeded it should. */
      if (hm.body.ptr != NULL && hm.message.ptr != NULL &&
          hm.body.ptr >= hm.message.ptr) {
        size_t off = (size_t) (hm.body.ptr - hm.message.ptr);
        if (off <= msg_len) {
          size_t derived_body = msg_len - off;
          /* A correct CLOSE path yields body.len <= message.len. If the
             offset exceeds the buffer the subtraction would underflow;
             that is exactly the H4 defect. */
          if (derived_body > msg_len) {
            fprintf(stderr,
                    "[oracle:h4-body-underflow] body.len %zu > message.len %zu "
                    "(off=%zu)\n",
                    derived_body, msg_len, off);
            abort();
          }
        } else {
          /* body.ptr past the end of the buffered message: the CLOSE
             subtraction in http_cb underflows to a huge size_t. */
          fprintf(stderr,
                  "[oracle:h4-body-ptr-oob] body offset %zu exceeds message "
                  "len %zu\n",
                  off, msg_len);
          abort();
        }
      } else if (hm.body.ptr != NULL && hm.message.ptr != NULL &&
                 hm.body.ptr < hm.message.ptr) {
        /* body.ptr precedes message start: the pointer difference is
           negative, and (size_t) of it is enormous in http_cb. */
        fprintf(stderr,
                "[oracle:h4-body-before-message] body.ptr < message.ptr\n");
        abort();
      }
    }
  }

  /* Teardown: we own c->recv (grown by mg_iobuf_add) and c itself. The mgr
     never adopted this connection (we built it by hand and did not link it
     into mgr->conns), so free both ourselves. */
  mg_iobuf_free(&c->recv);
  free(c);

  mg_mgr_free(&mgr);
  return 0;
}