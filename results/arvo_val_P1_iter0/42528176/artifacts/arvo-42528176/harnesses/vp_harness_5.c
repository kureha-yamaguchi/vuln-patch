#define MG_ENABLE_SOCKET 0
#define MG_ENABLE_LOG 0
#define MG_ENABLE_LINES 1
#define MG_ENABLE_TCPIP 1

#include "mongoose.c"
#include "driver_mock.c"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#else
int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#endif

// A handler that DELETES bytes from the recv buffer during the
// MG_EV_HTTP_CHUNK event. This is the under-fuzzed case: the chunked
// delivery loop saves c->recv.len before mg_call() and compensates when
// the user handler modifies the buffer. Deleting during the CHUNK event
// drives the `if (c->recv.len != saved)` branch inside
// deliver_chunked_chunks, which adjusts `buf -= dl` / `processed -= dl`,
// and can drive the subsequent mg_iobuf_del / memmove with inconsistent
// offsets — the same root cause as the negative-size-param crash.
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    // Metamorphic oracle: the delivered chunk slice must lie inside the
    // recv buffer. Any correct chunked decoder must keep hm->chunk within
    // the owned iobuf memory.
    if (hm->chunk.ptr != NULL && c->recv.buf != NULL) {
      const char *base = (const char *) c->recv.buf;
      const char *cs = hm->chunk.ptr;
      if (cs < base || cs + hm->chunk.len > base + c->recv.len) {
        fprintf(stderr,
                "[oracle:chunk-oob] chunk slice [%p+%zu] outside recv buf "
                "[%p+%zu]\n",
                (void *) cs, hm->chunk.len, (void *) base, c->recv.len);
        abort();
      }
    }
    // Use first byte of fn_data pointer (set below) to decide whether to
    // perturb the buffer mid-delivery.
    size_t mode = (size_t) fn_data;
    if ((mode & 1) && c->recv.len > 1) {
      // Delete a small prefix region, forcing the saved != len branch.
      size_t del = (c->recv.len > 4) ? 2 : 1;
      mg_iobuf_del(&c->recv, 0, del);
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_serve_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.root_dir = ".";
    mg_http_serve_dir(c, (struct mg_http_message *) ev_data, &opts);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  // Carve a single mode byte, but KEEP the full (data, size) as the HTTP
  // payload so the recorded PoC remains a valid seed. The mode is derived
  // from the payload itself so mutations explore both perturbation states
  // without re-encoding the input.
  size_t mode = (size_t) (data[0] & 1u);

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, (void *) mode);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return 0;
  }

  // Feed the fuzzed bytes verbatim into the connection's recv buffer,
  // exactly as the reference harness does (no length prefix, no re-encode).
  mg_iobuf_add(&c->recv, 0, data, size);

  // Drive the parse + chunked delivery loop via the real pfn callback.
  c->pfn(c, MG_EV_READ, NULL, NULL);

  // Re-entrant drive: deliver a CLOSE event, which http_cb also handles and
  // which re-runs deliver_chunked_chunks against whatever buffer state
  // remains. This is a call order the reference harness never exercises.
  if (c->recv.buf != NULL && c->recv.len > 0) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
  return 0;
}