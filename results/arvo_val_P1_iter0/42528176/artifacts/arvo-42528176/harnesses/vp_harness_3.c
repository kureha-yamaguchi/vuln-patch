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

/* User event handler. We intentionally make MG_EV_HTTP_CHUNK mutate the
 * recv buffer sometimes, exercising the `if (c->recv.len != saved)` branch
 * inside deliver_chunked_chunks -- a re-entrancy path the generic harness
 * never drives. We also run an oracle: deliver_chunked_chunks must never
 * leave c->recv.len in a state inconsistent with the chunk accounting. */
static int g_chunk_events;
static int g_mutate;

static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    g_chunk_events++;

    /* Oracle: the chunk slice the library hands us must point strictly
     * within the connection's receive buffer. deliver_chunked_chunks
     * computes chunk = mg_str_n(p + processed, dl). If the negative-size
     * root cause (processed/len underflow) is present, dl or the pointer
     * can go out of the allocated region -- a relation no sanitizer checks
     * unless the bytes happen to be touched. */
    if (hm != NULL && hm->chunk.ptr != NULL && c->recv.buf != NULL) {
      const char *lo = (const char *) c->recv.buf;
      const char *hi = lo + c->recv.len;
      const char *cp = hm->chunk.ptr;
      /* chunk.len must not be absurdly large (negative-size symptom). */
      if (hm->chunk.len > c->recv.len + 64) {
        fprintf(stderr,
                "[oracle:chunk_len] chunk.len=%lu exceeds recv.len=%lu\n",
                (unsigned long) hm->chunk.len, (unsigned long) c->recv.len);
        abort();
      }
      /* chunk must lie inside the recv buffer (allow end pointer). */
      if (cp < lo || cp > hi || cp + hm->chunk.len > hi) {
        fprintf(stderr,
                "[oracle:chunk_bounds] chunk slice [%p+%lu] outside recv "
                "[%p..%p]\n",
                (const void *) cp, (unsigned long) hm->chunk.len,
                (const void *) lo, (const void *) hi);
        abort();
      }
    }

    /* Occasionally mutate the recv buffer from inside the chunk handler to
     * drive the re-entrant `c->recv.len != saved` correction path, which is
     * exactly where the processed/buf rewind can underflow. */
    if (g_mutate && (g_chunk_events & 1) && c->recv.len > 0) {
      /* Delete one byte from the front; mg_iobuf_del shrinks recv.len,
       * forcing the saved!=len branch next iteration. */
      mg_iobuf_del(&c->recv, 0, 1);
    }
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  /* First byte selects re-entrant mutation behaviour; the rest is the raw
   * HTTP stream, fed to the connection exactly as the reference harness
   * does (mg_iobuf_add of the bytes, then drive the read callback). This
   * keeps the PoC's bytes-to-API mapping intact so it remains a valid seed.
   */
  g_mutate = data[0] & 1;
  g_chunk_events = 0;

  const uint8_t *payload = data + 1;
  size_t plen = size - 1;
  if (plen == 0) return 0;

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
    /* Feed the raw bytes as if received, then run the HTTP read handler.
     * For a chunked request this drives deliver_chunked_chunks. */
    mg_iobuf_add(&c->recv, c->recv.len, payload, plen);
    c->pfn(c, MG_EV_READ, NULL, NULL);

    /* Re-drive once more with a CLOSE event to exercise the alternate
     * entry into http_cb where hm.message.len is derived from recv.len,
     * another arithmetic path that shares the underflow root cause. */
    if (c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}