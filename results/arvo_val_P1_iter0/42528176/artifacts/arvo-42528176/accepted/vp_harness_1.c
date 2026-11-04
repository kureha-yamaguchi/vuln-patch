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

/* User handler that exercises the chunk / message events. We intentionally
 * poke at the delivered chunk and message bodies so that any corrupted
 * length / pointer produced by deliver_chunked_chunks is actually touched. */
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    /* Touch the chunk slice the library handed us. */
    if (hm->chunk.ptr != NULL && hm->chunk.len > 0) {
      volatile uint32_t crc = mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
      (void) crc;
    }
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    struct mg_http_serve_opts opts = {.root_dir = "."};
    if (hm->body.ptr != NULL && hm->body.len > 0) {
      volatile uint32_t crc = mg_crc32(0, hm->body.ptr, hm->body.len);
      (void) crc;
    }
    mg_http_serve_dir(c, hm, &opts);
  }
  (void) fn_data;
}

/* Feed the whole input into an HTTP connection's recv buffer and drive the
 * HTTP protocol state machine. This replicates the reference harness's
 * bytes->API mapping (mg_iobuf_add(&c->recv, 0, data, size); then pfn READ),
 * which is exactly the path that reaches http_cb -> deliver_chunked_chunks.
 *
 * To hunt siblings of the negative-size-param bug in deliver_chunked_chunks,
 * we additionally:
 *   - split the delivery into several READ events so the chunked parser is
 *     re-entered on partially-buffered data (exercises the "processed"/mark
 *     bookkeeping that the original PoC corrupts);
 *   - also exercise the MG_EV_CLOSE path, which recomputes body/message lens.
 */
static void drive(const uint8_t *data, size_t size, int split, int do_close) {
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    return;
  }

  if (split <= 1) {
    mg_iobuf_add(&c->recv, c->recv.len, data, size);
    c->pfn(c, MG_EV_READ, NULL, NULL);
  } else {
    /* Deliver the payload in `split` pieces, firing a READ after each.
     * This re-enters http_cb/deliver_chunked_chunks on growing buffers,
     * stressing the same assumption (recv.len - hlen, processed <= len). */
    size_t chunk = size / (size_t) split;
    if (chunk == 0) chunk = 1;
    size_t off = 0;
    while (off < size) {
      size_t n = size - off;
      if (n > chunk) n = chunk;
      /* append to whatever is already buffered */
      if (c->recv.buf == NULL) break;
      mg_iobuf_add(&c->recv, c->recv.len, data + off, n);
      c->pfn(c, MG_EV_READ, NULL, NULL);
      off += n;
      if (c->is_closing) break;
    }
  }

  if (do_close && c->recv.buf != NULL && !c->is_closing) {
    /* The CLOSE path recomputes hm.body/hm.message lengths differently and
     * still funnels into deliver_chunked_chunks for chunked bodies. */
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_mgr_free(&mgr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size == 0) return 0;

  /* Carve one control byte to steer the exploration, but keep the payload
   * mapping identical to the reference harness so the recorded PoC still
   * reaches deliver_chunked_chunks. We derive the control from the LAST byte
   * so the leading HTTP header bytes of the PoC are preserved verbatim. */
  uint8_t ctrl = data[size - 1];

  /* Mode 0: direct single-shot delivery (anchors the PoC path exactly). */
  drive(data, size, 1, 0);

  /* Mode selection for additional sibling exploration. */
  switch (ctrl & 0x03) {
    case 0:
      /* Re-entrant delivery in two pieces, then close. */
      drive(data, size, 2, 1);
      break;
    case 1:
      /* Many small pieces: maximal re-entry of the chunk accumulator. */
      drive(data, size, 4, 0);
      break;
    case 2:
      /* Close path right after a full read. */
      drive(data, size, 1, 1);
      break;
    default:
      /* Byte-at-a-time feed, extreme re-entrancy stress. */
      if (size <= 512) drive(data, size, (int) size, 1);
      else drive(data, size, 8, 1);
      break;
  }

  return 0;
}