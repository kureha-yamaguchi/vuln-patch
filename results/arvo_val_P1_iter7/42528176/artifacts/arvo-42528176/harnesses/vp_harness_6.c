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
  // Keep a lightweight handler; avoid serving files to stay fast.
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    // touch message fields, do nothing heavy
    mg_crc32(0, hm->uri.ptr, hm->uri.len);
  }
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  }
  (void) fn_data;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  // Need enough bytes to carve a split count and split points, plus a payload.
  if (size < 4) return 0;

  // Carve how the fuzzer fragments the delivery.
  // byte0: number of delivery segments (1..8), controls re-entry depth
  // byte1,byte2: raw split offsets (scaled into payload range)
  uint8_t nseg_raw = data[0];
  uint8_t split_a = data[1];
  uint8_t split_b = data[2];

  const uint8_t *payload = data + 3;
  size_t plen = size - 3;
  if (plen == 0) return 0;

  size_t nseg = (size_t) (nseg_raw % 7) + 2;  // 2..8 segments -> force fragmentation

  // Compute segment boundaries inside [0, plen]. Fuzzer owns these fully; we
  // deliberately DO NOT clamp them to "safe" values -- we want the next
  // MG_EV_READ to arrive with a stale `processed` mark relative to the new len.
  // Build an array of cut positions.
  size_t cuts[8];
  size_t ncuts = nseg - 1;
  if (ncuts > 8) ncuts = 8;

  // Derive cut positions from the carve bytes and the payload itself so that
  // the fuzzer can steer each split; keep them within [0, plen] but allow
  // arbitrary ordering (including equal cuts = empty reads).
  for (size_t i = 0; i < ncuts; i++) {
    uint8_t s = (i == 0) ? split_a : (i == 1) ? split_b : payload[i % plen];
    cuts[i] = (plen == 0) ? 0 : ((size_t) s * plen) / 256;
  }

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  // We need a real connection with an http pfn installed. Use the loopback
  // TCP/IP stack like the reference harness, but drive delivery ourselves.
  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, fn, NULL);
  if (c == NULL) {
    mg_tcpip_free(&mif);
    mg_mgr_free(&mgr);
    return 0;
  }

  // Deliver the payload in fragments, invoking the http pfn after each
  // fragment. This is the NEW ROUTE: repeated re-entry into http_cb ->
  // deliver_chunked_chunks with an accumulating pfn_data `processed` mark,
  // feeding mg_iobuf_del(&c->recv, hlen + processed, del) with operands that
  // may become inconsistent once a later fragment's recv.len is smaller than
  // the previously-recorded processed mark.
  size_t pos = 0;
  size_t cut_i = 0;
  while (pos < plen) {
    size_t next;
    if (cut_i < ncuts) {
      size_t cut = cuts[cut_i++];
      next = (cut > pos && cut <= plen) ? cut : plen;
    } else {
      next = plen;
    }
    if (next <= pos) next = pos + 1;      // ensure forward progress
    if (next > plen) next = plen;

    size_t seg_len = next - pos;

    // Append this fragment to the connection's recv buffer, exactly as the
    // reference harness builds input (raw bytes, no re-encoding, no length
    // prefix) -- this preserves the PoC's bytes-to-API mapping.
    mg_iobuf_add(&c->recv, c->recv.len, payload + pos, seg_len);

    // Fire the read callback: this re-enters http_cb, which (for a chunked
    // body) runs deliver_chunked_chunks and ultimately mg_iobuf_del with the
    // carried-over `processed` value.
    if (c->pfn != NULL) {
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    pos = next;

    // If the library consumed and freed/cleared the connection, stop.
    if (c->is_closing || c->is_draining) break;
  }

  // Final flush via MG_EV_CLOSE path too, to drive the alternate hm.body.len
  // arithmetic (sibling surface) while pfn_data still carries a mark.
  if (c->pfn != NULL && !c->is_closing) {
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
  }

  mg_tcpip_free(&mif);
  mg_mgr_free(&mgr);
  return 0;
}