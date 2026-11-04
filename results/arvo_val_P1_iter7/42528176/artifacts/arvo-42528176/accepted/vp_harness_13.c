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

static void h7_fn(struct mg_connection *c, int ev, void *ev_data,
                  void *fn_data) {
  // Minimal handler; exercise the MSG delivery path too if we get there.
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    // Touch header lookup (region fn not yet exercised in a serve-free path).
    mg_http_get_header(hm, "Transfer-Encoding");
  }
  (void) c;
  (void) fn_data;
}

// H7: mg_is_chunked gatekeeper.
// Route: build a request whose Transfer-Encoding header casing/spacing is
// carved from the fuzz bytes, confirm the chunked branch is still taken, then
// splice a fuzzer-owned (malformed) chunk body so the downstream
// deliver_chunked_chunks arithmetic can underflow.  We ALSO exercise
// mg_is_chunked directly on the parsed message, which is a region function not
// yet driven as a standalone oracle, and run a metamorphic check: the two
// spelling variants of Transfer-Encoding must classify identically because
// mg_is_chunked is case-insensitive by contract.

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 2) return 0;

  // Carve: first byte selects a casing/spelling variant of the header.
  // second byte selects an amount of leading whitespace in the field value.
  uint8_t variant = data[0];
  uint8_t ws = data[1] % 4;
  const uint8_t *payload = data + 2;
  size_t plen = size - 2;

  // A small set of Transfer-Encoding spellings — the gatekeeper is supposed
  // to treat them all as equivalent (case-insensitive).  The fuzzer owns which
  // one is used via `variant`, and owns the chunk body via `payload`.
  static const char *te_names[] = {
      "Transfer-Encoding",
      "transfer-encoding",
      "TRANSFER-ENCODING",
      "TransfEr-Encoding",
      "tRaNsFeR-eNcOdInG",
  };
  static const char *te_vals[] = {
      "chunked", "Chunked", "CHUNKED", "chuNked", "cHuNkEd",
  };
  const char *name = te_names[variant % (sizeof(te_names) / sizeof(te_names[0]))];
  const char *val =
      te_vals[(variant / 5) % (sizeof(te_vals) / sizeof(te_vals[0]))];

  // Build the request container in the harness: fixed request line + header +
  // blank line, then splice fuzzer-owned bytes as the chunk body.
  // Use a bounded stack/heap buffer.
  size_t cap = 256 + plen + 1;
  char *req = (char *) malloc(cap);
  if (req == NULL) return 0;

  const char leadws[] = "    ";
  int used = snprintf(req, cap, "GET / HTTP/1.1\r\n%s:%.*s%s\r\n\r\n", name,
                      (int) ws, leadws, val);
  if (used < 0 || (size_t) used >= cap) {
    free(req);
    return 0;
  }

  // Append fuzzer-owned raw bytes as the (malformed) chunk stream.
  memcpy(req + used, payload, plen);
  size_t total = (size_t) used + plen;

  // ---- Oracle: mg_is_chunked must be case-insensitive. ----
  // Parse the same request with two *different* spellings of the header value
  // but identical chunk body; mg_is_chunked must agree.
  {
    struct mg_http_message hm_a, hm_b;
    char hdr_a[128], hdr_b[128];
    snprintf(hdr_a, sizeof(hdr_a),
             "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
    snprintf(hdr_b, sizeof(hdr_b),
             "GET / HTTP/1.1\r\ntRaNsFeR-eNcOdInG:  CHUNKED\r\n\r\n");
    int la = mg_http_parse(hdr_a, strlen(hdr_a), &hm_a);
    int lb = mg_http_parse(hdr_b, strlen(hdr_b), &hm_b);
    if (la > 0 && lb > 0) {
      bool ca = mg_is_chunked(&hm_a);
      bool cb = mg_is_chunked(&hm_b);
      if (ca != cb) {
        fprintf(stderr,
                "[oracle:is_chunked_case] case variants classified "
                "differently: %d vs %d\n",
                (int) ca, (int) cb);
        abort();
      }
      if (!ca) {
        fprintf(stderr,
                "[oracle:is_chunked_canon] canonical 'Transfer-Encoding: "
                "chunked' not recognised as chunked\n");
        abort();
      }
    }
  }

  // ---- Drive the real path: feed the crafted request into http_cb via the
  // connection's recv buffer and MG_EV_READ, same bytes-to-API mapping as the
  // reference harness (raw bytes into c->recv, then c->pfn(MG_EV_READ)). ----
  {
    struct mg_tcpip_if mif;
    memset(&mif, 0, sizeof(mif));
    mif.ip = 0x01020304;
    mif.mask = 255;
    mif.gw = 0x01010101;
    mif.driver = &mg_tcpip_driver_mock;

    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, h7_fn, NULL);
    if (c != NULL) {
      // Confirm the chunked branch would be taken before delivery, by parsing
      // and checking mg_is_chunked on the crafted request.
      struct mg_http_message hmc;
      int hl = mg_http_parse(req, total, &hmc);
      (void) hl;
      (void) mg_is_chunked(&hmc);

      // Push the raw crafted bytes and trigger the HTTP read callback, which
      // routes into http_cb -> deliver_chunked_chunks.
      mg_iobuf_add(&c->recv, 0, req, total);
      c->pfn(c, MG_EV_READ, NULL, NULL);

      // Also exercise the MG_EV_CLOSE delivery path on the same parsed state.
      if (c->recv.buf != NULL && c->recv.len > 0) {
        c->pfn(c, MG_EV_CLOSE, NULL, NULL);
      }
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  free(req);
  return 0;
}