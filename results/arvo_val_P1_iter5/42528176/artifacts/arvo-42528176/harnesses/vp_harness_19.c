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

static void sink_fn(struct mg_connection *c, int ev, void *ev_data,
                    void *fn_data) {
  // Minimal handler: do not generate a response (keep is_resp clear so the
  // delivery helpers keep processing), just touch the message.
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    (void) mg_crc32(0, hm->uri.ptr, hm->uri.len);
  }
  (void) c;
  (void) fn_data;
}

// Oracle: the shared iobuf-delete primitive assumes ofs + len <= io->len.
// deliver_normal_chunks / http_cb pass hm.message.len (derived from an
// attacker-controlled Content-Length) to mg_iobuf_del against c->recv.
// If a parsed message claims message.len that overshoots the buffered bytes
// in a way that would make (ofs + len) wrap negative on delete, report it.
static void oracle_check_msglen(const struct mg_http_message *hm,
                                size_t recv_len) {
  // body.ptr must lie inside the message; a negative body length computed as
  // message.len - (body.ptr - message.ptr) is the exact underflow H4 targets.
  if (hm->message.ptr != NULL && hm->body.ptr != NULL &&
      hm->body.ptr >= hm->message.ptr) {
    size_t body_ofs = (size_t) (hm->body.ptr - hm->message.ptr);
    if (hm->message.len < body_ofs) {
      fprintf(stderr,
              "[oracle:msglen] message.len(%zu) < body offset(%zu) "
              "-> body.len underflow feeds mg_iobuf_del\n",
              hm->message.len, body_ofs);
      abort();
    }
  }
  (void) recv_len;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);

  if (size < 1) return 0;

  // ---- Carve controlling fields --------------------------------------------
  // byte 0: mode selector / knobs
  uint8_t ctl = data[0];
  const uint8_t *body = data + 1;
  size_t body_len = size - 1;

  // The declared Content-Length is taken from the first few fuzz bytes so the
  // fuzzer can make it inconsistent with the actually-buffered body. We leave
  // the full range open (do not clamp to body_len).
  uint32_t declared_cl = 0;
  if (body_len >= 4) {
    declared_cl = (uint32_t) body[0] | ((uint32_t) body[1] << 8) |
                  ((uint32_t) body[2] << 16) | ((uint32_t) body[3] << 24);
    body += 4;
    body_len -= 4;
  } else {
    declared_cl = (uint32_t) body_len;
  }

  // ---- Build a non-chunked HTTP request container --------------------------
  // Fixed request line + Content-Length header; splice fuzz bytes into the
  // Content-Length value and into the body. This lands in deliver_normal_chunks
  // (mg_is_chunked false) and ultimately http_cb's mg_iobuf_del(recv,0,
  // hm.message.len) path.
  //
  // We assemble into a heap buffer and feed it via the recv iobuf, mirroring
  // the reference harness's byte->API mapping (raw bytes in, no re-encoding).
  char head[128];
  int hn = mg_snprintf(head, sizeof(head),
                       "POST /x HTTP/1.1\r\nContent-Length: %u\r\n\r\n",
                       (unsigned) declared_cl);
  if (hn < 0) return 0;
  if ((size_t) hn >= sizeof(head)) hn = (int) sizeof(head) - 1;

  size_t total = (size_t) hn + body_len;

  struct mg_mgr mgr;
  mg_mgr_init(&mgr);

  // Need the TCP/IP stack set up so mg_http_connect yields a usable connection
  // whose c->pfn is the HTTP handler (http_cb), as in the reference harness.
  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  mg_tcpip_init(&mgr, &mif);

  const char *url = "http://localhost:12345";
  struct mg_connection *c = mg_http_connect(&mgr, url, sink_fn, NULL);
  if (c == NULL) {
    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
    return 0;
  }

  // Populate the receive buffer: header first, then the fuzzed body bytes.
  mg_iobuf_add(&c->recv, c->recv.len, head, (size_t) hn);
  if (body_len > 0) mg_iobuf_add(&c->recv, c->recv.len, body, body_len);

  // Independently parse what we assembled to run the contract oracle before the
  // library deletes anything from the buffer.
  struct mg_http_message hm;
  int hlen = mg_http_parse((const char *) c->recv.buf, c->recv.len, &hm);
  if (hlen > 0) {
    // Pre-delivery: body.len is derived from Content-Length vs buffered data.
    oracle_check_msglen(&hm, c->recv.len);

    // Also model the MG_EV_CLOSE recompute that http_cb performs, which then
    // feeds mg_iobuf_del(recv, 0, message.len): message.len = recv.len,
    // body.len = message.len - (body.ptr - message.ptr).
    struct mg_http_message hm_close = hm;
    hm_close.message.len = c->recv.len;
    oracle_check_msglen(&hm_close, c->recv.len);
  }

  // ---- Drive the real API into the touched region --------------------------
  // Route selection: exercise both the normal READ path and the CLOSE path
  // (the latter recomputes message.len from recv.len and still routes through
  // the shared mg_iobuf_del primitive).
  if (c->pfn != NULL) {
    if (ctl & 1) {
      // CLOSE path first: triggers hm.message.len = c->recv.len recompute,
      // then deliver_normal_chunks + mg_iobuf_del(recv, 0, message.len).
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    } else {
      // Standard READ path through http_cb -> deliver_normal_chunks.
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }

    // Re-entrant second delivery: if the first call left partial state in the
    // recv buffer / pfn_data, a second READ re-enters http_cb with a possibly
    // inconsistent recv.len vs message.len, re-exercising mg_iobuf_del.
    if ((ctl & 2) && c->recv.buf != NULL && c->recv.len > 0) {
      c->pfn(c, MG_EV_READ, NULL, NULL);
    }
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}