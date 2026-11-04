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

static void fn_close(struct mg_connection *c, int ev, void *ev_data,
                     void *fn_data) {
  // Drive the chunk event explicitly so getchunk/mg_str_n paths run,
  // and exercise mg_http_get_header on the parsed message.
  if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    // Touch chunk span through a real str API (mg_str_n / mg_vcasecmp region).
    mg_crc32(0, hm->chunk.ptr, hm->chunk.len);
  } else if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    // mg_http_get_header is in the region but not yet exercised.
    struct mg_str *te = mg_http_get_header(hm, "Transfer-Encoding");
    if (te != NULL) mg_crc32(0, te->ptr, te->len);
  }
  (void) fn_data;
  (void) c;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  // ---- Oracle, using mg_http_parse + mg_is_chunked + mg_http_get_header ----
  // These are read-only parse-time relations the root cause depends on:
  // http_cb trusts hlen (<= recv.len) and that the body pointer lies within
  // the parsed message. If mg_http_parse returns hlen>len or an out-of-range
  // body pointer for an input it accepts, every downstream subtraction in
  // deliver_chunked_chunks underflows. No sanitizer checks this relation.
  {
    struct mg_http_message hm;
    int hlen = mg_http_parse((const char *) data, size, &hm);
    if (hlen > 0) {
      // Relation 1: parsed header length must not exceed the buffer.
      if ((size_t) hlen > size) {
        fprintf(stderr,
                "[oracle:hlen-gt-len] hlen=%d exceeds size=%zu\n", hlen, size);
        abort();
      }
      // Relation 2: body pointer must sit inside [message.ptr, message.ptr+len].
      if (hm.body.ptr != NULL && hm.message.ptr != NULL) {
        if (hm.body.ptr < hm.message.ptr) {
          fprintf(stderr,
                  "[oracle:body-before-msg] body.ptr before message.ptr\n");
          abort();
        }
        size_t body_ofs = (size_t) (hm.body.ptr - hm.message.ptr);
        // message.len must be able to cover the header offset to the body.
        if (hm.message.len != 0 && body_ofs > hm.message.len) {
          fprintf(stderr,
                  "[oracle:body-ofs-gt-msglen] body_ofs=%zu msg.len=%zu\n",
                  body_ofs, hm.message.len);
          abort();
        }
      }
      // Relation 3 (chunked): mg_is_chunked implies TE header really present.
      bool chunked = mg_is_chunked(&hm);
      struct mg_str *te = mg_http_get_header(&hm, "Transfer-Encoding");
      if (chunked && te == NULL) {
        fprintf(stderr,
                "[oracle:chunked-no-te] mg_is_chunked true but no TE header\n");
        abort();
      }
    }
  }

  // ---- New route: deliver the same bytes through the MG_EV_CLOSE path ----
  // The accepted harnesses only use MG_EV_READ. On the close path http_cb
  // recomputes hm.message.len = recv.len and hm.body.len from body.ptr, then
  // still calls deliver_chunked_chunks when Transfer-Encoding: chunked is
  // present (H1-adjacent, but reached here via EV_CLOSE from mg_mgr_poll /
  // the connection pfn). This feeds the same untrusted lengths into
  // mg_iobuf_add / mg_iobuf_resize-driven subtractions (H5) along a path the
  // fix did not harden for close.
  {
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, fn_close, NULL);
    if (c != NULL) {
      // Feed the raw PoC bytes exactly like the reference harness does:
      // append to recv iobuf verbatim, no length prefix, no re-encoding.
      mg_iobuf_add(&c->recv, c->recv.len, data, size);

      // Route A: close path first. http_cb for MG_EV_CLOSE sets
      // message.len = recv.len and delivers chunks if chunked.
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);

      // Route B: if data remains, also drive a READ so getchunk advances
      // c->pfn_data across what looks like a second read of the same stream.
      if (c->recv.buf != NULL && c->recv.len > 0) {
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  // ---- Second connection: incremental feed so mg_iobuf_add is called with
  // attacker-controlled byte counts split in two, stressing the resize path
  // (H5) with partial chunk framing that leaves c->pfn_data mid-chunk. ----
  if (size >= 2) {
    struct mg_tcpip_if mif = {.ip = 0x01020304,
                              .mask = 255,
                              .gw = 0x01010101,
                              .driver = &mg_tcpip_driver_mock};
    struct mg_mgr mgr;
    mg_mgr_init(&mgr);
    mg_tcpip_init(&mgr, &mif);

    const char *url = "http://localhost:12345";
    struct mg_connection *c = mg_http_connect(&mgr, url, fn_close, NULL);
    if (c != NULL) {
      // Carve a split point from the first byte, bounded to the payload.
      size_t split = (size_t) data[0] % size;
      if (split == 0) split = 1;

      // First partial read: headers (and maybe part of first chunk).
      mg_iobuf_add(&c->recv, c->recv.len, data, split);
      c->pfn(c, MG_EV_READ, NULL, NULL);

      // Second read: remaining bytes, so processed (c->pfn_data) is carried
      // forward and getchunk's dl can drive len-ofs / hlen+processed negative.
      if (split < size) {
        mg_iobuf_add(&c->recv, c->recv.len, data + split, size - split);
        c->pfn(c, MG_EV_READ, NULL, NULL);
      }

      // Finally close to run the recompute path with stale pfn_data.
      c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    }

    mg_mgr_free(&mgr);
    mg_tcpip_free(&mif);
  }

  return 0;
}