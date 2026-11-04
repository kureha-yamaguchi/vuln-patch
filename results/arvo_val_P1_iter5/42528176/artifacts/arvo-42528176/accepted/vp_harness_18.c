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

// Handler: invariant oracles on what http_cb hands to the user.
static void fn(struct mg_connection *c, int ev, void *ev_data, void *fn_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    // When a full message is delivered, it must be entirely buffered.
    if (hm->message.len > c->recv.len) {
      fprintf(stderr,
              "[oracle:msg-exceeds-recv] message.len=%zu recv.len=%zu\n",
              (size_t) hm->message.len, (size_t) c->recv.len);
      abort();
    }
    if (hm->body.len > hm->message.len) {
      fprintf(stderr,
              "[oracle:body-exceeds-msg] body.len=%zu message.len=%zu\n",
              (size_t) hm->body.len, (size_t) hm->message.len);
      abort();
    }
    mg_http_reply(c, 200, "", "ok\n");
  } else if (ev == MG_EV_HTTP_CHUNK) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (hm->chunk.len > 0 && c->recv.buf != NULL) {
      const char *b = (const char *) c->recv.buf;
      const char *p = hm->chunk.ptr;
      if (p < b || (size_t) (p - b) > c->recv.len ||
          hm->chunk.len > c->recv.len - (size_t) (p - b)) {
        fprintf(stderr,
                "[oracle:chunk-outside-recv] off=%ld len=%zu recv.len=%zu\n",
                (long) (p - b), (size_t) hm->chunk.len,
                (size_t) c->recv.len);
        abort();
      }
    }
  }
  (void) fn_data;
}

static void reset_recv(struct mg_connection *c) {
  if (c->recv.len > 0) mg_iobuf_del(&c->recv, 0, c->recv.len);
  c->pfn_data = NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  mg_log_set(MG_LL_NONE);
  if (size == 0) return 0;

  struct mg_tcpip_if mif = {.ip = 0x01020304,
                            .mask = 255,
                            .gw = 0x01010101,
                            .driver = &mg_tcpip_driver_mock};
  struct mg_mgr mgr;
  mg_mgr_init(&mgr);
  mg_tcpip_init(&mgr, &mif);

  // ---- Route 1 (H3): server-side listener, non-chunked request with a
  // fuzzer-owned Content-Length value and trailing body bytes.
  struct mg_connection *lc = mg_http_listen(&mgr, "http://0.0.0.0:12346", fn,
                                            NULL);
  if (lc != NULL && size >= 2) {
    static const char *extra[] = {
        "",
        "Transfer-Encoding: identity\r\n",
        "Content-Length: 0\r\n",
        "Connection: close\r\n",
        "Content-Length: 99999999999999999999\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Host: x\r\n",
        "Content-Length:\r\n",
    };
    size_t cl_len = (size_t) (data[0] % 32);
    const char *ex = extra[data[1] % (sizeof(extra) / sizeof(extra[0]))];
    const uint8_t *rest = data + 2;
    size_t rest_len = size - 2;
    if (cl_len > rest_len) cl_len = rest_len;
    const char *head = "POST / HTTP/1.1\r\nContent-Length: ";
    size_t hl = strlen(head), el = strlen(ex);
    size_t total = hl + cl_len + 2 + el + 2 + (rest_len - cl_len);
    char *req = (char *) malloc(total + 1);
    if (req != NULL) {
      size_t o = 0;
      memcpy(req + o, head, hl), o += hl;
      memcpy(req + o, rest, cl_len), o += cl_len;
      memcpy(req + o, "\r\n", 2), o += 2;
      memcpy(req + o, ex, el), o += el;
      memcpy(req + o, "\r\n", 2), o += 2;
      memcpy(req + o, rest + cl_len, rest_len - cl_len), o += rest_len - cl_len;
      req[o] = '\0';

      lc->is_accepted = 1;
      mg_iobuf_add(&lc->recv, 0, req, o);
      mg_call(lc, MG_EV_READ, NULL);
      lc->is_resp = 0;
      // Deliver the same request again, then close mid-body.
      reset_recv(lc);
      mg_iobuf_add(&lc->recv, 0, req, o);
      mg_call(lc, MG_EV_CLOSE, NULL);
      lc->is_resp = 0;
      reset_recv(lc);
      free(req);
    }
  }

  // ---- Route 2: raw bytes into a listener connection (same mapping as the
  // reference harness: data appended verbatim to recv, then READ).
  struct mg_connection *rc = mg_http_listen(&mgr, "http://0.0.0.0:12347", fn,
                                            NULL);
  if (rc != NULL) {
    rc->is_accepted = 1;
    mg_iobuf_add(&rc->recv, 0, data, size);
    mg_call(rc, MG_EV_READ, NULL);
    rc->is_resp = 0;
    reset_recv(rc);
  }

  // ---- Route 3: reference anchor (client connection), READ then CLOSE.
  struct mg_connection *c =
      mg_http_connect(&mgr, "http://localhost:12345", fn, NULL);
  if (c != NULL) {
    mg_iobuf_add(&c->recv, 0, data, size);
    c->pfn(c, MG_EV_READ, NULL, NULL);
    c->is_resp = 0;
    reset_recv(c);
    mg_iobuf_add(&c->recv, 0, data, size);
    c->pfn(c, MG_EV_CLOSE, NULL, NULL);
    reset_recv(c);
  }

  mg_mgr_free(&mgr);
  mg_tcpip_free(&mif);
  return 0;
}