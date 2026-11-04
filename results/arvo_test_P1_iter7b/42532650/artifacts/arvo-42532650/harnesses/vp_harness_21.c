#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* public exported RTSP client API (reaches RTSP_UnpackURL) */
GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
void gf_rtsp_session_del(GF_RTSPSession *sess);

static void ensure_init(void)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MEMORY_NONE, NULL);
        inited = 1;
    }
}

/*
 * H1 variant route: instead of the filelist/rtp-input path the PoC took,
 * drive an over-long-scheme rtsp-family URL into:
 *   (a) gf_rtsp_session_new  -> RTSP_UnpackURL   (narrowest public surface)
 *   (b) gf_filter_connect_source -> gf_fs_load_source_dest_internal
 *       -> rtp input filter -> rtpin_rtsp_new -> gf_rtsp_session_new
 *       -> RTSP_UnpackURL  (a connect_source front-end, not filelist)
 *
 * The controlling field is "number of characters before the first ':'",
 * i.e. the scheme length. We let the fuzzer own it: the first byte picks
 * how many filler chars we prepend before a literal "rtsp" token, then the
 * rest of the fuzz bytes form the URL body. We do NOT clamp the scheme
 * length to a safe value.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 1) return 0;

    /* carve controlling field: scheme padding length (fuzzer owns full range) */
    u32 pad = (u32) data[0];          /* 0..255 bytes of scheme filler */
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /* Build URL: [pad filler]'rtsp'[body]
     * The filler chars live before the first ':' coming from the body,
     * so the scheme part handed to RTSP_UnpackURL can exceed 9 chars.
     * We keep the PoC's bytes-to-API mapping for the body (raw splice).
     */
    size_t url_len = pad + 4 /*"rtsp"*/ + body_len;
    char *url = (char *) malloc(url_len + 1);
    if (!url) return 0;

    size_t off = 0;
    for (u32 k = 0; k < pad; k++) url[off++] = 'r';  /* filler scheme chars */
    memcpy(url + off, "rtsp", 4); off += 4;
    if (body_len) memcpy(url + off, body, body_len);
    off += body_len;
    url[off] = 0;

    /* Route (a): direct public RTSP client entry point.
     * This passes url straight into RTSP_UnpackURL with the fixed
     * char schema[10] local buffer. */
    GF_RTSPSession *sess = gf_rtsp_session_new(url, 554);
    if (sess) gf_rtsp_session_del(sess);

    /* Route (b): go through the filter session connect_source front door,
     * which resolves the source to the rtp input filter and thence through
     * rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL. This is the
     * out_rtsp-style / connect_source path, distinct from the filelist path
     * the recorded PoC exercised. We build a second URL with an explicit
     * "://host/service" body so resolution actually reaches the rtp filter. */
    {
        /* Build a well-formed-ish rtsp URL whose scheme is over-long:
         * prepend filler, then "rtsp://127.0.0.1/" + fuzzed service tail. */
        size_t tail = body_len > 64 ? 64 : body_len;
        size_t u2_len = pad + 4 + 3 /*"://"*/ + 9 /*"127.0.0.1"*/ + 1 /*"/"*/ + tail;
        char *u2 = (char *) malloc(u2_len + 1);
        if (u2) {
            size_t o = 0;
            for (u32 k = 0; k < pad; k++) u2[o++] = 'r';
            memcpy(u2 + o, "rtsp", 4); o += 4;
            memcpy(u2 + o, "://", 3); o += 3;
            memcpy(u2 + o, "127.0.0.1", 9); o += 9;
            u2[o++] = '/';
            if (tail) memcpy(u2 + o, body, tail), o += tail;
            u2[o] = 0;

            GF_FilterSession *fs = gf_fs_new_defaults(GF_FS_FLAG_NO_BLOCKING);
            if (fs) {
                GF_Err e;
                /* Create a dummy filter to use as the connect_source origin. */
                GF_Filter *hub = gf_fs_new_filter(fs, "fuzz_hub", 0, &e);
                if (hub) {
                    GF_Filter *src = gf_filter_connect_source(hub, u2, NULL, GF_FALSE, &e);
                    (void) src;
                }
                /* let the session resolve/initialize the rtp filter */
                gf_fs_run(fs);
                gf_fs_del(fs);
            }
            free(u2);
        }
    }

    free(url);
    return 0;
}