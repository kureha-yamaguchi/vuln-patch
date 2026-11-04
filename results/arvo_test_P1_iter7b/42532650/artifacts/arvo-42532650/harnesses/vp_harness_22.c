#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* RTSP session type is opaque here; forward declare and the real public
 * GF_EXPORT symbols are provided by libgpac. u16/GF_RTSPSession come via
 * gpac/tools.h (pulled by gpac/filters.h). */
typedef struct __tag_rtsp_session GF_RTSPSession;
GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
void gf_rtsp_session_del(GF_RTSPSession *sess);

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_init = 1;
    }

    if (size < 4) return 0;

    /* ---- carve a scheme length from first byte, give fuzzer full range ---- */
    size_t scheme_len = (size_t) data[0]; /* 0..255, deliberately unbounded */
    const uint8_t *body = data + 1;
    size_t body_size = size - 1;

    /* Build an RTSP-family URL: <scheme>://host/service
       The scheme part length is attacker-controlled (the controlling field
       that drives RTSP_UnpackURL's unbounded schema[10] copy).
       We bias the scheme text to start with an rtsp-family token so the
       stricmp() checks pass for well-formed cases while still letting the
       fuzzer push the ':'-position arbitrarily far. */
    if (scheme_len > body_size) scheme_len = body_size;

    /* total: scheme_len + strlen("://") + rest + NUL */
    size_t rest = body_size - scheme_len;
    size_t urlcap = scheme_len + 3 + rest + 64;
    char *url = (char *) malloc(urlcap + 1);
    if (!url) return 0;

    size_t off = 0;
    /* seed the right dialect: begin with "rtsph" so the function treats it as
       an rtsp-family URL even when scheme is long (the overflow precedes the
       stricmp anyway, but this keeps well-formed seeds valid). */
    const char *seed = "rtsph";
    size_t seedlen = strlen(seed);
    for (size_t i = 0; i < scheme_len; i++) {
        /* fill scheme region with bytes from the fuzzer, but keep them
           printable non-':' so the loop in RTSP_UnpackURL keeps copying */
        char c;
        if (i < seedlen && scheme_len >= seedlen) {
            c = seed[i];
        } else {
            c = (char) body[i];
            if (c == ':' || c == 0 || c == '/' || c == '?') c = 'a';
        }
        url[off++] = c;
    }
    url[off++] = ':';
    url[off++] = '/';
    url[off++] = '/';
    /* host */
    url[off++] = 'h';
    url[off++] = 'o';
    url[off++] = 's';
    url[off++] = 't';
    url[off++] = '/';
    /* service: remaining fuzz bytes */
    for (size_t i = scheme_len; i < body_size && off < urlcap; i++) {
        char c = (char) body[i];
        if (c == 0) c = 's';
        url[off++] = c;
    }
    url[off] = 0;

    /* ---------- NEW ROUTE: drive the URL through the filter session's
       source-support probe and a connect_source call on a fresh filter,
       exercising gf_fs_is_supported_source / gf_fs_new_filter /
       gf_filter_connect_source before the RTSP anchor. ---------- */
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (fs) {
        /* probe path: gf_fs_is_supported_source -> gf_fs_load_source_dest_internal
           -> ... -> RTSP_UnpackURL (for_source=TRUE, probe branch) */
        gf_fs_is_supported_source(fs, url, NULL);

        /* connect_source route via a standalone created filter */
        GF_Err e;
        GF_Filter *f = gf_fs_new_filter(fs, "reframer", 0, &e);
        if (f) {
            GF_Err ce;
            gf_filter_connect_source(f, url, NULL, GF_FALSE, &ce);
        }
        gf_fs_del(fs);
    }

    /* ---------- ANCHOR: narrowest public surface into RTSP_UnpackURL ----------
       gf_rtsp_session_new forwards sURL straight into the unbounded schema copy.
       RTSP_UnpackURL mutates the string in place, so pass a private copy. */
    {
        char *u2 = (char *) malloc(off + 1);
        if (u2) {
            memcpy(u2, url, off + 1);
            GF_RTSPSession *sess = gf_rtsp_session_new(u2, 554);
            if (sess) gf_rtsp_session_del(sess);
            free(u2);
        }
    }

    free(url);
    return 0;
}