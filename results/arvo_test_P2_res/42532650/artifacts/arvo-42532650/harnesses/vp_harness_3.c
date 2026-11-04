#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/ietf.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0) return 0;
    if (size > 65536) return 0;

    /* Carve a NUL-terminated URL string straight from the fuzz bytes,
       exactly as the PoC was shaped (raw bytes -> URL string). */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* ROUTE 1: direct public entry point into RTSP_UnpackURL.
       gf_rtsp_session_new() -> RTSP_UnpackURL() (the anchored touched region). */
    GF_RTSPSession *sess = gf_rtsp_session_new(url, 554);

    /* ROUTE 2 (new, uncovered): drive the SAME bytes through the sibling
       entry gf_rtsp_load_service_name(), which also calls RTSP_UnpackURL().
       No accepted harness reaches RTSP_UnpackURL by this path. */
    if (sess) {
        /* refresh url since gf_rtsp_session_new may have mutated it in-place
           (it nulls '?' separators etc.) */
        memcpy(url, data, size);
        url[size] = 0;
        gf_rtsp_load_service_name(sess, url);

        gf_rtsp_session_del(sess);
    } else {
        /* Even when session creation failed on the server/service parse,
           still exercise the service-name parse path against a freshly
           created session if we can get one on a trivially valid URL,
           then replay the fuzzed service string through it. */
        GF_RTSPSession *s2 = gf_rtsp_session_new("rtsp://127.0.0.1/", 554);
        if (s2) {
            memcpy(url, data, size);
            url[size] = 0;
            gf_rtsp_load_service_name(s2, url);
            gf_rtsp_session_del(s2);
        }
    }

    free(url);
    return 0;
}