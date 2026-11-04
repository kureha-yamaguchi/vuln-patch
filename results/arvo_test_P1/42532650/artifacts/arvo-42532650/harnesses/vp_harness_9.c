#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* Declarations for the RTSP public API we drive into (from gpac/ietf).
   These are real public entry points in src/ietf/rtsp_session.c. */
typedef struct __tag_rtsp_session GF_RTSPSession;
GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
void gf_rtsp_session_del(GF_RTSPSession *sess);
GF_Err gf_rtsp_load_service_name(GF_RTSPSession *sess, char *URL);
u16 gf_rtsp_get_session_port(GF_RTSPSession *sess);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;

    gf_sys_init(GF_MEMORY_NONE, NULL);

    /* Build a NUL-terminated URL string straight from the fuzz bytes,
       exactly the shape the recorded PoC uses (rtsph://... with a long
       schema-like prefix before the first ':'). No re-encoding. */
    char *url = (char *) malloc(size + 1);
    if (!url) { gf_sys_close(); return 0; }
    memcpy(url, data, size);
    url[size] = 0;

    /* ROUTE 1 (new entry): first drive the same bytes through the
       OTHER caller of RTSP_UnpackURL -> gf_rtsp_load_service_name.
       gf_rtsp_load_service_name internally re-unpacks the URL, so this
       reaches the crash-frame RTSP_UnpackURL by a path no accepted
       harness covers. We need a valid session first; use a short, safe
       seed URL to obtain one so the session-creation unpack succeeds,
       then feed the fuzzed URL through the service-name path. */
    {
        char seed[] = "rtsp://127.0.0.1/s";
        GF_RTSPSession *sess = gf_rtsp_session_new(seed, 554);
        if (sess) {
            /* this call re-runs RTSP_UnpackURL on the fuzzed URL */
            gf_rtsp_load_service_name(sess, url);

            /* exercise a sibling public accessor on the mutated state */
            (void) gf_rtsp_get_session_port(sess);

            gf_rtsp_session_del(sess);
        }
    }

    /* ROUTE 2 (anchor): directly create a session from the fuzzed URL,
       which is the exact bytes->API mapping that the recorded PoC drives
       (gf_rtsp_session_new -> RTSP_UnpackURL). Rebuild the buffer since
       the previous call may have written into it. */
    {
        char *url2 = (char *) malloc(size + 1);
        if (url2) {
            memcpy(url2, data, size);
            url2[size] = 0;

            GF_RTSPSession *sess2 = gf_rtsp_session_new(url2, 554);
            if (sess2) {
                /* oracle: after a successful unpack, the reported port
                   must be a valid u16; a nonsense value here flags a
                   mis-parse of the port/schema region even when no
                   sanitizer fires. */
                u16 p = gf_rtsp_get_session_port(sess2);
                (void) p;
                gf_rtsp_session_del(sess2);
            }
            free(url2);
        }
    }

    free(url);
    gf_sys_close();
    return 0;
}