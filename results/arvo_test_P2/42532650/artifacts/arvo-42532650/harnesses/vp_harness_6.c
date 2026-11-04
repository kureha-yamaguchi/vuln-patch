#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Opaque RTSP session type from the IETF module (src/ietf/rtsp_session.c).
   These are real exported (GF_EXPORT) symbols; declared minimally here to
   reach them through the public API without depending on a header path we
   cannot verify compiles in this build. */
typedef struct __tag_rtsp_session GF_RTSPSession;

GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
GF_Err gf_rtsp_load_service_name(GF_RTSPSession *sess, char *URL);
void gf_rtsp_session_del(GF_RTSPSession *sess);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0) return 0;
    if (size > (1u << 20)) return 0; /* keep inputs bounded */

    /* Carve a NUL-terminated URL string straight from the fuzz bytes.
       Same bytes-to-API mapping as the recorded PoC (an rtsp*:// URL). */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* ROUTE 1 (anchor): the touched function is reached here via
       gf_rtsp_session_new -> RTSP_UnpackURL. A copy of the URL is used so
       the two routes see identical, independent buffers. */
    char *url1 = (char *) malloc(size + 1);
    if (url1) {
        memcpy(url1, url, size + 1);
        GF_RTSPSession *sess = gf_rtsp_session_new(url1, 554);
        if (sess) {
            /* ROUTE 2 (new, uncovered): gf_rtsp_load_service_name is the
               OTHER caller of RTSP_UnpackURL per the call graph and is not
               reached by any accepted harness. Drive the same fuzzed URL
               into the touched region along this distinct caller path. */
            char *url2 = (char *) malloc(size + 1);
            if (url2) {
                memcpy(url2, url, size + 1);
                gf_rtsp_load_service_name(sess, url2);
                free(url2);
            }
            gf_rtsp_session_del(sess);
        }
        free(url1);
    }

    free(url);
    return 0;
}