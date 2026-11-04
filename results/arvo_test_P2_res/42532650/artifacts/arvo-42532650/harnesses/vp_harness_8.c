#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* Public RTSP API from gpac/ietf.h is pulled in via gpac/filters.h in gpac;
   declare the entry points we call to be safe about visibility. These are
   GF_EXPORT public symbols in src/ietf/rtsp_session.c. */
typedef struct __tag_rtsp_session GF_RTSPSession;

GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
GF_Err gf_rtsp_load_service_name(GF_RTSPSession *sess, char *URL);
void gf_rtsp_session_del(GF_RTSPSession *sess);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;

    /* Carve a NUL-terminated URL string straight from the fuzzed bytes,
       the same mapping the recorded PoC used (raw bytes -> URL string,
       no length prefix, no re-encoding). */
    char *url = (char *)malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* Route 1 (NEW): create a session via the public constructor, which
       itself drives RTSP_UnpackURL on the same URL. This anchors the
       known crash site while using a benign-length default port path.
       We pass a working copy because the parser mutates the string. */
    char *url_copy = (char *)malloc(size + 1);
    if (!url_copy) {
        free(url);
        return 0;
    }
    memcpy(url_copy, url, size + 1);

    GF_RTSPSession *sess = gf_rtsp_session_new(url_copy, 554);

    /* Route 2 (NEW, uncovered): gf_rtsp_load_service_name is a sibling
       caller of RTSP_UnpackURL that no accepted harness reaches. Drive the
       same fuzzed bytes through it so, on a fixed build where the anchored
       crash is gone, the fuzzer explores this second entry into the touched
       region (and its re-entrant Server/Service/User/Pass writes). */
    if (sess) {
        /* fresh mutable copy: the previous call may have altered url_copy */
        char *url_copy2 = (char *)malloc(size + 1);
        if (url_copy2) {
            memcpy(url_copy2, url, size + 1);
            gf_rtsp_load_service_name(sess, url_copy2);
            free(url_copy2);
        }
        gf_rtsp_session_del(sess);
    }

    free(url_copy);
    free(url);
    return 0;
}