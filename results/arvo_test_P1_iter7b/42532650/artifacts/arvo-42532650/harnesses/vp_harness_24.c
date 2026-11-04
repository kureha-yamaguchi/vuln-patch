#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/ietf.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* H2: drive the fuzz input straight into gf_rtsp_session_new(),
   whose sURL argument is forwarded verbatim into RTSP_UnpackURL's
   unbounded schema[10] copy. Same bytes-to-API mapping as the PoC:
   the whole input is the NUL-terminated URL string. We then open a
   SECOND, not-yet-exercised route into the same unbounded copy via
   gf_rtsp_load_service_name(), the other public caller of
   RTSP_UnpackURL. */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_init = 1;
    }

    /* carve a NUL-terminated URL string from the whole input (PoC mapping) */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    if (size) memcpy(url, data, size);
    url[size] = 0;

    /* Route 1 (anchor): the narrowest public surface that reaches the
       unbounded schema[] copy. Over-long scheme -> stack overflow on
       the vulnerable build; returns NULL on a benign/fixed path. */
    GF_RTSPSession *sess = gf_rtsp_session_new(url, 554);

    if (sess) {
        /* Route 2 (new): drive a SECOND URL through the other public
           caller of RTSP_UnpackURL. gf_rtsp_load_service_name() takes
           a caller-controlled URL and feeds it into the same helper;
           the fix must harden the shared function for THIS caller too.
           Build a distinct URL from the second half of the input so
           the fuzzer can vary the scheme length independently. */
        size_t half = size / 2;
        char *url2 = (char *) malloc(size + 1);
        if (url2) {
            size_t n = size - half;
            if (n) memcpy(url2, data + half, n);
            url2[n] = 0;
            gf_rtsp_load_service_name(sess, url2);
            free(url2);
        }
        gf_rtsp_session_del(sess);
    }

    free(url);
    return 0;
}