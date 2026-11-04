#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/ietf.h>

/* H2: drive the fuzz input directly into gf_rtsp_session_new, which forwards
 * sURL straight into RTSP_UnpackURL's unbounded schema[10] copy.
 * Same bytes-to-API mapping as the PoC: the whole input is the URL string. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        inited = 1;
    }

    if (size == 0) return 0;

    /* carve the port (the controlling DefaultPort argument) from the first
     * two bytes, give libFuzzer the whole 16-bit range; remainder is the URL */
    u16 default_port = 0;
    const uint8_t *url_bytes = data;
    size_t url_len = size;

    if (size >= 2) {
        default_port = (u16)((data[0] << 8) | data[1]);
        url_bytes = data + 2;
        url_len = size - 2;
    }

    /* NUL-terminate the URL into a heap buffer owned by us */
    char *seed_url = (char *) malloc(url_len + 1);
    if (!seed_url) return 0;
    if (url_len) memcpy(seed_url, url_bytes, url_len);
    seed_url[url_len] = 0;

    /* ANCHOR: the narrowest public surface that exercises the unbounded copy.
     * gf_rtsp_session_new modifies sURL in-place (it temporarily writes '?'),
     * so pass our own writable buffer. */
    GF_RTSPSession *sess = gf_rtsp_session_new(seed_url, default_port);

    if (sess) {
        /* NEW ROUTE: drive the parsed state through an exported depth-1 API
         * that no accepted harness calls, exercising session port retrieval
         * built from the (attacker-controlled) URL. */
        u16 p = gf_rtsp_get_session_port(sess);
        (void) p;

        gf_rtsp_session_del(sess);
    }

    free(seed_url);
    return 0;
}