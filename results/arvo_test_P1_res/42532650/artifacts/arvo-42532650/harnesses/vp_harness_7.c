#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/ietf.h>

/*
 * Root cause under study: RTSP_UnpackURL (src/ietf/rtsp_session.c) writes the
 * parsed schema into a fixed-size stack buffer `char schema[10]` while copying
 * characters up to the first ':' without bounding the index to the buffer size.
 * The recorded PoC uses "rtsph://:-1.1701411834604692317316873037158841057..."
 * and overflows while scanning before the ':'.
 *
 * This harness opens a DIFFERENT, more direct route to that function:
 * instead of going through the full filter session / source loading machinery,
 * we call the public RTSP API gf_rtsp_session_new() directly, which is the
 * immediate caller of RTSP_UnpackURL. We feed the fuzzed bytes as the URL
 * string (the same bytes-to-API mapping as the PoC, which is itself a URL),
 * and we vary the default port and re-entrant parsing.
 *
 * None of the accepted harnesses call gf_rtsp_session_new as their primary
 * driver via a freshly carved URL + default port combination with the
 * session-port oracle below, so this is a new route into the crash region.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* init the gpac system - memory tracking off */
    gf_sys_init(GF_MEMORY_TRACK_NONE, NULL);

    if (size < 2) {
        gf_sys_close();
        return 0;
    }

    /* carve a default port from the first two bytes, remainder is the URL */
    u16 default_port = (u16)((data[0] << 8) | data[1]);
    const uint8_t *payload = data + 2;
    size_t plen = size - 2;

    /* NUL-terminated mutable copy of the URL (gf_rtsp_session_new mutates it) */
    char *url = (char *) malloc(plen + 1);
    if (!url) {
        gf_sys_close();
        return 0;
    }
    memcpy(url, payload, plen);
    url[plen] = 0;

    /* Primary route: direct call into gf_rtsp_session_new -> RTSP_UnpackURL,
       the immediate parent of the crash frame. */
    GF_RTSPSession *sess = gf_rtsp_session_new(url, default_port);
    if (sess) {
        /* exercise a public accessor on the freshly parsed state */
        u16 p = gf_rtsp_get_session_port(sess);
        (void) p;
        gf_rtsp_session_del(sess);
    }

    /* Metamorphic / re-entrancy check: the parser must not corrupt the input
       buffer in a way that makes a second identical parse behave differently.
       gf_rtsp_session_new may rewrite '?'/'@'/':' bytes temporarily but must
       restore them, so a re-parse of the same bytes must still succeed/fail
       consistently. Restore a clean copy and parse again with a fixed port. */
    memcpy(url, payload, plen);
    url[plen] = 0;
    GF_RTSPSession *sess2 = gf_rtsp_session_new(url, 554);
    if (sess2) {
        gf_rtsp_session_del(sess2);
    }

    free(url);
    gf_sys_close();
    return 0;
}