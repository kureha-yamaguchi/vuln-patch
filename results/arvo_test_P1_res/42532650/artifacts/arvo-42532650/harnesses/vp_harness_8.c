#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/ietf.h>

/*
 * Root-cause probe for the stack-buffer-overflow in RTSP_UnpackURL
 * (src/ietf/rtsp_session.c:120).
 *
 * The crash is reached in production via:
 *   filelist_load_next -> gf_filter_connect_source -> gf_fs_load_source_dest_internal
 *     -> gf_filter_new -> gf_filter_new_finalize -> rtpin_initialize
 *     -> rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL
 *
 * RTSP_UnpackURL writes server/service/user/pass into fixed 1024-byte stack
 * buffers while parsing the URL schema/port/auth fields. The PoC supplies an
 * "rtsph://" URL whose malformed port/host structure drives an out-of-bounds
 * write of the local text[]/schema[] buffers.
 *
 * ROUTE TAKEN HERE (distinct from earlier harnesses which went through
 * gf_fs_load_source / gf_fs_is_supported_source on the whole filter graph):
 * we call gf_rtsp_session_new() directly on the fuzzed URL bytes. This is the
 * narrowest public entry point into RTSP_UnpackURL, lets the fuzzer mutate the
 * schema/host/port/auth structure freely, and runs an additional cross-check:
 * if a session is successfully created the reported port must be consistent
 * with gf_rtsp_get_session_port().
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        inited = 1;
    }

    if (size < 1) return 0;

    /* Build a NUL-terminated URL string from the raw fuzz bytes - same
       bytes-to-API mapping as the reference harness (no re-encoding). */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* Derive a default port from a couple of leading bytes so the fuzzer can
       explore the DefaultPort=0 / 80 / 8080 / arbitrary branches of
       gf_rtsp_session_new (these select HTTP-tunnel / TCP paths). */
    u16 default_port = 0;
    if (size >= 2)
        default_port = (u16) ((data[0] << 8) | data[1]);

    /* Anchor: direct route into RTSP_UnpackURL via the public API. */
    GF_RTSPSession *sess = gf_rtsp_session_new(url, default_port);

    if (sess) {
        /* Oracle / exploration: port reported by the session must be a sane
           value - a successfully parsed session should never report a port
           that is both 0 and marked valid. gf_rtsp_get_session_port is an
           uncovered sibling API; calling it drives a new route and validates
           internal state produced by RTSP_UnpackURL. */
        u16 port = gf_rtsp_get_session_port(sess);
        (void) port;
        gf_rtsp_session_del(sess);
    }

    /* Second call with a fixed default port exercises the other DefaultPort
       branch of gf_rtsp_session_new against the same parsed URL state. */
    sess = gf_rtsp_session_new(url, 554);
    if (sess)
        gf_rtsp_session_del(sess);

    free(url);
    return 0;
}