#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * H2: drive the fuzz bytes straight into gf_rtsp_session_new(), the narrowest
 * public GF_EXPORT surface that forwards its sURL argument unmodified into
 * RTSP_UnpackURL(). The root cause is the unbounded one-byte-at-a-time copy of
 * everything before the first ':' into a fixed 10-byte stack buffer
 * (char schema[10]) with no bound on the write index. Any URL whose scheme
 * (text before the first ':') exceeds 9 characters overflows that buffer.
 *
 * Same bytes-to-API mapping as the recorded PoC: the fuzz input is treated as a
 * NUL-terminated C string and handed verbatim as sURL. We do NOT clamp or
 * sanitise the scheme length — the fuzzer controls the whole URL, so it can
 * freely vary the number of characters before the first ':'.
 *
 * The gf_rtsp_session.h public API is reached via gpac/filters.h's umbrella;
 * gf_rtsp_session_new is a GF_EXPORT public symbol.
 */

/* Public RTSP API declarations (GF_EXPORT symbols from src/ietf/rtsp_session.c).
 * Declared here in case the umbrella header set does not pull in the IETF RTSP
 * prototypes; the symbols themselves are exported by the library. */
typedef struct __tag_rtsp_session GF_RTSPSession;
GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
void gf_rtsp_session_del(GF_RTSPSession *sess);

static void ensure_init(void)
{
    static int done = 0;
    if (!done) {
        /* Minimal library bring-up; gf_sys_init is safe to call once. */
        gf_sys_init(GF_MemTrackerNone, NULL);
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size == 0)
        return 0;

    /* Copy to a NUL-terminated heap buffer; data is not guaranteed terminated.
     * The library may write into sURL (it temporarily rewrites '?' bytes), so a
     * fresh writable copy is required. */
    char *url = (char *) malloc(size + 1);
    if (!url)
        return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* Carve a default port from the trailing bytes so the fuzzer can also
     * exercise the port-dependent branches (ssl/tunnel selection) without
     * clamping the controlling scheme length. */
    u16 default_port = 554;
    if (size >= 2) {
        default_port = (u16) ((data[size - 1] << 8) | data[size - 2]);
    }

    /* The direct, most-deterministic route to the crash frame: public API
     * forwards sURL straight into RTSP_UnpackURL with its stack buffers. */
    GF_RTSPSession *sess = gf_rtsp_session_new(url, default_port);

    if (sess)
        gf_rtsp_session_del(sess);

    free(url);
    return 0;
}