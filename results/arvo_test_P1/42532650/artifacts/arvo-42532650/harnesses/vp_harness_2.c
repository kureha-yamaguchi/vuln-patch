#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* Public RTSP API that reaches RTSP_UnpackURL via gf_rtsp_session_new.
   Declared here to match the exported signatures in the GPAC static lib. */
typedef struct __tag_rtsp_session GF_RTSPSession;
GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
void gf_rtsp_session_del(GF_RTSPSession *sess);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* The reference harness maps bytes->file; here we map bytes directly to
       the URL string consumed by RTSP_UnpackURL (the crash frame).
       The recorded PoC "rtsph://:-1.1701...aaaa" is a valid seed for this,
       since gf_rtsp_session_new() -> RTSP_UnpackURL(sURL,...) parses sURL. */

    if (size == 0) return 0;

    /* Carve a NUL-terminated URL string from the fuzz input.
       data is NOT guaranteed NUL-terminated, so copy. */
    char *url = (char *)malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* Derive a default port from part of the input to vary the
       Port==0 / DefaultPort / 554 branches in gf_rtsp_session_new,
       which influence the tunnel-mode / SSL paths around RTSP_UnpackURL. */
    u16 default_port = 0;
    if (size >= 2) {
        default_port = (u16)((data[0] << 8) | data[1]);
    }

    /* Most direct route into the crash region: public API -> RTSP_UnpackURL */
    GF_RTSPSession *sess = gf_rtsp_session_new(url, default_port);

    /* Re-entrant / repeated use: drive the same parsed state again with a
       different default port to exercise sibling branches. */
    GF_RTSPSession *sess2 = gf_rtsp_session_new(url, 554);

    if (sess) gf_rtsp_session_del(sess);
    if (sess2) gf_rtsp_session_del(sess2);

    free(url);
    return 0;
}