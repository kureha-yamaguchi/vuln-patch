#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* Declarations for the RTSP region entry points we drive directly.
   These are project functions in src/ietf/rtsp_session.c; declare the
   prototypes matching the excerpts so we call the real API. */
typedef struct __tag_rtsp_session GF_RTSPSession;
GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
GF_Err gf_rtsp_load_service_name(GF_RTSPSession *sess, char *URL);
void gf_rtsp_session_del(GF_RTSPSession *sess);

static void ensure_init(void)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        inited = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 1) return 0;

    /* Build a null-terminated URL string straight from the fuzz bytes,
       preserving the PoC's bytes-to-API mapping: the whole payload is the
       URL string, no length prefix, no re-encoding. The recorded PoC
       ("rtsph://:-1.1701...") is a valid seed for this construction. */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* First, open a session with a KNOWN-GOOD short RTSP URL so that
       gf_rtsp_session_new succeeds and we obtain a live GF_RTSPSession.
       This deliberately avoids re-triggering the PoC's own site (the
       schema here is short and safe). */
    GF_RTSPSession *sess = gf_rtsp_session_new(
        (char *) "rtsp://127.0.0.1/svc", 554);

    if (sess) {
        /* NEW ROUTE: feed the fuzz-controlled URL into the *other* caller of
           RTSP_UnpackURL. gf_rtsp_load_service_name passes its URL straight
           into the same unbounded schema[10] copy. If the fix only hardened
           the in_rtp filter path (not the shared helper), the over-long
           scheme here overflows the stack buffer along a path the PoC never
           took. The fuzzer owns the scheme length (bytes before first ':').
           We duplicate the URL since the helper may rewrite it in place. */
        char *u2 = (char *) malloc(size + 1);
        if (u2) {
            memcpy(u2, url, size + 1);
            gf_rtsp_load_service_name(sess, u2);
            free(u2);
        }

        gf_rtsp_session_del(sess);
    }

    /* Secondary coverage: also exercise the narrow public surface directly
       with the raw fuzz bytes. On the fixed build this must NOT crash; on a
       build where the shared helper is still unbounded it may. This mirrors
       the PoC's own mapping (full payload = URL). */
    {
        GF_RTSPSession *s2 = gf_rtsp_session_new(url, 554);
        if (s2) gf_rtsp_session_del(s2);
    }

    free(url);
    return 0;
}