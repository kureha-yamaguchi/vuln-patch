#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* Public RTSP API from the ietf module. Declared here to match the exported
   symbols in libgpac (these are GF_EXPORT in src/ietf/rtsp_session.c). */
typedef struct __tag_rtsp_session GF_RTSPSession;
GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
void gf_rtsp_session_del(GF_RTSPSession *sess);
u16 gf_rtsp_get_session_port(GF_RTSPSession *sess);
GF_Err gf_rtsp_set_buffer_size(GF_RTSPSession *sess, u32 BufferSize);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0) return 0;

    /* The reference harness maps the raw bytes straight to the parsed URL
       string. Keep that mapping: copy the payload into a NUL-terminated
       buffer and feed it directly to gf_rtsp_session_new, which calls
       RTSP_UnpackURL internally (a different route into the touched region
       than the filelist/filter-session chain used by the other harnesses). */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* First route: default port 0 (forces internal default resolution). */
    GF_RTSPSession *sess = gf_rtsp_session_new(url, 0);
    if (sess) {
        /* Drive the parsed session through additional public API to open a
           route the other harnesses don't take. */
        u16 port = gf_rtsp_get_session_port(sess);
        (void) port;
        gf_rtsp_set_buffer_size(sess, 8192);
        gf_rtsp_session_del(sess);
    }

    /* Second route: non-zero default port exercises the port-selection
       branches in gf_rtsp_session_new (ssl / tunnel heuristics) against the
       same parsed URL state. Re-parse a fresh copy since the parser mutates
       the string in place. */
    {
        char *url2 = (char *) malloc(size + 1);
        if (url2) {
            memcpy(url2, data, size);
            url2[size] = 0;
            GF_RTSPSession *sess2 = gf_rtsp_session_new(url2, 554);
            if (sess2) {
                (void) gf_rtsp_get_session_port(sess2);
                gf_rtsp_session_del(sess2);
            }
            free(url2);
        }
    }

    free(url);
    return 0;
}