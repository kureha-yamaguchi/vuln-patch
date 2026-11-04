#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* RTSP public API declarations (ietf/rtsp.h is part of the project's public headers) */
typedef struct __tag_rtsp_session GF_RTSPSession;
GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
void gf_rtsp_session_del(GF_RTSPSession *sess);
GF_Err gf_rtsp_load_service_name(GF_RTSPSession *sess, char *URL);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;
    if (size > 65536) return 0;

    gf_sys_init(GF_MEMORY_TRACK_NONE, NULL);

    /* Anchored bytes-to-API mapping: the fuzzed bytes become a NUL-terminated
       URL string, exactly how the PoC is shaped ("rtsph://:-1.17014...aaaa"). */
    char *url = (char *) malloc(size + 1);
    if (!url) {
        gf_sys_close();
        return 0;
    }
    memcpy(url, data, size);
    url[size] = 0;

    /* Route 1 (anchor): build a session from the URL. This drives the fuzzed
       bytes straight through gf_rtsp_session_new -> RTSP_UnpackURL, the known
       faulting path, and reproduces the known stack-buffer-overflow when the
       PoC is replayed on the vulnerable build. */
    GF_RTSPSession *sess = gf_rtsp_session_new(url, 554);

    /* Route 2 (NEW): drive the SAME bytes through gf_rtsp_load_service_name,
       the OTHER caller of RTSP_UnpackURL that no accepted harness exercises.
       On a fixed build (where route 1 no longer crashes) this opens a distinct
       entry into the same faulting frame, so the fuzzer can explore it. We need
       a valid session object to pass; if route 1 failed to parse (returned NULL),
       build a throwaway session from a benign URL so load_service_name has a
       target, then feed it the fuzzed URL. */
    if (sess) {
        /* reuse the parsed session: load the fuzzed service name into it,
           re-parsing the URL through RTSP_UnpackURL via a sibling route. */
        gf_rtsp_load_service_name(sess, url);
        gf_rtsp_session_del(sess);
    } else {
        /* route 1 rejected the URL; still try the sibling route with a valid
           base session so gf_rtsp_load_service_name re-parses the fuzzed URL. */
        char base[] = "rtsp://127.0.0.1/svc";
        GF_RTSPSession *base_sess = gf_rtsp_session_new(base, 554);
        if (base_sess) {
            gf_rtsp_load_service_name(base_sess, url);
            gf_rtsp_session_del(base_sess);
        }
    }

    free(url);
    gf_sys_close();
    return 0;
}