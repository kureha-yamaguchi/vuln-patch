#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* Public RTSP session API from gpac/ietf (declared in project public headers,
   and confirmed present as GF_EXPORT symbols by the reference material). */
GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
void gf_rtsp_session_del(GF_RTSPSession *sess);
GF_Err gf_rtsp_load_service_name(GF_RTSPSession *sess, char *URL);

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        gf_sys_init(GF_MEMORY_NORMAL, NULL);
        g_init = 1;
    }

    if (size == 0) return 0;

    /* Create a valid RTSP session using a KNOWN-GOOD short-scheme URL so that
       gf_rtsp_session_new / RTSP_UnpackURL succeed here without tripping the
       overflow. This gives us a live session object to exercise the SECOND
       caller of RTSP_UnpackURL. */
    char seed_url[] = "rtsp://localhost/test";
    GF_RTSPSession *sess = gf_rtsp_session_new(seed_url, 554);
    if (!sess) return 0;

    /* Now carve the fuzz bytes into a NUL-terminated URL string, exactly the
       same bytes-to-API mapping as the PoC (raw bytes -> C string, no
       re-encoding, no length prefix). The fuzzer owns the entire URL and the
       scheme (text before the first ':') is fully attacker-controlled, which
       is the field that violates the schema[10] bound assumption. */
    char *url = (char *) malloc(size + 1);
    if (!url) {
        gf_rtsp_session_del(sess);
        return 0;
    }
    memcpy(url, data, size);
    url[size] = 0;

    /* Route-in via gf_rtsp_load_service_name: the OTHER public caller that
       forwards a caller-controlled URL into the same unbounded RTSP_UnpackURL
       schema[] copy. This exercises whether any fix hardened the shared
       helper for every caller, not just the in_rtp filter path. */
    gf_rtsp_load_service_name(sess, url);

    free(url);
    gf_rtsp_session_del(sess);
    return 0;
}