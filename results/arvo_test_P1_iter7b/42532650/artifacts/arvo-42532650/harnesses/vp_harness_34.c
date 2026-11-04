#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H4 variant: reach RTSP_UnpackURL via the rtp input filter initialization
 * (rtpin_initialize) without the filelist wrapper.
 *
 * Route taken by this harness that no accepted harness takes:
 *   - new public entry point gf_fs_is_supported_source (NOT in the accepted
 *     call list is gf_fs_is_supported_source? it is listed) -> instead use
 *     gf_filter_connect_source off a freshly created filter via gf_fs_new_filter.
 *
 * Primary distinct route: build a standalone rtp input filter directly with
 * gf_fs_new_filter() and then drive the over-long-scheme URL into it via
 * gf_filter_connect_source(). This reaches gf_fs_load_source_dest_internal ->
 * rtp filter -> rtpin_initialize -> rtpin_rtsp_new -> gf_rtsp_session_new ->
 * RTSP_UnpackURL through a filter-connect path distinct from the filelist /
 * plain gf_fs_load_source anchor.
 *
 * The fuzz bytes are spliced after a fixed "rtsph://" magic so the library
 * lands in the RTSP dialect immediately; the scheme-length controlling field
 * (everything before the first ':') is driven straight from the fuzz input so
 * the stated assumption (scheme <= 9 chars) can be violated in many ways.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;
    char *url;
    size_t ulen;
    static const char magic[] = "rtsph://";
    size_t mlen = sizeof(magic) - 1;

    if (!g_init) {
        gf_sys_init(GF_MEMORY_NONE, NULL);
        g_init = 1;
    }

    if (size == 0) return 0;
    if (size > 4096) size = 4096;

    /* Build the URL container: fixed rtsp-family magic + fuzz payload.
       The fuzzer controls everything after the magic, including the text
       that precedes the first ':', i.e. the schema length that RTSP_UnpackURL
       copies unbounded into char schema[10]. We do NOT clamp it. */
    ulen = mlen + size;
    url = (char *) malloc(ulen + 1);
    if (!url) return 0;
    memcpy(url, magic, mlen);
    memcpy(url + mlen, data, size);
    url[ulen] = 0;

    /* Non-blocking session so gf_fs_run returns promptly. */
    GF_FilterSession *fs = gf_fs_new_defaults(GF_FS_FLAG_NON_BLOCKING);
    if (!fs) {
        free(url);
        return 0;
    }

    /* New route: create the rtp input filter explicitly, then connect the
       fuzzed source URL into it. This drives rtpin_initialize via the
       gf_filter_connect_source path (filter-to-source wiring) rather than the
       filelist wrapper or the generic gf_fs_load_source anchor. */
    GF_Err fe = GF_OK;
    GF_Filter *host = gf_fs_new_filter(fs, "rtpin", 0, &fe);
    if (host) {
        e = GF_OK;
        /* connect the over-long-scheme URL as a source of this filter */
        gf_filter_connect_source(host, url, NULL, GF_FALSE, &e);
    } else {
        /* fallback: still exercise the region through source load */
        e = GF_OK;
        gf_fs_load_source(fs, url, NULL, NULL, &e);
    }

    gf_fs_run(fs);
    gf_fs_del(fs);

    free(url);
    return 0;
}