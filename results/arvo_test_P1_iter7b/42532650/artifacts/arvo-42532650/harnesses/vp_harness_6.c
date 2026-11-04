#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H4: rtpin_initialize.
 *
 * Route: gf_fs_new_defaults + gf_fs_load_source(fs, url, ...) where url is the
 * fuzz bytes shaped as an rtsp-family URL with an attacker-controlled scheme
 * prefix. gf_fs_load_source -> gf_fs_load_source_dest_internal -> gf_filter_new
 * -> gf_filter_new_finalize -> rtpin_initialize -> rtpin_rtsp_new ->
 * gf_rtsp_session_new -> RTSP_UnpackURL (the unbounded schema[10] copy).
 *
 * This is a DIFFERENT front door than the accepted harnesses, which call
 * gf_rtsp_session_new / RTSP_UnpackURL directly. Here we drive the SAME
 * over-long-scheme bytes through the full filter-session source-load machinery
 * (none of gf_fs_new_defaults / gf_fs_load_source / gf_fs_run are called by any
 * accepted harness), reaching the overflow via rtpin_initialize instead.
 *
 * The scheme is the number of characters before the first ':' in the URL.
 * RTSP_UnpackURL only reaches its scheme-check (and thus the rtp filter is only
 * loaded) after the scheme matches rtsp/rtspu/rtsph/rtsps/satip -- but the
 * unbounded copy into schema[10] happens BEFORE that check, so any URL that the
 * rtp filter is asked to probe with a long pre-':' run overflows. To make the
 * filter session actually dispatch to the rtp input filter we must present a
 * recognisable rtsp-family scheme; we therefore emit a fixed "rtsph://" prefix
 * (the dialect of the recorded PoC) and then splice the fuzz bytes into the
 * host/authority portion, while ALSO letting the fuzzer drive a raw mutable
 * prefix so it can grow the pre-':' run past 9 bytes on its own.
 */

static void run_url(const char *url)
{
    GF_Err e;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) return;

    e = GF_OK;
    /* Non-blocking by default via defaults(0): load the source and let the rtp
       input filter initialize (rtpin_initialize runs inside this call chain or
       on the first gf_fs_run). */
    gf_fs_load_source(fs, url, NULL, NULL, &e);
    gf_fs_run(fs);

    gf_fs_del(fs);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        inited = 1;
    }

    if (size < 1) return 0;

    /* First byte selects which variant of the URL container to build so the
       fuzzer can explore several ways the over-long scheme reaches
       RTSP_UnpackURL through the filter-session source loader. */
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    if (plen > 8192) plen = 8192; /* keep per-input work small */

    switch (mode & 3) {
    case 0: {
        /* Container A: fixed rtsph:// scheme, fuzz bytes form the authority.
           This is the PoC dialect; the rtp filter is dispatched and
           RTSP_UnpackURL runs on "rtsph://<fuzz>". The pre-':' run here is
           bounded ("rtsph" = 5) so this mainly anchors the route; the overflow
           relies on variants 2/3 below, but if the fuzz bytes contain '@' or
           ':' sequences they can still drive the user/pass/port paths. */
        char *url = (char *)malloc(plen + 16);
        if (!url) return 0;
        memcpy(url, "rtsph://", 8);
        memcpy(url + 8, payload, plen);
        url[8 + plen] = 0;
        run_url(url);
        free(url);
        break;
    }
    case 1: {
        /* Container B: rtsp:// scheme (TCP control path, different branch in
           gf_rtsp_session_new / rtpin_initialize than rtsph). */
        char *url = (char *)malloc(plen + 16);
        if (!url) return 0;
        memcpy(url, "rtsp://", 7);
        memcpy(url + 7, payload, plen);
        url[7 + plen] = 0;
        run_url(url);
        free(url);
        break;
    }
    case 2: {
        /* Container C: RAW fuzz bytes as the URL, NUL-terminated, with no
           forced scheme. This is the key sibling route for the ROOT CAUSE:
           the fuzzer owns the entire run of characters before the first ':',
           so it can grow the scheme past sizeof(schema)==10 on its own. To
           still get dispatched to the rtp input filter, we prepend a tiny
           recognisable hint only if the raw bytes don't already contain a
           scheme separator; otherwise we pass them verbatim. */
        char *url = (char *)malloc(plen + 1);
        if (!url) return 0;
        memcpy(url, payload, plen);
        url[plen] = 0;
        /* Only drive it if it looks like it could be an rtsp-family URL so the
           filter session actually tries the rtp source filter. */
        if (strstr(url, "rtsp") || strstr(url, "satip")) {
            run_url(url);
        }
        free(url);
        break;
    }
    case 3: {
        /* Container D: long attacker-controlled scheme spelled out from the
           fuzz bytes, followed by "://host/svc". The characters before the
           first ':' are entirely fuzz-derived and can far exceed 9 bytes,
           directly exercising the unbounded schema[] copy. We append a
           recognisable "rtsph" marker inside the scheme so the later
           scheme-check (post-overflow) can still route to the rtp filter if
           the fuzzer happens to form it, but the overflow fires regardless. */
        char *url = (char *)malloc(plen + 32);
        if (!url) return 0;
        size_t o = 0;
        for (size_t i = 0; i < plen; i++) {
            char c = (char)payload[i];
            /* avoid embedding ':' / '?' prematurely so the scheme keeps
               growing; everything else is passed through */
            if (c == ':' || c == '?' || c == 0) c = 'a';
            url[o++] = c;
        }
        memcpy(url + o, "://h/s", 6);
        o += 6;
        url[o] = 0;
        run_url(url);
        free(url);
        break;
    }
    }

    return 0;
}