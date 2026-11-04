#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H4: rtpin_initialize — direct rtsp-family source load (no filelist wrapper).
 *
 * Route: gf_fs_new_defaults + gf_fs_load_source(fs, url, ...) where url is the
 * fuzz bytes shaped as an rtsp-family URL with an attacker-controlled scheme
 * prefix. gf_fs_load_source -> gf_fs_load_source_dest_internal -> gf_filter_new
 * -> gf_filter_new_finalize -> rtpin_initialize -> rtpin_rtsp_new ->
 * gf_rtsp_session_new -> RTSP_UnpackURL (the unbounded schema[10] copy).
 *
 * The anchored PoC maps bytes directly to the URL string. We do NOT hardcode
 * the PoC: the whole scheme/authority region is carved from (data, size) so the
 * fuzzer owns the character count before the first ':' (the controlling field
 * for the schema[10] overflow).
 *
 * To make this a DISTINCT route from any filelist/connect_source harness, we
 * also exercise gf_fs_is_supported_source on the same URL (a sibling public
 * entry that reaches gf_fs_load_source_dest_internal through a different
 * for_source probe path) before loading the source and running the session.
 */

static void ensure_init(void)
{
    static int done = 0;
    if (!done) {
        done = 1;
        gf_sys_init(GF_MemTrackerNone, NULL);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 1 || size > (1u << 20))
        return 0;

    /*
     * Build the URL container in the harness: the library must take the
     * rtsp-family branch for RTSP_UnpackURL to run its schema copy at all, but
     * the schema length (chars before the first ':') is the controlled field.
     *
     * We splice the raw fuzz bytes straight in as the URL string, so the
     * recorded PoC ("rtsph://:-1.17...") is a valid seed (passed verbatim).
     * Mutations that lengthen the pre-':' region drive the sibling overflow.
     */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* strip embedded NULs so the string reaches the parser intact */
    for (size_t i = 0; i < size; i++) {
        if (url[i] == 0) url[i] = 'a';
    }

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        free(url);
        return 0;
    }

    GF_Err e = GF_OK;

    /* Sibling public entry that also funnels url -> gf_fs_load_source_dest_internal
       via a different (probe) for_source path. */
    gf_fs_is_supported_source(fs, url, NULL);

    /* Primary anchored route into rtpin_initialize -> RTSP_UnpackURL. */
    gf_fs_load_source(fs, url, NULL, NULL, &e);

    /* Let the rtp input filter initialize (rtpin_initialize runs here). */
    gf_fs_run(fs);

    gf_fs_del(fs);
    free(url);
    return 0;
}