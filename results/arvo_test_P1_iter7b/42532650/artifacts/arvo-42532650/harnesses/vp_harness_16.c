#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

static int g_init = 0;

/* Build a JS url payload from the fuzz bytes: we keep the PoC byte->url
 * mapping (the raw bytes become the url string), but route it through a
 * QuickJS filter script that calls filter.load_source(url). The scheme
 * length (chars before the first ':') is attacker-controlled and NOT
 * clamped, so an over-long scheme overflows schema[10] in RTSP_UnpackURL. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        gf_sys_init(GF_MEMORY_NO, NULL);
        g_init = 1;
    }

    if (size < 1) return 0;
    if (size > 65536) size = 65536;

    /* Carve the url straight from the fuzz bytes (same bytes-to-API mapping
     * as the PoC: the raw bytes ARE the url string, no re-encoding). We only
     * sanitise characters that would break the JS string literal / shell-free
     * file embedding: single quotes, backslashes, newlines, NULs. The scheme
     * length (bytes before the first ':') is left entirely to the fuzzer. */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    for (size_t i = 0; i < size; i++) {
        unsigned char c = data[i];
        if (c == 0 || c == '\'' || c == '\\' || c == '\n' || c == '\r')
            c = 'a';
        url[i] = (char) c;
    }
    url[size] = 0;

    /* Emit a minimal QuickJS filter script. Its initialize() calls the
     * source-load binding (jsf_filter_load_filter, JSF_FINST_SOURCE mode)
     * with our fuzz-derived url, driving gf_filter_connect_source ->
     * gf_fs_load_source_dest_internal -> rtp filter -> rtpin_rtsp_new ->
     * gf_rtsp_session_new -> RTSP_UnpackURL. */
    char scriptpath[256];
    sprintf(scriptpath, "/tmp/libfuzzer_jsf.%d.js", (int) getpid());

    FILE *sf = fopen(scriptpath, "wb");
    if (!sf) { free(url); return 0; }
    fprintf(sf,
        "filter.set_name('fuzzjs');\n"
        "filter.initialize = function() {\n"
        "  try {\n"
        "    var f = filter.load_source('%s');\n"
        "  } catch (e) {}\n"
        "  return GF_OK;\n"
        "};\n"
        "filter.process = function() { return GF_EOS; };\n",
        url);
    fclose(sf);
    free(url);

    /* Load the JS script as a filter: this exercises the QuickJS front door
     * (jsfilter.c) which no accepted harness reaches, and routes the
     * over-long-scheme url through gf_filter_connect_source -> RTSP_UnpackURL. */
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) { unlink(scriptpath); return 0; }

    GF_Err e = GF_OK;
    char loadarg[384];
    /* Register the JS filter by its script path; gpac recognises .js as a
     * QuickJS filter and instantiates it, triggering its initialize(). */
    snprintf(loadarg, sizeof(loadarg), "%s", scriptpath);

    /* Try as a source first (so the JS filter is instantiated and its
     * initialize() runs, calling load_source with the fuzzed url). */
    GF_Filter *jsf = gf_fs_load_source(fs, loadarg, NULL, NULL, &e);
    if (!jsf) {
        /* Fallback: load it directly as a filter via the js= option. */
        char jsarg[448];
        snprintf(jsarg, sizeof(jsarg), "jsf:js=%s", scriptpath);
        jsf = gf_fs_load_filter(fs, jsarg, &e);
    }

    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(scriptpath);
    return 0;
}