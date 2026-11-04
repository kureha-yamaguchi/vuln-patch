#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H8: QuickJS (GPAC_HAS_QJS) script-driven source load.
 *
 * Route: a JS filter script calls filter.load_source('<fuzzed url>') which
 * invokes jsf_filter_load_filter -> gf_filter_connect_source ->
 * gf_fs_load_source_dest_internal -> rtp input filter -> rtpin_rtsp_new ->
 * gf_rtsp_session_new -> RTSP_UnpackURL (the unbounded schema[] copy).
 *
 * The harness emits a minimal JS filter whose initialize() calls the
 * source-load binding with a fuzz-derived URL. The fuzzer owns the scheme
 * (the characters before the first ':'), which is what overflows the
 * fixed 10-byte stack buffer when too long.
 *
 * We do NOT re-encode the PoC bytes: the fuzz payload is spliced verbatim
 * into the url string the JS hands to the library. The library sees exactly
 * the attacker bytes in ctx->src before they reach RTSP_UnpackURL.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_init = 1;
    }

    if (size < 1) return 0;
    if (size > 65536) size = 65536;

    /* Build a NUL-terminated copy of the fuzz payload to use as the URL.
       The payload is taken verbatim so the recorded PoC (rtsph://...) stays
       a valid seed: the characters before the first ':' are the controlled
       scheme length that drives the overflow in RTSP_UnpackURL. */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* Sanitize characters that would break the JS string literal or the
       script itself (quotes, backslashes, control chars). We keep the
       semantically relevant bytes (scheme chars, ':', '/', '.') intact so
       the overflow-controlling prefix survives. */
    for (size_t i = 0; i < size; i++) {
        unsigned char c = (unsigned char) url[i];
        if (c == '\'' || c == '\\' || c == '"' || c == '\n' || c == '\r' || c < 0x20) {
            url[i] = 'a';
        }
    }

    /* Emit a minimal QuickJS GPAC filter script. Its initialize() calls
       filter.load_source(url) which routes into jsf_filter_load_filter ->
       gf_filter_connect_source. If QJS is not built, gf_fs_load_source on a
       .js file simply fails cleanly (no crash on the fixed build). */
    char tmpl_head[] =
        "filter.set_name('h8src');\n"
        "filter.initialize = function() {\n"
        "  try {\n"
        "    this.load_source('";
    char tmpl_tail[] =
        "');\n"
        "  } catch (e) {}\n"
        "  return GF_OK;\n"
        "};\n"
        "filter.process = function() { return GF_EOS; };\n";

    size_t scriptlen = sizeof(tmpl_head) - 1 + size + sizeof(tmpl_tail) - 1 + 1;
    char *script = (char *) malloc(scriptlen);
    if (!script) { free(url); return 0; }

    char *p = script;
    memcpy(p, tmpl_head, sizeof(tmpl_head) - 1); p += sizeof(tmpl_head) - 1;
    memcpy(p, url, size); p += size;
    memcpy(p, tmpl_tail, sizeof(tmpl_tail) - 1); p += sizeof(tmpl_tail) - 1;
    *p = 0;

    /* Write the JS filter to a temp file so it is loaded as a JS source. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h8.%d.js", (int) getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(url); free(script); return 0; }
    fwrite(script, 1, strlen(script), fp);
    fclose(fp);

    GF_Err e = GF_OK;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (fs) {
        /* Load the JS filter as a source -> runs jsf initialize() ->
           filter.load_source(url) -> gf_filter_connect_source. */
        gf_fs_load_source(fs, filename, NULL, NULL, &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(filename);
    free(url);
    free(script);
    return 0;
}