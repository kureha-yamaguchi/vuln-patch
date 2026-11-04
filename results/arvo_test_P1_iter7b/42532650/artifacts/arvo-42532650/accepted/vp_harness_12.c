#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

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

    /* ---- NEW ROUTE (H6): reach RTSP_UnpackURL via gf_filter_connect_source ----
     * We carve a URL from the fuzz bytes whose scheme-prefix length (the text
     * before the first ':') is attacker-controlled, splice it after a fixed
     * rtsp-family magic so RTSP_UnpackURL is actually entered, then feed it to
     * gf_filter_connect_source through a real parent filter created with
     * gf_fs_new_filter. This drives the same bytes into the unbounded schema[]
     * copy through a front door no accepted harness uses.
     */
    {
        GF_Err e;
        GF_FilterSession *fs2 = gf_fs_new_defaults(0);
        if (fs2) {
            /* a generic filter we can hang a source connection off of */
            GF_Filter *parent = gf_fs_new_filter(fs2, "reframer", 0, &e);
            if (parent) {
                /* build the rtsp URL: fuzzer owns the scheme length.
                 * Fixed header 'rtsp' keeps the scheme check passing for short
                 * carvings; longer carvings overflow char schema[10]. */
                size_t cap = size + 64;
                char *url = (char *) malloc(cap);
                if (url) {
                    size_t pos = 0;
                    /* Start with a controllable scheme: fuzz bytes become the
                     * characters before the first ':'. We force them to be
                     * non-':' so the schema copy loop keeps going until it
                     * runs off the end of the fixed buffer for long inputs. */
                    size_t n = size;
                    if (n > cap - 16) n = cap - 16;
                    for (size_t i = 0; i < n; i++) {
                        char c = (char) data[i];
                        if (c == ':' || c == '\0' || c == '?' || c == '/' || c == '@')
                            c = 'a';
                        url[pos++] = c;
                    }
                    /* make sure "rtsp" appears so stricmp path could be taken
                     * for short cases, but the overflow happens before that
                     * check regardless of content. */
                    url[pos++] = ':';
                    url[pos++] = '/';
                    url[pos++] = '/';
                    url[pos++] = 'h';
                    url[pos++] = '/';
                    url[pos++] = 's';
                    url[pos] = 0;

                    /* real work on the new route before the anchored reference
                     * path: this forwards url into
                     * gf_fs_load_source_dest_internal -> ... -> RTSP_UnpackURL */
                    gf_filter_connect_source(parent, url, NULL, GF_FALSE, &e);

                    free(url);
                }
            }
            gf_fs_del(fs2);
        }
    }

    /* ---- REFERENCE PATH (unchanged byte-to-API mapping for the PoC) ---- */
    {
        char filename[256];
        GF_Err e;
        sprintf(filename, "/tmp/libfuzzer.%d", getpid());

        FILE *fp = fopen(filename, "wb");
        if (!fp) return 0;
        fwrite(data, size, 1, fp);
        fclose(fp);

        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (fs) {
            gf_fs_load_source(fs, filename, NULL, NULL, &e);
            gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
            gf_fs_run(fs);
            gf_fs_del(fs);
        }

        unlink(filename);
    }

    return 0;
}