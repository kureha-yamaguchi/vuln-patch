#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (!size) return 0;

    /* Build a NUL-terminated URL from the first line of the input
       (the same line a filelist would hand to gf_filter_connect_source). */
    char *url = (char *)malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;
    {
        size_t i;
        for (i = 0; i < size; i++) {
            if (url[i] == '\n' || url[i] == '\r') { url[i] = 0; break; }
        }
    }

    /* New route: custom filter -> gf_filter_connect_source -> load_source_dest_internal
       -> gf_filter_new -> rtpin_initialize -> gf_rtsp_session_new -> RTSP_UnpackURL,
       synchronously, without going through the filelist filter / scheduler. */
    if (url[0]) {
        GF_FilterSession *fs1 = gf_fs_new_defaults(0);
        if (fs1) {
            GF_Err ce = GF_OK;
            GF_Filter *custom = gf_fs_new_filter(fs1, "fuzzsink", 0, &ce);
            if (custom) {
                GF_Err se = GF_OK;
                gf_filter_connect_source(custom, url, NULL, GF_FALSE, &se);
                /* also exercise inherit-args path with the same URL */
                se = GF_OK;
                gf_filter_connect_source(custom, url, NULL, GF_TRUE, &se);
            }
            gf_fs_del(fs1);
        }
    }
    free(url);

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (fs) {
        GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
        (void)src;
        GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        (void)insp;
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(filename);
    return 0;
}