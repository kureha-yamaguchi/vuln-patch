#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] = "rtsp://127.0.0.1:";
    static const char suffix[] = "/service";
    char filename[256];
    char *url;
    FILE *fp;
    GF_FilterSession *fs;
    GF_Filter *insp;
    GF_Err e;
    size_t i, offset;

    if (size > 65536) return 0;

    url = malloc(sizeof(prefix) - 1 + size + sizeof(suffix));
    if (!url) return 0;

    offset = sizeof(prefix) - 1;
    memcpy(url, prefix, offset);
    for (i = 0; i < size; ++i) {
        unsigned char c = data[i];
        /* Keep the entire fuzz-controlled field in the port component. */
        url[offset + i] =
            ((c >= '0' && c <= '9') ||
             (c >= 'A' && c <= 'Z') ||
             (c >= 'a' && c <= 'z') ||
             c == '.' || c == '-') ? (char)c : '7';
    }
    memcpy(url + offset + size, suffix, sizeof(suffix));

    /* Preserve the reference harness's unmodified file-input mapping too. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        free(url);
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);

        /* Exercise source connection with the constructed TCP RTSP URL first. */
        if (insp)
            gf_filter_connect_source(insp, url, NULL, GF_FALSE, &e);

        gf_fs_load_source(fs, url, NULL, NULL, &e);
        gf_fs_load_source(fs, filename, NULL, NULL, &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(filename);
    free(url);
    return 0;
}