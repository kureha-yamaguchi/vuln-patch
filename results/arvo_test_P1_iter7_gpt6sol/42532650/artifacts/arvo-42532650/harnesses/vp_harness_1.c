#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char suffix[] = "://host/track";
    static const char filter_prefix[] = "rtpin:src=";
    char filename[256];
    char *url, *filter_desc;
    GF_FilterSession *fs;
    GF_Err e;
    FILE *fp;
    size_t i, url_len;

    if (size < 10 || size > 32768) return 0;

    url = malloc(size + sizeof(suffix));
    if (!url) return 0;

    /* Keep the raw input as the reference harness's file payload. Separately,
       use its full length as a scheme that reaches schema[10]. */
    for (i = 0; i < size; ++i) {
        unsigned char c = data[i];
        if ((c >= 'a' && c <= 'z') ||
            (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') ||
            c == '+' || c == '-' || c == '.') {
            url[i] = (char)c;
        } else {
            url[i] = 'a';
        }
    }
    memcpy(url + size, suffix, sizeof(suffix));
    url_len = size + sizeof(suffix) - 1;

    filter_desc = malloc(sizeof(filter_prefix) - 1 + url_len + 1);
    if (!filter_desc) {
        free(url);
        return 0;
    }
    memcpy(filter_desc, filter_prefix, sizeof(filter_prefix) - 1);
    memcpy(filter_desc + sizeof(filter_prefix) - 1, url, url_len + 1);

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        free(filter_desc);
        free(url);
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        /* Preserve the seed's original bytes-to-API mapping. Its file-list
           processing is deferred until gf_fs_run. */
        gf_fs_load_source(fs, filename, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);

        /* Try the source URL directly. An oversized, unfamiliar scheme may
           fail source selection, so also initialize rtpin explicitly with
           that same mutable URL as its source argument. */
        gf_fs_load_source(fs, url, NULL, NULL, &e);
        gf_fs_load_filter(fs, filter_desc, &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(filename);
    free(filter_desc);
    free(url);
    return 0;
}