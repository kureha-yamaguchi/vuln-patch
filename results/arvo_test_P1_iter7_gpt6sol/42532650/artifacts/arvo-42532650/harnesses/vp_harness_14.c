#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    char *url;
    FILE *fp;
    GF_FilterSession *fs;
    GF_Filter *variant_src;
    GF_Err e;
    size_t i;
    size_t scheme_len;

    /* Keep the recorded PoC's original bytes-to-file mapping intact. */
    if (size > 4096) return 0;
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    /*
     * Independently exercise the scheme-copy loop. The scaffold guarantees
     * more than ten scheme characters before the colon; every input byte can
     * also extend that scheme. Normalize only bytes in this secondary URL,
     * not the original PoC file.
     */
    scheme_len = 16 + size;
    url = malloc(scheme_len + sizeof("://host/track"));
    if (!url) {
        unlink(filename);
        return 0;
    }
    memset(url, 'a', 16);
    for (i = 0; i < size; i++) {
        unsigned char c = data[i];
        url[16 + i] =
            ((c >= 'A' && c <= 'Z') ||
             (c >= 'a' && c <= 'z') ||
             (c >= '0' && c <= '9') ||
             c == '+' || c == '-' || c == '.')
                ? (char)c : 'a';
    }
    memcpy(url + scheme_len, "://host/track", sizeof("://host/track"));

    fs = gf_fs_new_defaults(0);
    if (fs) {
        /* Force the RTSP input filter: an overlong scheme is not probeable
         * as a normally recognized rtsp:// source. */
        variant_src = gf_fs_load_source(fs, url, "freg=rtpin", NULL, &e);
        if (variant_src && gf_filter_get_udta(variant_src))
            gf_filter_connect_destination(
                variant_src, "inspect:deep:analyze=bs", &e);

        gf_fs_load_source(fs, filename, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    free(url);
    unlink(filename);
    return 0;
}