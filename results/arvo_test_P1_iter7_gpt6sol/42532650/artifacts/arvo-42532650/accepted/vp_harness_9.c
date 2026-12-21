#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] = "gpac://rtsp://host:";
    static const char suffix[] = "/service";
    size_t start = 0, end, i, port_len;
    char *url;
    GF_FilterSession *probe, *fs;
    GF_Filter *src;
    GF_Err e;

    if (!size || size > SIZE_MAX - sizeof(prefix) - sizeof(suffix))
        return 0;

    /* The recorded seed is a URL. Use its authority-port bytes as the
       mutable field; other inputs can supply that field directly. */
    for (i = 0; i < size && i < 16 && size - i >= 4; ++i) {
        if (data[i] == ':' && data[i + 1] == '/' &&
            data[i + 2] == '/' && data[i + 3] == ':') {
            start = i + 4;
            break;
        }
    }

    end = start;
    while (end < size && data[end] != '/' && data[end] != '\0')
        ++end;
    port_len = end - start;

    url = malloc((sizeof(prefix) - 1) + port_len + sizeof(suffix));
    if (!url)
        return 0;
    memcpy(url, prefix, sizeof(prefix) - 1);
    memcpy(url + sizeof(prefix) - 1, data + start, port_len);
    memcpy(url + sizeof(prefix) - 1 + port_len, suffix, sizeof(suffix));

    /* Probe the same wrapped source before loading it. Stop this separate
       session so the subsequent load uses a fresh, runnable session. */
    probe = gf_fs_new_defaults(0);
    if (probe) {
        (void)gf_fs_is_supported_source(probe, url, NULL);
        (void)gf_fs_stop(probe);
        gf_fs_del(probe);
    }

    fs = gf_fs_new_defaults(0);
    if (fs) {
        src = gf_fs_load_source(fs, url, NULL, NULL, &e);
        if (src)
            (void)gf_fs_run(fs);
        gf_fs_del(fs);
    }

    free(url);
    return 0;
}