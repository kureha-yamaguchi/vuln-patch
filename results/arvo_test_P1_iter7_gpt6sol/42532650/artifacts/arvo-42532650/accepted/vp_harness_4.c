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
    static const char prefix[] = "rtspu://127.0.0.1:";
    static const char suffix[] = "/service";
    const size_t overhead = sizeof(prefix) - 1 + sizeof(suffix);
    size_t start = 0, port_len, i;
    const uint8_t *end;
    char *url;
    GF_FilterSession *fs;
    GF_Filter *insp, *src;
    GF_Err e;

    if (!size || size > (size_t)-1 - overhead) return 0;

    /*
     * A URL-shaped seed supplies its authority's port bytes. Otherwise the
     * entire input is the port. Copy those bytes unchanged into the rtspu URL.
     */
    for (i = 1; i + 2 < size && i < 16; ++i) {
        if (data[i] == ':' && data[i + 1] == '/' && data[i + 2] == '/') {
            start = i + 3;
            if (start < size && data[start] == ':') ++start;
            break;
        }
    }

    port_len = size - start;
    end = memchr(data + start, '/', port_len);
    if (end) port_len = (size_t)(end - (data + start));
    end = memchr(data + start, '\0', port_len);
    if (end) port_len = (size_t)(end - (data + start));
    if (!port_len) return 0;

    url = malloc(sizeof(prefix) - 1 + port_len + sizeof(suffix));
    if (!url) return 0;
    memcpy(url, prefix, sizeof(prefix) - 1);
    memcpy(url + sizeof(prefix) - 1, data + start, port_len);
    memcpy(url + sizeof(prefix) - 1 + port_len, suffix, sizeof(suffix));

    fs = gf_fs_new_defaults(0);
    if (!fs) {
        free(url);
        return 0;
    }

    /* Probe this same source through the filter-specific public entry point. */
    insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
    if (insp) (void)gf_filter_is_supported_source(insp, url, NULL);

    /* Load the constructed UDP-transport RTSP URL directly, without filelist. */
    src = gf_fs_load_source(fs, url, NULL, NULL, &e);
    if (src) (void)gf_fs_run(fs);

    gf_fs_del(fs);
    free(url);
    return 0;
}