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
    static const char prefix[] = "satip://host:";
    static const char suffix[] = "/service";
    const uint8_t *port;
    const uint8_t *slash;
    size_t port_len, url_len;
    char *url;
    GF_FilterSession *fs;
    GF_Filter *probe, *src;
    GF_Err e;

    /* The seed's first nine bytes are its original "rtsph://:" envelope.
       Preserve the following bytes as the candidate port component. */
    if (size <= 9 || size > 65536) return 0;
    port = data + 9;
    port_len = size - 9;
    slash = memchr(port, '/', port_len);
    if (slash) port_len = (size_t)(slash - port);
    if (!port_len) return 0;

    /* Keep the entire component, but reject bytes that would terminate or
       reinterpret it before RTSP_UnpackURL reaches the port-copy loop. */
    if (memchr(port, '\0', port_len) ||
        memchr(port, ':', port_len) ||
        memchr(port, '?', port_len) ||
        memchr(port, '#', port_len) ||
        memchr(port, '@', port_len))
        return 0;

    url_len = sizeof(prefix) - 1 + port_len + sizeof(suffix) - 1;
    url = malloc(url_len + 1);
    if (!url) return 0;
    memcpy(url, prefix, sizeof(prefix) - 1);
    memcpy(url + sizeof(prefix) - 1, port, port_len);
    memcpy(url + sizeof(prefix) - 1 + port_len, suffix, sizeof(suffix));

    fs = gf_fs_new_defaults(0);
    if (!fs) {
        free(url);
        return 0;
    }

    /* Exercise a separately constructed filter's source-probing path with
       the same SAT-IP URL before loading it as a direct source. */
    probe = gf_fs_new_filter(fs, "inspect", 0, &e);
    if (probe)
        (void)gf_filter_is_supported_source(probe, url, NULL);

    src = gf_fs_load_source(fs, url, NULL, NULL, &e);
    if (src)
        (void)gf_fs_run(fs);

    gf_fs_del(fs);
    free(url);
    return 0;
}