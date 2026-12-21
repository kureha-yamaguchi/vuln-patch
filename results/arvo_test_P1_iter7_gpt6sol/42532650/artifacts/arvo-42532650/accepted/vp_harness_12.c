#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    char scriptname[256];
    char filter_args[512];
    FILE *fp;
    FILE *script;
    GF_FilterSession *fs;
    GF_Err e;
    size_t port_start = 0;
    size_t port_end = size;
    size_t i;

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    sprintf(scriptname, "/tmp/libfuzzer_js.%d.js", getpid());

    /* Preserve the reference harness's byte-for-byte PoC file mapping. */
    fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    /*
     * Separately carve the authority's port for the JS-created source.
     * Do not cap its length: crossing the 1024-byte boundary is the case
     * this route is intended to exercise.
     */
    for (i = 0; i + 2 < size; i++) {
        if (data[i] == ':' && data[i + 1] == '/' && data[i + 2] == '/') {
            size_t j = i + 3;
            while (j < size && data[j] != '/') {
                if (data[j] == ':') {
                    port_start = j + 1;
                    break;
                }
                j++;
            }
            break;
        }
    }
    for (i = port_start; i < size; i++) {
        if (data[i] == '/') {
            port_end = i;
            break;
        }
    }

    script = fopen(scriptname, "wb");
    if (script) {
        fputs("var source_url = \"rtsp://host:", script);
        for (i = port_start; i < port_end; i++) {
            unsigned char c = data[i];
            if (c >= 0x20 && c <= 0x7e && c != '"' && c != '\\') {
                fputc(c, script);
            } else {
                fprintf(script, "\\x%02X", (unsigned)c);
            }
        }
        fputs("/service\";\n"
              "var source_loaded = false;\n"
              "function load_source() {\n"
              "  if (!source_loaded) {\n"
              "    filter.add_source(source_url);\n"
              "    source_loaded = true;\n"
              "  }\n"
              "}\n"
              "try { load_source(); } catch (e) {}\n"
              "function initialize() {\n"
              "  try { load_source(); } catch (e) {}\n"
              "  return 0;\n"
              "}\n", script);
        fclose(script);
    }

    fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(scriptname);
        unlink(filename);
        return 0;
    }

    /* Attempt the JS-filter-created RTSP route before the anchored route. */
    if (script) {
        snprintf(filter_args, sizeof(filter_args), "jsf:js=%s", scriptname);
        gf_fs_load_filter(fs, filter_args, &e);
    }

    /* The recorded PoC still enters through precisely the reference API. */
    gf_fs_load_source(fs, filename, NULL, NULL, &e);
    gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(scriptname);
    unlink(filename);
    return 0;
}