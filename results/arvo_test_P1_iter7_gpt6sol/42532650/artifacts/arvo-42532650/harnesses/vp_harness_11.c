#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static unsigned long script_id;
    size_t start = 0, end, i;
    char filename[160], args[192];
    FILE *fp;
    GF_FilterSession *fs;
    GF_Filter *jsf;
    GF_Err e;

    if (!data || !size) return 0;

    /* The recorded seed is an RTSP URL. Retain its port bytes, including
       their full length, while moving them to the JS-created source route. */
    for (i = 0; i + 2 < size && i < 16; i++) {
        size_t j;
        if (data[i] != ':' || data[i + 1] != '/' || data[i + 2] != '/')
            continue;
        for (j = i + 3; j < size; j++) {
            if (data[j] == '/' || data[j] == '?' || data[j] == '#')
                break;
            if (data[j] == ':') {
                start = j + 1;
                break;
            }
        }
        break;
    }

    end = start;
    while (end < size && data[end] && data[end] != '/' &&
           data[end] != '?' && data[end] != '#' &&
           data[end] != '\n' && data[end] != '\r')
        end++;
    if (end == start) return 0;

    snprintf(filename, sizeof(filename), "/tmp/libfuzzer-js.%d.%lu.js",
             getpid(), ++script_id);
    fp = fopen(filename, "wb");
    if (!fp) return 0;

    fputs("var fuzz_url = \"rtsp://localhost:", fp);
    for (i = start; i < end; i++) {
        unsigned char c = data[i];
        if (c == '"' || c == '\\' || c < 0x20 || c >= 0x7f)
            fprintf(fp, "\\x%02x", c);
        else
            fputc(c, fp);
    }
    fputs(
        "/service\";\n"
        "var source_loaded = false;\n"
        "function initialize() {\n"
        "  if (source_loaded || typeof filter === 'undefined') return 0;\n"
        "  var owner = filter;\n"
        "  for (var depth = 0; owner && depth < 4; depth++, "
        "owner = Object.getPrototypeOf(owner)) {\n"
        "    var names = Object.getOwnPropertyNames(owner);\n"
        "    for (var i = 0; i < names.length; i++) {\n"
        "      var name = names[i];\n"
        "      if (!/^(add|load|connect|new).*source/i.test(name)) continue;\n"
        "      try {\n"
        "        var method = filter[name];\n"
        "        if (typeof method !== 'function') continue;\n"
        "        method.call(filter, fuzz_url);\n"
        "        source_loaded = true;\n"
        "        return 0;\n"
        "      } catch (err) { /* Try another source-loading method. */ }\n"
        "    }\n"
        "  }\n"
        "  return 0;\n"
        "}\n"
        "initialize();\n",
        fp);

    if (ferror(fp) || fclose(fp) != 0) {
        unlink(filename);
        return 0;
    }

    fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    snprintf(args, sizeof(args), "jsf:js=%s", filename);
    jsf = gf_fs_load_filter(fs, args, &e);
    if (!jsf)
        jsf = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    if (jsf)
        gf_fs_run(fs);

    gf_fs_del(fs);
    unlink(filename);
    return 0;
}