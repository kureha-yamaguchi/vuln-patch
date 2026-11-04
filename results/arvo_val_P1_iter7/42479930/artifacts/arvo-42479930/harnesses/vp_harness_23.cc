#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
#include "lwan-config.h"
}

// Drive the config parser's key=value / ${VAR:default} path (parse_key_value,
// lwan-config.c), a parallel site that shares the lexer sequencing / "lexer
// stream is complete and well-paired at EOF" assumption that the template
// parser's post_process_template violates. This opens a route through
// config_open_for_fuzzing + config_read_line + config_close, exercising a
// different public entry point than the template-compile harnesses.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;
    if (size > 65536)
        size = 65536;

    // Build a config container in the harness. Splice the fuzz bytes into a
    // key=value line that forces the ${VAR:default} environment-default
    // branch, and let mutations drive the lexer into truncated / malformed
    // variable-default sequences (e.g. "k = ${X:", "k = ${VAR:d} ${").
    //
    // Layout: "k = " <fuzz bytes> "\n"
    static const char prefix[] = "k = ";
    const size_t prelen = sizeof(prefix) - 1;

    size_t total = prelen + size + 1 /* '\n' */;
    char *buf = (char *)malloc(total);
    if (!buf)
        return 0;

    memcpy(buf, prefix, prelen);
    memcpy(buf + prelen, data, size);
    buf[prelen + size] = '\n';

    struct config *conf = config_open_for_fuzzing(buf, total);
    if (conf) {
        const struct config_line *line;
        int guard = 0;
        while ((line = config_read_line(conf)) && guard++ < 100000) {
            // Just drain; parse_key_value runs inside config_read_line for
            // CONFIG_LINE_TYPE_LINE entries.
            (void)line;
        }
        config_close(conf);
    }

    // Second pass: feed the RAW fuzz bytes directly as a whole config document,
    // so the fuzzer can also discover section-bracket / key=value sequences on
    // its own (e.g. "a b c = ${X:", nested sections, truncated tags at EOF).
    char *raw = (char *)malloc(size);
    if (raw) {
        memcpy(raw, data, size);
        struct config *conf2 = config_open_for_fuzzing(raw, size);
        if (conf2) {
            const struct config_line *line2;
            int guard2 = 0;
            while ((line2 = config_read_line(conf2)) && guard2++ < 100000) {
                (void)line2;
            }
            config_close(conf2);
        }
        free(raw);
    }

    free(buf);
    return 0;
}